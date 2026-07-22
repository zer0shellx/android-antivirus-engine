"""A live network blocklist for the on-device DNS firewall, from ThreatFox.

The signature feed (feeds.py) teaches the scanner about new *files*. This is
the network half: the VPN firewall filters DNS, so what it needs is the
infrastructure malware talks to — C2 domains and IPs — not hashes. ThreatFox
(abuse.ch) publishes exactly that, and its basic queries need no account, so
this feed works with zero configuration.

The shape mirrors FeedIngestor: the HTTP call is injected so the whole path —
fetch, filter, dedupe, cap, persist, serve — is testable without the network,
and a feed outage becomes a failed report rather than an exception.

Two deliberate differences from the signature feed:

  - The snapshot *replaces* rather than accumulates. C2 infrastructure goes
    stale fast (taken down, re-pointed), so each refresh serves the latest
    window instead of growing a database of dead entries.
  - It persists to a small JSON file, not the signature store. The data is a
    flat list, not a versioned bundle with deltas, and the file lets a
    restarted backend keep serving the last good snapshot instead of nothing.

Before the first successful refresh the snapshot is empty — the endpoint still
answers 200, and the device treats an empty list as a no-op (fail open: a
missing blocklist must never turn into "block nothing changed" becoming
"block everything" or a crash).
"""

from __future__ import annotations

import ipaddress
import json
import logging
import threading
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from app.infrastructure.feeds import Fetcher

log = logging.getLogger(__name__)

# Upper bound per list. ThreatFox returns recent-first, so capping keeps the
# freshest indicators; ~8k domains plus ~8k IPs is well under a megabyte of
# JSON, cheap for a daily pull on unmetered wifi.
MAX_INDICATORS = 8000

_EMPTY = {"version": 0, "updated_at": None, "domains": [], "ips": []}


@dataclass(frozen=True)
class RefreshReport:
    """What one refresh did, for logging. Mirrors FeedIngestor's IngestReport."""

    ok: bool
    fetched: int
    kept: int
    version: int
    error: str = ""


class IndicatorFeed:
    """Pulls C2 indicators from a [Fetcher] and keeps the latest snapshot.

    The snapshot is held in memory and mirrored to [path] so a restart serves
    the last good list immediately, without an outbound request.
    """

    def __init__(self, path: Path, fetch: Fetcher, max_indicators: int = MAX_INDICATORS) -> None:
        self._path = path
        self._fetch = fetch
        self._max = max_indicators
        self._lock = threading.RLock()
        self._snapshot = self._load()

    def snapshot(self) -> dict:
        """The current blocklist: {version, updated_at, domains[], ips[]}.

        Empty (version 0) until the first refresh succeeds. Serving that is
        deliberate: the device reads an empty list as "nothing new" and keeps
        whatever it already holds — fail open, never an error page.
        """
        with self._lock:
            return {
                "version": self._snapshot["version"],
                "updated_at": self._snapshot["updated_at"],
                "domains": list(self._snapshot["domains"]),
                "ips": list(self._snapshot["ips"]),
            }

    def refresh(self) -> RefreshReport:
        """Fetch the latest indicators and replace the snapshot.

        A failed fetch changes nothing: the last good snapshot — or the empty
        one — stays in place. Stale-but-real data beats none, and a feed being
        down must not take the API down with it.
        """
        try:
            records = list(self._fetch())
        except Exception as exc:
            return RefreshReport(
                ok=False,
                fetched=0,
                kept=0,
                version=self.snapshot()["version"],
                error=str(exc),
            )

        domains: list[str] = []
        ips: list[str] = []
        seen: set[str] = set()
        for record in records:
            kind, value = self._split(record)
            if kind is None or value in seen:
                continue
            seen.add(value)
            (domains if kind == "domain" else ips).append(value)

        # Cap per list, keeping the front of each — the fetcher returns
        # recent-first, so truncation drops the stalest entries.
        domains = domains[: self._max]
        ips = ips[: self._max]

        # An empty provider answer is ambiguous (bad key, changed schema, outage
        # presented as HTTP 200). Never let it erase the last known-good list.
        if not domains and not ips:
            return RefreshReport(
                ok=False,
                fetched=len(records),
                kept=0,
                version=self.snapshot()["version"],
                error="feed returned no valid domain or IP indicators",
            )

        # Monotonic version so a device can refuse a replayed older snapshot,
        # exactly as it does for signature and rule bundles.
        with self._lock:
            self._snapshot = {
                "version": int(self._snapshot["version"]) + 1,
                "updated_at": datetime.now(timezone.utc).isoformat(),
                "domains": domains,
                "ips": ips,
            }
            self._save()
            version = self._snapshot["version"]
        return RefreshReport(
            ok=True,
            fetched=len(records),
            kept=len(domains) + len(ips),
            version=version,
        )

    @staticmethod
    def _split(record: dict) -> tuple[str | None, str]:
        """Normalise one feed record to ("domain"|"ip", value), or (None, "").

        Only domains and IPs survive. URLs, emails and hashes are dropped:
        the consumer is a DNS filter, and a URL's host part would need
        parsing we can get wrong — better to serve nothing than a wrong entry
        that blocks an innocent host or misses the real one.
        """
        ioc_type = str(record.get("ioc_type", "")).strip().lower()
        value = str(record.get("ioc", "")).strip()
        if ioc_type == "domain":
            domain = value.lower().rstrip(".")
            return ("domain", domain) if _valid_domain(domain) else (None, "")
        if ioc_type in {"ip", "ip:port"}:
            ip = value.split(":", 1)[0].strip()
            return ("ip", ip) if _valid_ip(ip) else (None, "")
        return None, ""

    def _load(self) -> dict:
        """The last persisted snapshot, or the empty one. Anything unreadable
        or malformed falls back to empty rather than trusting it — a corrupt
        file must degrade to "no blocklist yet", not crash the endpoint."""
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
            version = data.get("version")
            domains = data.get("domains")
            ips = data.get("ips")
            if isinstance(version, int) and version >= 0 and isinstance(domains, list) and isinstance(ips, list):
                clean_domains = [
                    str(value).lower().rstrip(".")
                    for value in domains[: self._max]
                    if _valid_domain(str(value).lower().rstrip("."))
                ]
                clean_ips = [str(value) for value in ips[: self._max] if _valid_ip(str(value))]
                if version == 0 or clean_domains or clean_ips:
                    return {
                        "version": version,
                        "updated_at": data.get("updated_at"),
                        "domains": list(dict.fromkeys(clean_domains)),
                        "ips": list(dict.fromkeys(clean_ips)),
                    }
        except (OSError, ValueError):
            pass
        return dict(_EMPTY)

    def _save(self) -> None:
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            temporary = self._path.with_name(f"{self._path.name}.tmp")
            temporary.write_text(json.dumps(self._snapshot), encoding="utf-8")
            temporary.replace(self._path)
        except OSError:
            # The in-memory snapshot still serves; only restart-warmth is lost.
            log.warning("indicator snapshot not persisted to %s", self._path)


def _valid_domain(domain: str) -> bool:
    """A conservative hostname check: the firewall matches on label
    boundaries, so anything exotic (spaces, wildcards, a URL that slipped
    through) is dropped rather than matched loosely."""
    if not domain or len(domain) > 253 or "." not in domain:
        return False
    if ".." in domain or domain.startswith(".") or domain.endswith("."):
        return False
    labels = domain.split(".")
    return all(
        1 <= len(label) <= 63
        and not label.startswith("-")
        and not label.endswith("-")
        and all(c.isalnum() or c == "-" for c in label)
        for label in labels
    )


def _valid_ip(ip: str) -> bool:
    try:
        ipaddress.IPv4Address(ip)
        return True
    except ValueError:
        return False


def threatfox_fetcher(
    days: int = 1,
    api_key: str = "",
    url: str = "https://threatfox-api.abuse.ch/api/v1/",
) -> Fetcher:
    """A [Fetcher] for abuse.ch ThreatFox's recent IOCs.

    `get_iocs` returns the indicators reported in the last [days] days (the
    API caps this at 7). The response is filtered downstream by
    [IndicatorFeed._split]; this only maps the wire format.

    The Auth-Key header is sent only when a key is configured. abuse.ch's
    documentation now asks for a (free) key on all queries; without one the
    request may be refused, in which case the refresh simply fails and the
    last snapshot keeps being served — the endpoint never breaks over it.
    """

    def fetch() -> list[dict]:
        body = json.dumps({"query": "get_iocs", "days": min(7, max(1, int(days)))}).encode()
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Auth-Key"] = api_key
        request = urllib.request.Request(url, data=body, headers=headers)
        with urllib.request.urlopen(request, timeout=30) as response:
            payload = json.loads(response.read())

        if payload.get("query_status") != "ok":
            return []
        return [
            {"ioc": item.get("ioc", ""), "ioc_type": item.get("ioc_type", "")}
            for item in payload.get("data", [])
        ]

    return fetch
