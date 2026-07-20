"""Keeping the signature database current from public threat feeds.

The device already syncs from this backend every day. What was missing is the
other half: the backend itself never learned anything new, so the database was
frozen at whatever shipped. This closes the loop — it pulls freshly-reported
malware hashes from a public feed on a schedule and adds the new ones, and the
delta the device already syncs carries them the rest of the way.

A word on "always crawling": threat feeds do not stream one sample at a time,
they publish in batches, so polling every few hours is how this is actually
done — matching what commercial engines do, not a limitation. Real-time is a
marketing word; batch ingestion is the mechanism.

The feed HTTP call is injected. That keeps the whole ingest path — fetch,
validate, dedupe, add, decide whether to bump the version — testable without the
network, and lets a deployment point at any source that can produce hashes.

Nothing here runs unless a feed is configured (an API key / URL in the
environment). Absent that, ingestion is simply off, and the backend serves the
bundle it shipped with — no surprise outbound traffic, no test flakiness.
"""

from __future__ import annotations

import json
import urllib.request
from dataclasses import dataclass
from typing import Callable, Iterable

from app.application.ports import SignatureRepository
from app.domain.models import IngestResult, Signature

# Returns raw feed records (dicts). Injected so tests never hit the network.
Fetcher = Callable[[], Iterable[dict]]

_HEX = set("0123456789abcdef")


@dataclass(frozen=True)
class IngestReport:
    """What one ingestion run did, for logging and the admin view."""

    ok: bool
    fetched: int
    added: int
    version: int
    error: str = ""


def _valid_sha256(h: str) -> bool:
    h = h.strip().lower()
    return len(h) == 64 and all(c in _HEX for c in h)


def _valid_md5(h: str) -> bool:
    h = h.strip().lower()
    return len(h) == 32 and all(c in _HEX for c in h)


class FeedIngestor:
    """Pulls hashes from a [Fetcher] and folds the new ones into the store."""

    def __init__(self, store: SignatureRepository, fetch: Fetcher) -> None:
        self._store = store
        self._fetch = fetch

    def ingest(self) -> IngestReport:
        try:
            records = list(self._fetch())
        except Exception as exc:  # a feed being down must not take the API down
            return IngestReport(ok=False, fetched=0, added=0, version=0, error=str(exc))

        signatures = [s for s in (self._to_signature(r) for r in records) if s is not None]
        result: IngestResult = self._store.add_signatures(signatures)
        return IngestReport(
            ok=True, fetched=len(records), added=result.added, version=result.version
        )

    def _to_signature(self, record: dict) -> Signature | None:
        """Normalise one feed record, or drop it if the hash is unusable.

        A signature is only as trustworthy as its hash. A record without a valid
        SHA-256 is discarded rather than stored with an empty or malformed hash
        that could never match anything -- or worse, match the wrong thing.
        """
        sha = str(record.get("sha256", "")).strip().lower()
        if not _valid_sha256(sha):
            return None
        md5 = str(record.get("md5", "")).strip().lower()
        if not _valid_md5(md5):
            md5 = ""
        name = str(record.get("name") or "AndroidMalware").strip()[:120] or "AndroidMalware"
        category = str(record.get("category") or "trojan").strip()[:40] or "trojan"
        severity = str(record.get("severity") or "high").strip()
        if severity not in {"info", "low", "medium", "high", "critical"}:
            severity = "high"
        return Signature(md5=md5, sha256=sha, name=name, category=category, severity=severity)


def malware_bazaar_fetcher(
    api_key: str,
    limit: int = 100,
    url: str = "https://mb-api.abuse.ch/api/v1/",
) -> Fetcher:
    """A [Fetcher] for abuse.ch MalwareBazaar's recent Android samples.

    MalwareBazaar is a free, well-known repository of live malware intelligence.
    Its `get_recent` query returns the latest samples; this keeps the ones that
    are Android packages and maps them to our record shape. The Auth-Key is
    required by the API and read from configuration, never hard-coded.

    Errors propagate to [FeedIngestor.ingest], which turns them into a failed
    report rather than letting them escape.
    """

    def fetch() -> list[dict]:
        body = f"query=get_recent&selector={int(limit)}".encode()
        request = urllib.request.Request(
            url,
            data=body,
            headers={
                "Auth-Key": api_key,
                "Content-Type": "application/x-www-form-urlencoded",
            },
        )
        with urllib.request.urlopen(request, timeout=20) as response:
            payload = json.loads(response.read())

        if payload.get("query_status") != "ok":
            return []

        out: list[dict] = []
        for sample in payload.get("data", []):
            file_type = str(sample.get("file_type", "")).lower()
            tags = [str(t).lower() for t in (sample.get("tags") or [])]
            # Android only: this engine scans APKs, so a Windows or ELF sample
            # would add a hash that can never match anything it looks at.
            if file_type != "apk" and "apk" not in tags and "android" not in tags:
                continue
            out.append(
                {
                    "sha256": sample.get("sha256_hash", ""),
                    "md5": sample.get("md5_hash", ""),
                    "name": sample.get("signature") or "AndroidMalware",
                    "category": "trojan",
                    "severity": "high",
                }
            )
        return out

    return fetch
