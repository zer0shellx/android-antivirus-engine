"""VirusTotal file-reputation lookups.

The device never talks to VirusTotal directly. It asks this backend, which
holds the API key and caches answers. Three reasons, all of them load-bearing:

- The key stays server-side. An API key shipped inside an APK is an API key
  anyone can extract with `unzip`, and VirusTotal keys are rate-limited per key
  and tied to an account.
- Caching. The free tier allows four lookups a minute; a fleet of devices
  re-asking about the same popular apps would exhaust that in seconds. One
  cached answer serves every device that sees the same file.
- A 404 from VirusTotal is a real answer, not an error: it means VT has never
  seen this file, which is itself weak evidence. Normalising that here keeps the
  device from having to know VT's HTTP quirks.

The HTTP call is injected so tests never touch the network -- and so the real
detection logic (caching, the malicious-count thresholds, the not-configured
path) is exercised without a live key.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from typing import Callable, Optional

# VirusTotal exposes files, domains and IPs under different paths, but all
# three return the same last_analysis_stats shape, so one normaliser serves all.
VT_PATHS = {
    "file": "https://www.virustotal.com/api/v3/files/{value}",
    "domain": "https://www.virustotal.com/api/v3/domains/{value}",
    "ip": "https://www.virustotal.com/api/v3/ip_addresses/{value}",
}

# Return shape of the injected fetcher, called as fetch(kind, value):
#   dict  -> VirusTotal's last_analysis_stats ({} means "seen, nothing flagged")
#   None  -> the lookup could not be completed (network, quota, auth)
Fetcher = Callable[[str, str], Optional[dict]]


@dataclass(frozen=True)
class Reputation:
    """A normalised reputation answer.

    [checked] is the honest gate: false means "we did not get an answer" --
    no key, or the service was unreachable -- and the device must treat that as
    unknown, never as clean. Only when it is true do the counts mean anything.
    """

    checked: bool
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    reason: str = ""

    def as_dict(self) -> dict:
        return asdict(self)


class ReputationService:
    def __init__(
        self,
        api_key: str,
        fetch: Optional[Fetcher] = None,
        ttl_seconds: int = 24 * 60 * 60,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._key = api_key or ""
        self._fetch = fetch or self._http_fetch
        self._ttl = ttl_seconds
        self._clock = clock
        # "kind:value" -> (expiry_epoch, Reputation)
        self._cache: dict[str, tuple[float, Reputation]] = {}

    @property
    def configured(self) -> bool:
        return bool(self._key)

    def lookup(self, sha256: str) -> Reputation:
        """Reputation for a file hash."""
        return self._lookup("file", sha256)

    def lookup_domain(self, domain: str) -> Reputation:
        """Reputation for a domain -- a C2 or phishing host embedded in an app."""
        return self._lookup("domain", domain)

    def lookup_ip(self, ip: str) -> Reputation:
        """Reputation for an IP address a sample connects to or hard-codes."""
        return self._lookup("ip", ip)

    def _lookup(self, kind: str, value: str) -> Reputation:
        if not self._key:
            # No key is a deployment choice, not a failure. The device falls back
            # to local heuristics exactly as if it were offline.
            return Reputation(checked=False, reason="not-configured")

        now = self._clock()
        key = f"{kind}:{value}"
        cached = self._cache.get(key)
        if cached and cached[0] > now:
            return cached[1]

        stats = self._fetch(kind, value)
        if stats is None:
            # Do not cache a failure: the next lookup should try again rather
            # than return "unknown" for a day.
            return Reputation(checked=False, reason="unavailable")

        rep = Reputation(
            checked=True,
            malicious=int(stats.get("malicious", 0) or 0),
            suspicious=int(stats.get("suspicious", 0) or 0),
            harmless=int(stats.get("harmless", 0) or 0),
            undetected=int(stats.get("undetected", 0) or 0),
        )
        self._cache[key] = (now + self._ttl, rep)
        return rep

    def _http_fetch(self, kind: str, value: str) -> Optional[dict]:
        template = VT_PATHS.get(kind)
        if template is None:
            return None
        request = urllib.request.Request(
            template.format(value=value), headers={"x-apikey": self._key}
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                payload = json.loads(response.read())
        except urllib.error.HTTPError as exc:
            # 404 is "VirusTotal has no record" -- a genuine answer of "seen
            # nothing", returned as empty stats rather than a failure.
            if exc.code == 404:
                return {}
            return None
        except Exception:
            return None

        return (
            payload.get("data", {})
            .get("attributes", {})
            .get("last_analysis_stats", {})
        )
