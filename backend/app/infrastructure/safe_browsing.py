"""Google Safe Browsing URL reputation, kept behind the AVEngine backend.

The API key stays on the server rather than inside the APK. Successful answers
are cached, while transport/auth failures remain retryable and are represented
as ``checked=False`` so clients never confuse "could not check" with "clean".
"""

from __future__ import annotations

import json
import time
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from typing import Callable, Optional

SAFE_BROWSING_URL = "https://safebrowsing.googleapis.com/v5/urls:search"
Fetcher = Callable[[str], Optional[dict]]


@dataclass(frozen=True)
class UrlReputation:
    url: str
    checked: bool
    malicious: bool = False
    threat_types: tuple[str, ...] = ()
    reason: str = ""
    provider: str = "google-safe-browsing"

    def as_dict(self) -> dict:
        answer = asdict(self)
        answer["threat_types"] = list(self.threat_types)
        return answer


class SafeBrowsingService:
    def __init__(
        self,
        api_key: str,
        fetch: Optional[Fetcher] = None,
        ttl_seconds: int = 10 * 60,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._key = api_key or ""
        self._fetch = fetch or self._http_fetch
        self._ttl = ttl_seconds
        self._clock = clock
        self._cache: dict[str, tuple[float, UrlReputation]] = {}

    @property
    def configured(self) -> bool:
        return bool(self._key)

    def lookup(self, raw_url: str) -> UrlReputation:
        url = self.normalize_url(raw_url)
        if not self._key:
            return UrlReputation(url=url, checked=False, reason="not-configured")

        now = self._clock()
        cached = self._cache.get(url)
        if cached and cached[0] > now:
            return cached[1]

        payload = self._fetch(url)
        if payload is None:
            return UrlReputation(url=url, checked=False, reason="unavailable")

        threats = payload.get("threats") or []
        threat_types = tuple(
            sorted(
                {
                    str(threat_type)
                    for threat in threats
                    if isinstance(threat, dict)
                    for threat_type in (threat.get("threatTypes") or [])
                    if threat_type
                }
            )
        )
        result = UrlReputation(
            url=url,
            checked=True,
            malicious=bool(threats),
            threat_types=threat_types,
        )
        self._cache[url] = (now + self._ttl, result)
        return result

    @staticmethod
    def normalize_url(raw_url: str) -> str:
        url = str(raw_url or "").strip()
        if not url:
            raise ValueError("url is required")
        if len(url) > 2048 or any(character.isspace() for character in url):
            raise ValueError("url must be a valid http:// or https:// address")
        scheme_hint = urllib.parse.urlsplit(url).scheme
        if scheme_hint and scheme_hint.lower() not in {"http", "https"}:
            raise ValueError("url must be a valid http:// or https:// address")
        if "://" not in url:
            url = f"https://{url}"
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            raise ValueError("url must be a valid http:// or https:// address")
        # Fragments are browser-local and are not part of the network resource.
        return urllib.parse.urlunsplit(
            (parsed.scheme.lower(), parsed.netloc, parsed.path, parsed.query, "")
        )

    def _http_fetch(self, url: str) -> Optional[dict]:
        query = urllib.parse.urlencode({"key": self._key, "urls": url})
        request = urllib.request.Request(
            f"{SAFE_BROWSING_URL}?{query}", headers={"Accept": "application/json"}
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                payload = json.loads(response.read())
            return payload if isinstance(payload, dict) else None
        except Exception:
            return None
