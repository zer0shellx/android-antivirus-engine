from __future__ import annotations

import unittest

from fastapi.testclient import TestClient

from app.infrastructure.reputation import Reputation, ReputationService

SHA = "a" * 64


class ReputationServiceTests(unittest.TestCase):
    """The lookup logic, exercised without ever touching the network."""

    def test_no_key_reports_not_configured(self) -> None:
        # A missing key is a deployment choice. The device must read this as
        # "unknown, check locally", which is why checked is false rather than a
        # zeroed-out clean result.
        service = ReputationService(api_key="", fetch=lambda h: {"malicious": 9})

        rep = service.lookup(SHA)

        self.assertFalse(rep.checked)
        self.assertEqual("not-configured", rep.reason)
        self.assertEqual(0, rep.malicious)

    def test_malicious_stats_are_normalised(self) -> None:
        service = ReputationService(
            api_key="k",
            fetch=lambda h: {"malicious": 42, "suspicious": 3, "harmless": 1, "undetected": 20},
        )

        rep = service.lookup(SHA)

        self.assertTrue(rep.checked)
        self.assertEqual(42, rep.malicious)
        self.assertEqual(3, rep.suspicious)

    def test_empty_stats_means_seen_but_clean(self) -> None:
        # VirusTotal returning {} (its 404 normalised) is a real answer: it has
        # a record and nothing flagged it. checked is true, counts are zero.
        service = ReputationService(api_key="k", fetch=lambda h: {})

        rep = service.lookup(SHA)

        self.assertTrue(rep.checked)
        self.assertEqual(0, rep.malicious)

    def test_fetch_failure_is_unavailable_not_clean(self) -> None:
        service = ReputationService(api_key="k", fetch=lambda h: None)

        rep = service.lookup(SHA)

        self.assertFalse(rep.checked)
        self.assertEqual("unavailable", rep.reason)

    def test_result_is_cached(self) -> None:
        calls = {"n": 0}

        def counting_fetch(h: str) -> dict:
            calls["n"] += 1
            return {"malicious": 5}

        service = ReputationService(api_key="k", fetch=counting_fetch, clock=lambda: 1000.0)

        service.lookup(SHA)
        service.lookup(SHA)

        self.assertEqual(1, calls["n"], "second lookup should hit the cache")

    def test_cache_expires(self) -> None:
        calls = {"n": 0}
        now = {"t": 1000.0}

        def counting_fetch(h: str) -> dict:
            calls["n"] += 1
            return {"malicious": 5}

        service = ReputationService(
            api_key="k", fetch=counting_fetch, ttl_seconds=100, clock=lambda: now["t"]
        )

        service.lookup(SHA)
        now["t"] += 101  # past the TTL
        service.lookup(SHA)

        self.assertEqual(2, calls["n"], "an expired entry should be refetched")

    def test_failures_are_not_cached(self) -> None:
        # A blip must not pin "unknown" onto a hash for a day.
        outcomes = [None, {"malicious": 7}]

        def flaky_fetch(h: str):
            return outcomes.pop(0)

        service = ReputationService(api_key="k", fetch=flaky_fetch, clock=lambda: 1000.0)

        first = service.lookup(SHA)
        second = service.lookup(SHA)

        self.assertFalse(first.checked)
        self.assertTrue(second.checked)
        self.assertEqual(7, second.malicious)


class ReputationEndpointTests(unittest.TestCase):
    def _client(self, service: ReputationService) -> TestClient:
        from app.presentation.api import create_app

        return TestClient(create_app(reputation_service=service))

    def test_endpoint_returns_normalised_reputation(self) -> None:
        client = self._client(
            ReputationService(api_key="k", fetch=lambda h: {"malicious": 12, "harmless": 40})
        )

        response = client.get(f"/reputation?sha256={SHA}")

        self.assertEqual(200, response.status_code)
        body = response.json()
        self.assertTrue(body["checked"])
        self.assertEqual(12, body["malicious"])

    def test_not_configured_is_200_not_error(self) -> None:
        # The device needs a usable answer even with no key: "checked=false",
        # which it turns into a local-only scan. A 500 would just make it guess.
        client = self._client(ReputationService(api_key="", fetch=lambda h: {}))

        response = client.get(f"/reputation?sha256={SHA}")

        self.assertEqual(200, response.status_code)
        self.assertFalse(response.json()["checked"])

    def test_malformed_hash_is_rejected(self) -> None:
        client = self._client(ReputationService(api_key="k", fetch=lambda h: {}))

        self.assertEqual(400, client.get("/reputation?sha256=notahash").status_code)
        self.assertEqual(400, client.get(f"/reputation?sha256={'a' * 63}").status_code)

    def test_hash_is_lowercased_before_lookup(self) -> None:
        seen = {}

        def recording_fetch(h: str) -> dict:
            seen["hash"] = h
            return {"malicious": 1}

        client = self._client(ReputationService(api_key="k", fetch=recording_fetch))

        client.get(f"/reputation?sha256={'A' * 64}")

        self.assertEqual("a" * 64, seen["hash"])


if __name__ == "__main__":
    unittest.main()
