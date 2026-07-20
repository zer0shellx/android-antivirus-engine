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
        service = ReputationService(api_key="", fetch=lambda kind, value: {"malicious": 9})

        rep = service.lookup(SHA)

        self.assertFalse(rep.checked)
        self.assertEqual("not-configured", rep.reason)
        self.assertEqual(0, rep.malicious)

    def test_malicious_stats_are_normalised(self) -> None:
        service = ReputationService(
            api_key="k",
            fetch=lambda kind, value: {"malicious": 42, "suspicious": 3, "harmless": 1, "undetected": 20},
        )

        rep = service.lookup(SHA)

        self.assertTrue(rep.checked)
        self.assertEqual(42, rep.malicious)
        self.assertEqual(3, rep.suspicious)

    def test_empty_stats_means_seen_but_clean(self) -> None:
        # VirusTotal returning {} (its 404 normalised) is a real answer: it has
        # a record and nothing flagged it. checked is true, counts are zero.
        service = ReputationService(api_key="k", fetch=lambda kind, value: {})

        rep = service.lookup(SHA)

        self.assertTrue(rep.checked)
        self.assertEqual(0, rep.malicious)

    def test_fetch_failure_is_unavailable_not_clean(self) -> None:
        service = ReputationService(api_key="k", fetch=lambda kind, value: None)

        rep = service.lookup(SHA)

        self.assertFalse(rep.checked)
        self.assertEqual("unavailable", rep.reason)

    def test_result_is_cached(self) -> None:
        calls = {"n": 0}

        def counting_fetch(kind: str, value: str) -> dict:
            calls["n"] += 1
            return {"malicious": 5}

        service = ReputationService(api_key="k", fetch=counting_fetch, clock=lambda: 1000.0)

        service.lookup(SHA)
        service.lookup(SHA)

        self.assertEqual(1, calls["n"], "second lookup should hit the cache")

    def test_cache_expires(self) -> None:
        calls = {"n": 0}
        now = {"t": 1000.0}

        def counting_fetch(kind: str, value: str) -> dict:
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

        def flaky_fetch(kind: str, value: str):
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
            ReputationService(api_key="k", fetch=lambda kind, value: {"malicious": 12, "harmless": 40})
        )

        response = client.get(f"/reputation?sha256={SHA}")

        self.assertEqual(200, response.status_code)
        body = response.json()
        self.assertTrue(body["checked"])
        self.assertEqual(12, body["malicious"])

    def test_not_configured_is_200_not_error(self) -> None:
        # The device needs a usable answer even with no key: "checked=false",
        # which it turns into a local-only scan. A 500 would just make it guess.
        client = self._client(ReputationService(api_key="", fetch=lambda kind, value: {}))

        response = client.get(f"/reputation?sha256={SHA}")

        self.assertEqual(200, response.status_code)
        self.assertFalse(response.json()["checked"])

    def test_malformed_hash_is_rejected(self) -> None:
        client = self._client(ReputationService(api_key="k", fetch=lambda kind, value: {}))

        self.assertEqual(400, client.get("/reputation?sha256=notahash").status_code)
        self.assertEqual(400, client.get(f"/reputation?sha256={'a' * 63}").status_code)

    def test_hash_is_lowercased_before_lookup(self) -> None:
        seen = {}

        def recording_fetch(kind: str, value: str) -> dict:
            seen["hash"] = value
            return {"malicious": 1}

        client = self._client(ReputationService(api_key="k", fetch=recording_fetch))

        client.get(f"/reputation?sha256={'A' * 64}")

        self.assertEqual("a" * 64, seen["hash"])


class IndicatorReputationTests(unittest.TestCase):
    """Domain and IP reputation, and the batch endpoint the device calls."""

    def test_domain_and_ip_use_their_own_cache_keys(self) -> None:
        # A domain and an IP with the same text must not collide in the cache;
        # the kind is part of the key.
        seen = []

        def fetch(kind: str, value: str) -> dict:
            seen.append((kind, value))
            return {"malicious": 4 if kind == "domain" else 0}

        service = ReputationService(api_key="k", fetch=fetch)

        self.assertEqual(4, service.lookup_domain("evil.example").malicious)
        self.assertEqual(0, service.lookup_ip("evil.example").malicious)
        self.assertEqual([("domain", "evil.example"), ("ip", "evil.example")], seen)

    def _client(self, service: ReputationService) -> TestClient:
        from app.presentation.api import create_app

        return TestClient(create_app(reputation_service=service))

    def test_batch_returns_only_flagged_indicators(self) -> None:
        # Three engines agree on the bad domain; the clean one and the IP with a
        # single detection are below the bar and not returned.
        def fetch(kind: str, value: str) -> dict:
            table = {
                ("domain", "c2.evil.tk"): {"malicious": 8},
                ("domain", "cdn.good.com"): {"malicious": 0},
                ("ip", "45.9.1.2"): {"malicious": 1},  # one engine: noise
            }
            return table.get((kind, value), {})

        client = self._client(ReputationService(api_key="k", fetch=fetch))

        response = client.post(
            "/reputation/indicators",
            json={"domains": ["c2.evil.tk", "cdn.good.com"], "ips": ["45.9.1.2"]},
        )

        self.assertEqual(200, response.status_code)
        body = response.json()
        self.assertTrue(body["checked"])
        self.assertEqual(["c2.evil.tk"], body["malicious_domains"])
        self.assertEqual([], body["malicious_ips"])

    def test_batch_is_not_checked_without_a_key(self) -> None:
        client = self._client(ReputationService(api_key="", fetch=lambda kind, value: {}))

        response = client.post("/reputation/indicators", json={"domains": ["x.tk"]})

        self.assertEqual(200, response.status_code)
        self.assertFalse(response.json()["checked"])

    def test_batch_caps_how_many_indicators_it_will_check(self) -> None:
        # A crafted app listing thousands of domains must not turn one scan into
        # thousands of VirusTotal calls.
        calls = {"n": 0}

        def fetch(kind: str, value: str) -> dict:
            calls["n"] += 1
            return {"malicious": 9}

        client = self._client(ReputationService(api_key="k", fetch=fetch))
        many = [f"host{i}.tk" for i in range(500)]

        client.post("/reputation/indicators", json={"domains": many})

        self.assertLessEqual(calls["n"], 20, "the batch must be capped")


if __name__ == "__main__":
    unittest.main()
