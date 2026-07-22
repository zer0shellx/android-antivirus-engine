from __future__ import annotations

import unittest

from fastapi.testclient import TestClient

from app.infrastructure.safe_browsing import SafeBrowsingService
from app.presentation.api import create_app


class SafeBrowsingServiceTests(unittest.TestCase):
    def test_not_configured_is_unknown(self) -> None:
        result = SafeBrowsingService("").lookup("example.com/path#section")
        self.assertFalse(result.checked)
        self.assertFalse(result.malicious)
        self.assertEqual("not-configured", result.reason)
        self.assertEqual("https://example.com/path", result.url)

    def test_malicious_response_is_normalized(self) -> None:
        service = SafeBrowsingService(
            "key",
            fetch=lambda _: {
                "threats": [
                    {"threatTypes": ["MALWARE", "SOCIAL_ENGINEERING"]},
                    {"threatTypes": ["MALWARE"]},
                ]
            },
        )
        result = service.lookup("https://bad.example/login")
        self.assertTrue(result.checked)
        self.assertTrue(result.malicious)
        self.assertEqual(("MALWARE", "SOCIAL_ENGINEERING"), result.threat_types)

    def test_empty_response_is_checked_but_not_listed(self) -> None:
        result = SafeBrowsingService("key", fetch=lambda _: {}).lookup("https://example.com")
        self.assertTrue(result.checked)
        self.assertFalse(result.malicious)

    def test_failures_are_not_cached(self) -> None:
        answers = iter([None, {}])
        service = SafeBrowsingService("key", fetch=lambda _: next(answers))
        self.assertFalse(service.lookup("https://example.com").checked)
        self.assertTrue(service.lookup("https://example.com").checked)

    def test_successes_are_cached(self) -> None:
        calls: list[str] = []

        def fetch(url: str) -> dict:
            calls.append(url)
            return {}

        service = SafeBrowsingService("key", fetch=fetch)
        service.lookup("example.com")
        service.lookup("https://example.com")
        self.assertEqual(["https://example.com"], calls)

    def test_rejects_non_web_url(self) -> None:
        with self.assertRaises(ValueError):
            SafeBrowsingService("key").lookup("javascript:alert(1)")


class SafeBrowsingApiTests(unittest.TestCase):
    def test_url_endpoint_returns_provider_result(self) -> None:
        service = SafeBrowsingService(
            "key", fetch=lambda _: {"threats": [{"threatTypes": ["MALWARE"]}]}
        )
        client = TestClient(create_app(safe_browsing_service=service))
        response = client.post("/reputation/url", json={"url": "https://bad.example"})
        self.assertEqual(200, response.status_code)
        self.assertTrue(response.json()["malicious"])
        self.assertEqual(["MALWARE"], response.json()["threat_types"])

    def test_url_endpoint_rejects_invalid_input(self) -> None:
        client = TestClient(create_app(safe_browsing_service=SafeBrowsingService("key")))
        response = client.post("/reputation/url", json={"url": "file:///tmp/a"})
        self.assertEqual(400, response.status_code)


if __name__ == "__main__":
    unittest.main()
