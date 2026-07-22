from __future__ import annotations

import base64
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

from app.infrastructure.indicators import IndicatorFeed
from app.infrastructure.signing import BundleSigner
from app.presentation.api import create_app


class IndicatorFeedTests(unittest.TestCase):
    def test_refresh_normalizes_deduplicates_filters_and_caps(self) -> None:
        records = [
            {"ioc_type": "domain", "ioc": "C2.Evil.test."},
            {"ioc_type": "domain", "ioc": "c2.evil.test"},
            {"ioc_type": "domain", "ioc": "second.test"},
            {"ioc_type": "domain", "ioc": "third.test"},
            {"ioc_type": "ip:port", "ioc": "45.9.1.2:443"},
            {"ioc_type": "url", "ioc": "https://ignored.test/a"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            feed = IndicatorFeed(Path(tmp) / "list.json", lambda: records, max_indicators=2)
            report = feed.refresh()

            self.assertTrue(report.ok)
            self.assertEqual(6, report.fetched)
            self.assertEqual(3, report.kept)
            self.assertEqual(["c2.evil.test", "second.test"], feed.snapshot()["domains"])
            self.assertEqual(["45.9.1.2"], feed.snapshot()["ips"])

    def test_failure_and_empty_response_keep_last_good_snapshot(self) -> None:
        answers = iter(
            [
                [{"ioc_type": "domain", "ioc": "evil.test"}],
                [],
                RuntimeError("provider down"),
            ]
        )

        def fetch() -> list[dict]:
            answer = next(answers)
            if isinstance(answer, Exception):
                raise answer
            return answer

        with tempfile.TemporaryDirectory() as tmp:
            feed = IndicatorFeed(Path(tmp) / "list.json", fetch)
            self.assertTrue(feed.refresh().ok)
            expected = feed.snapshot()
            self.assertFalse(feed.refresh().ok)
            self.assertEqual(expected, feed.snapshot())
            self.assertFalse(feed.refresh().ok)
            self.assertEqual(expected, feed.snapshot())

    def test_last_good_snapshot_survives_restart(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "nested" / "list.json"
            first = IndicatorFeed(
                path, lambda: [{"ioc_type": "domain", "ioc": "evil.test"}]
            )
            first.refresh()

            loaded = IndicatorFeed(path, lambda: [])
            self.assertEqual(first.snapshot(), loaded.snapshot())

    def test_malformed_persisted_snapshot_is_not_trusted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "list.json"
            path.write_text(
                json.dumps({"version": 3, "domains": ["-bad.test"], "ips": ["999.1.1.1"]})
            )
            feed = IndicatorFeed(path, lambda: [])
            self.assertEqual(0, feed.snapshot()["version"])


class IndicatorApiTests(unittest.TestCase):
    def test_blocklist_response_is_signed_over_exact_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            feed = IndicatorFeed(
                Path(tmp) / "list.json",
                lambda: [{"ioc_type": "domain", "ioc": "evil.test"}],
            )
            feed.refresh()
            key = ec.generate_private_key(ec.SECP256R1())
            with patch("app.presentation.api._load_signer", return_value=BundleSigner(key)):
                client = TestClient(create_app(indicator_feed=feed))
            response = client.get("/network/blocklist")

        self.assertEqual(200, response.status_code)
        key.public_key().verify(
            base64.b64decode(response.headers["X-Signature"]),
            response.content,
            ec.ECDSA(hashes.SHA256()),
        )
        self.assertEqual(["evil.test"], response.json()["domains"])

    def test_admin_refresh_reports_result(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            feed = IndicatorFeed(
                Path(tmp) / "list.json",
                lambda: [{"ioc_type": "domain", "ioc": "evil.test"}],
            )
            client = TestClient(create_app(indicator_feed=feed))
            response = client.post("/admin/network/blocklist/refresh")

        self.assertEqual(200, response.status_code)
        self.assertTrue(response.json()["ok"])
        self.assertEqual(1, response.json()["kept"])


if __name__ == "__main__":
    unittest.main()
