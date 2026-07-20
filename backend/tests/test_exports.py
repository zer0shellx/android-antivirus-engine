from __future__ import annotations

import unittest
from datetime import datetime, timezone

from app.domain.models import DetectionRecord
from app.infrastructure.exports import (
    attack_for,
    detections_to_csv,
    detections_to_stix,
)

WHEN = datetime(2026, 7, 20, 12, 0, 0, tzinfo=timezone.utc)


def _record(sha: str, category: str = "spyware", name: str = "Anubis", rec_id: int = 1) -> DetectionRecord:
    return DetectionRecord(
        device_id="device-1",
        md5="c" * 32,
        sha256=sha,
        file_name="evil.apk",
        matched_hash_type="sha256",
        detection_method="signature",
        name=name,
        category=category,
        severity="high",
        score=100,
        reasons=["hash match"],
        verdict="quarantined",
        reported_at=WHEN,
        id=rec_id,
    )


class AttackMappingTests(unittest.TestCase):
    def test_known_categories_map_to_techniques(self) -> None:
        self.assertIn("T1636", attack_for("spyware"))
        self.assertIn("T1471", attack_for("ransomware"))

    def test_an_unknown_category_gets_the_default(self) -> None:
        self.assertEqual(["T1407"], attack_for("something-new"))

    def test_the_mapping_is_case_insensitive(self) -> None:
        self.assertEqual(attack_for("Spyware"), attack_for("spyware"))


class CsvExportTests(unittest.TestCase):
    def test_csv_has_a_header_and_a_row_per_detection(self) -> None:
        csv_text = detections_to_csv([_record("a" * 64), _record("b" * 64, rec_id=2)])
        lines = [ln for ln in csv_text.splitlines() if ln]

        self.assertEqual(3, len(lines))  # header + 2 rows
        self.assertTrue(lines[0].startswith("reported_at,device_id"))

    def test_a_row_carries_the_hash_and_attack_techniques(self) -> None:
        csv_text = detections_to_csv([_record("a" * 64, category="ransomware")])

        self.assertIn("a" * 64, csv_text)
        self.assertIn("T1471", csv_text)  # ransomware technique

    def test_empty_input_is_a_header_only(self) -> None:
        lines = [ln for ln in detections_to_csv([]).splitlines() if ln]
        self.assertEqual(1, len(lines))


class StixExportTests(unittest.TestCase):
    def test_bundle_shape(self) -> None:
        bundle = detections_to_stix([_record("a" * 64)])

        self.assertEqual("bundle", bundle["type"])
        self.assertTrue(bundle["id"].startswith("bundle--"))
        self.assertEqual(1, len(bundle["objects"]))

    def test_indicator_carries_a_stix_hash_pattern(self) -> None:
        obj = detections_to_stix([_record("a" * 64)])["objects"][0]

        self.assertEqual("indicator", obj["type"])
        self.assertEqual("2.1", obj["spec_version"])
        self.assertEqual("[file:hashes.'SHA-256' = '" + "a" * 64 + "']", obj["pattern"])

    def test_attack_techniques_are_external_references(self) -> None:
        obj = detections_to_stix([_record("a" * 64, category="spyware")])["objects"][0]

        ids = {ref["external_id"] for ref in obj["external_references"]}
        self.assertIn("T1636", ids)
        self.assertTrue(all(ref["source_name"] == "mitre-attack" for ref in obj["external_references"]))

    def test_a_repeated_hash_is_one_indicator(self) -> None:
        # A device re-reporting the same sample must not multiply it in the feed.
        bundle = detections_to_stix([_record("a" * 64), _record("a" * 64, rec_id=2)])

        self.assertEqual(1, len(bundle["objects"]))

    def test_export_is_deterministic(self) -> None:
        # Same detections in, byte-identical bundle out -- ids from the hash,
        # timestamps from the detection, nothing random.
        a = detections_to_stix([_record("a" * 64)])
        b = detections_to_stix([_record("a" * 64)])

        self.assertEqual(a, b)


class ExportEndpointTests(unittest.TestCase):
    """The export endpoints are gated: fleet detections are sensitive data."""

    def _client(self, admin_key: str = "secret"):
        import importlib
        import os
        import tempfile
        from pathlib import Path

        from fastapi.testclient import TestClient

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        (root / "signatures.json").write_text('{"version": 0, "signatures": []}', encoding="utf-8")

        env = {
            "AVENGINE_ADMIN_KEY": admin_key,
            "AVENGINE_DB_PATH": str(root / "t.db"),
            "AVENGINE_SIGNATURES": str(root / "signatures.json"),
            "AVENGINE_FEED_INTERVAL_HOURS": "0",
        }
        saved = {k: os.environ.get(k) for k in env}
        os.environ.update(env)

        def restore() -> None:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

        self.addCleanup(restore)

        from app.presentation import api as api_module

        importlib.reload(api_module)
        return TestClient(api_module.create_app())

    def test_csv_export_requires_the_admin_key(self) -> None:
        with self._client() as client:
            self.assertEqual(401, client.get("/export/detections.csv").status_code)
            self.assertEqual(
                401,
                client.get("/export/detections.csv", headers={"X-Admin-Key": "wrong"}).status_code,
            )

    def test_csv_export_with_the_key_returns_csv(self) -> None:
        with self._client() as client:
            response = client.get("/export/detections.csv", headers={"X-Admin-Key": "secret"})

        self.assertEqual(200, response.status_code)
        self.assertIn("text/csv", response.headers["content-type"])
        self.assertTrue(response.text.startswith("reported_at,device_id"))

    def test_stix_export_requires_the_admin_key(self) -> None:
        with self._client() as client:
            self.assertEqual(401, client.get("/export/stix.json").status_code)

    def test_stix_export_with_the_key_returns_a_bundle(self) -> None:
        with self._client() as client:
            response = client.get("/export/stix.json", headers={"X-Admin-Key": "secret"})

        self.assertEqual(200, response.status_code)
        self.assertEqual("bundle", response.json()["type"])


if __name__ == "__main__":
    unittest.main()
