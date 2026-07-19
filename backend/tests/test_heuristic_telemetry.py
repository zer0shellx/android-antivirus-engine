from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from app.domain.models import Detection
from app.infrastructure.sqlite_repositories import SQLiteStore


class HeuristicTelemetryTests(unittest.TestCase):
    def test_round_trips_explainable_heuristic_finding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            signatures = root / "signatures.json"
            signatures.write_text(
                json.dumps({"version": 1, "signatures": []}),
                encoding="utf-8",
            )
            store = SQLiteStore(root / "test.db", signatures)
            store.initialize()

            detection_id = store.add(
                Detection(
                    device_id="anonymous-device",
                    md5="b" * 32,
                    sha256="a" * 64,
                    file_name="example.app",
                    matched_hash_type="none",
                    detection_method="heuristic",
                    name="Dynamic code loading",
                    category="trojan",
                    severity="high",
                    score=82,
                    reasons=["Dynamic loader combined with unknown installer"],
                    verdict="flagged",
                    reported_at=datetime.now(timezone.utc),
                )
            )

            record = store.recent(1)[0]
            self.assertEqual(1, detection_id)
            self.assertEqual("none", record.matched_hash_type)
            self.assertEqual("heuristic", record.detection_method)
            self.assertEqual(82, record.score)
            self.assertEqual(
                ["Dynamic loader combined with unknown installer"],
                record.reasons,
            )


if __name__ == "__main__":
    unittest.main()
