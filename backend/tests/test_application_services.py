from __future__ import annotations

import unittest
from datetime import datetime, timezone

from app.application.services import TelemetryService
from app.domain.models import Detection


class InMemoryDetectionRepository:
    def __init__(self) -> None:
        self.rows = []

    def add(self, detection: Detection) -> int:
        self.rows.append(detection)
        return len(self.rows)

    def recent(self, limit: int):
        return list(reversed(self.rows))[:limit]


class TelemetryServiceTests(unittest.TestCase):
    def test_records_detection(self) -> None:
        repository = InMemoryDetectionRepository()
        service = TelemetryService(repository)

        detection_id = service.record_detection(
            Detection(
                device_id="device-1",
                md5="b" * 32,
                sha256="a" * 64,
                file_name="eicar.txt",
                matched_hash_type="sha256",
                detection_method="signature",
                name="EICAR-Test-File",
                category="test",
                severity="info",
                score=100,
                reasons=["Known hash"],
                verdict="quarantined",
                reported_at=datetime.now(timezone.utc),
            )
        )

        self.assertEqual(detection_id, 1)
        self.assertEqual(len(repository.rows), 1)

    def test_rejects_invalid_recent_limit(self) -> None:
        service = TelemetryService(InMemoryDetectionRepository())

        with self.assertRaises(ValueError):
            service.recent_detections(limit=0)

        with self.assertRaises(ValueError):
            service.recent_detections(limit=501)


if __name__ == "__main__":
    unittest.main()
