from __future__ import annotations

from app.application.ports import DetectionRepository, SignatureRepository
from app.domain.models import Detection, DetectionRecord, DeviceStatus, SignatureBundle


class SignatureService:
    def __init__(self, repository: SignatureRepository) -> None:
        self._repository = repository

    def current_bundle(self) -> SignatureBundle:
        return self._repository.get_bundle()


class TelemetryService:
    def __init__(self, repository: DetectionRepository) -> None:
        self._repository = repository

    def record_detection(self, detection: Detection) -> int:
        return self._repository.add(detection)

    def recent_detections(self, limit: int = 100) -> list[DetectionRecord]:
        if limit < 1 or limit > 500:
            raise ValueError("limit must be between 1 and 500")
        return self._repository.recent(limit=limit)

    def device_statuses(self, limit: int = 100) -> list[DeviceStatus]:
        if limit < 1 or limit > 500:
            raise ValueError("limit must be between 1 and 500")
        return self._repository.device_statuses(limit=limit)
