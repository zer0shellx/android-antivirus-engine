from __future__ import annotations

from app.application.ports import DetectionRepository, SignatureRepository
from app.domain.models import (
    Detection,
    DetectionRecord,
    DeviceStatus,
    FleetStats,
    SignatureBundle,
    SignatureDelta,
)


class SignatureService:
    def __init__(self, repository: SignatureRepository) -> None:
        self._repository = repository

    def current_bundle(self) -> SignatureBundle:
        return self._repository.get_bundle()

    def delta_since(self, since: int) -> SignatureDelta:
        """Changes since a device's bundle version.

        A negative `since` is meaningless rather than merely stale, so it is
        rejected instead of quietly treated as "send everything".
        """
        if since < 0:
            raise ValueError("since must be zero or greater")
        return self._repository.get_delta(since)


class TelemetryService:
    def __init__(self, repository: DetectionRepository) -> None:
        self._repository = repository

    def record_detection(self, detection: Detection) -> int:
        return self._repository.add(detection)

    def recent_detections(self, limit: int = 100) -> list[DetectionRecord]:
        if limit < 1 or limit > 500:
            raise ValueError("limit must be between 1 and 500")
        return self._repository.recent(limit=limit)

    def stats(self) -> FleetStats:
        return self._repository.get_stats()

    def device_statuses(self, limit: int = 100) -> list[DeviceStatus]:
        if limit < 1 or limit > 500:
            raise ValueError("limit must be between 1 and 500")
        return self._repository.device_statuses(limit=limit)
