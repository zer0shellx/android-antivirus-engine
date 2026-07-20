from __future__ import annotations

from typing import Protocol

from app.domain.models import (
    Detection,
    DetectionRecord,
    DeviceStatus,
    FleetStats,
    IngestResult,
    Signature,
    SignatureBundle,
    SignatureDelta,
)


class SignatureRepository(Protocol):
    def initialize(self) -> None:
        """Prepare storage and seed the current signature bundle."""

    def get_bundle(self) -> SignatureBundle:
        """Return the current signature bundle."""

    def get_delta(self, since: int) -> SignatureDelta:
        """Return changes since a bundle version, or a full bundle if unknown."""

    def add_signatures(self, signatures: list[Signature]) -> IngestResult:
        """Add newly-collected signatures, bumping the version if any are new."""


class DetectionRepository(Protocol):
    def add(self, detection: Detection) -> int:
        """Persist a detection and return its storage id."""

    def recent(self, limit: int) -> list[DetectionRecord]:
        """Return recent detection records, newest first."""

    def device_statuses(self, limit: int) -> list[DeviceStatus]:
        """Return per-device telemetry status rows."""

    def get_stats(self) -> FleetStats:
        """Return aggregate counts for the dashboard."""
