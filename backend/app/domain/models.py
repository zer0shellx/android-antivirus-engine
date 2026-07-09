from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Literal

Verdict = Literal["quarantined", "flagged", "ignored"]


@dataclass(frozen=True)
class Signature:
    md5: str
    sha256: str
    name: str
    category: str
    severity: str


@dataclass(frozen=True)
class SignatureBundle:
    version: int
    signatures: list[Signature]


@dataclass(frozen=True)
class Detection:
    device_id: str
    md5: str | None
    sha256: str
    file_name: str | None
    matched_hash_type: str
    name: str
    category: str
    severity: str
    verdict: Verdict
    reported_at: datetime


@dataclass(frozen=True)
class DetectionRecord(Detection):
    id: int


@dataclass(frozen=True)
class DeviceStatus:
    device_id: str
    detections: int
    last_seen_at: datetime
    last_verdict: Verdict
    last_threat: str
