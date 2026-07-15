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
class SignatureDelta:
    """The change between a device's bundle version and the current one.

    Sending the whole ~2.5 MB bundle to add a handful of hashes is the waste
    the brief's "daily incremental update" is meant to avoid.

    [full] is True when a delta could not be computed — the device is on an
    unknown version, or predates the history we track — and [added] therefore
    carries the entire current bundle rather than a difference. The device
    replaces rather than merges in that case.
    """

    version: int
    added: list[Signature]
    removed: list[str]
    full: bool = False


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
