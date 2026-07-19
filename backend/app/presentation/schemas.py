from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, Field, field_validator

SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
MD5_RE = re.compile(r"^[0-9a-fA-F]{32}$")
DUMMY_SIGNATURE_RE = re.compile(r"^dummy-[a-z0-9-]{58}$")
DUMMY_MD5_RE = re.compile(r"^dummy-md5-[a-z0-9-]{1,64}$")


class DetectionIn(BaseModel):
    device_id: str = Field(..., min_length=1, max_length=128)
    md5: str | None = None
    sha256: str
    file_name: str | None = Field(default=None, max_length=512)
    matched_hash_type: Literal["md5", "sha256", "none"] = "sha256"
    detection_method: Literal["signature", "heuristic"] = "signature"
    name: str = Field(..., min_length=1, max_length=256)
    category: str = Field(..., min_length=1, max_length=64)
    severity: str = Field(..., min_length=1, max_length=32)
    score: int = Field(default=100, ge=0, le=100)
    reasons: list[str] = Field(default_factory=list, max_length=20)
    verdict: Literal["quarantined", "flagged", "ignored"] = "quarantined"

    @field_validator("sha256")
    @classmethod
    def validate_sha256(cls, value: str) -> str:
        normalized = value.lower()
        if SHA256_RE.match(normalized) or DUMMY_SIGNATURE_RE.match(normalized):
            return normalized
        raise ValueError("sha256 must be a 64-character hash or demo signature id")

    @field_validator("md5")
    @classmethod
    def validate_md5(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.lower()
        if MD5_RE.match(normalized) or DUMMY_MD5_RE.match(normalized):
            return normalized
        raise ValueError("md5 must be a 32-character hash or demo signature id")


class TelemetryAck(BaseModel):
    id: int
    status: str
