"""Compatibility wrapper for legacy imports.

New code should use the clean architecture modules under ``app/``.
"""

from datetime import datetime
from pathlib import Path

from app.domain.models import Detection
from app.infrastructure.sqlite_repositories import SQLiteStore

BASE_DIR = Path(__file__).resolve().parent
_store = SQLiteStore(
    db_path=BASE_DIR / "avengine.db",
    signatures_json=BASE_DIR / "signatures.json",
)


def init_db() -> None:
    _store.initialize()


def get_signature_bundle() -> dict:
    bundle = _store.get_bundle()
    return {
        "version": bundle.version,
        "signatures": [signature.__dict__ for signature in bundle.signatures],
    }


def insert_detection(detection: dict) -> int:
    if isinstance(detection.get("reported_at"), str):
        detection = {
            **detection,
            "reported_at": datetime.fromisoformat(detection["reported_at"]),
        }
    detection.setdefault("md5", None)
    detection.setdefault("file_name", None)
    detection.setdefault("matched_hash_type", "sha256")
    return _store.add(Detection(**detection))


def list_detections(limit: int = 100) -> list[dict]:
    rows = _store.recent(limit=limit)
    return [
        {
            **row.__dict__,
            "reported_at": row.reported_at.isoformat(),
        }
        for row in rows
    ]
