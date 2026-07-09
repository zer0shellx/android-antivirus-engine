from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Iterator

from app.domain.models import (
    Detection,
    DetectionRecord,
    DeviceStatus,
    Signature,
    SignatureBundle,
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS signatures (
    sha256 TEXT PRIMARY KEY,
    md5 TEXT NOT NULL,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS bundle_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    version INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS detections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id TEXT NOT NULL,
    md5 TEXT,
    sha256 TEXT NOT NULL,
    file_name TEXT,
    matched_hash_type TEXT NOT NULL DEFAULT 'sha256',
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    verdict TEXT NOT NULL,
    reported_at TEXT NOT NULL
);
"""


class SQLiteStore:
    def __init__(self, db_path: Path, signatures_json: Path) -> None:
        self._db_path = db_path
        self._signatures_json = signatures_json

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self._db_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def initialize(self) -> None:
        with self._connect() as conn:
            conn.executescript(SCHEMA)
            self._migrate_existing_tables(conn)
            self._load_signature_bundle(conn)

    def get_bundle(self) -> SignatureBundle:
        with self._connect() as conn:
            version_row = conn.execute(
                "SELECT version FROM bundle_meta WHERE id = 1"
            ).fetchone()
            rows = conn.execute(
                "SELECT md5, sha256, name, category, severity FROM signatures ORDER BY name"
            ).fetchall()
            return SignatureBundle(
                version=version_row["version"] if version_row else 0,
                signatures=[
                    Signature(
                        md5=row["md5"],
                        sha256=row["sha256"],
                        name=row["name"],
                        category=row["category"],
                        severity=row["severity"],
                    )
                    for row in rows
                ],
            )

    def add(self, detection: Detection) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO detections "
                "(device_id, md5, sha256, file_name, matched_hash_type, "
                "name, category, severity, verdict, reported_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    detection.device_id,
                    detection.md5,
                    detection.sha256,
                    detection.file_name,
                    detection.matched_hash_type,
                    detection.name,
                    detection.category,
                    detection.severity,
                    detection.verdict,
                    detection.reported_at.isoformat(),
                ),
            )
            return int(cur.lastrowid)

    def recent(self, limit: int) -> list[DetectionRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, device_id, md5, sha256, file_name, matched_hash_type, "
                "name, category, severity, verdict, reported_at "
                "FROM detections ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [
                DetectionRecord(
                    id=row["id"],
                    device_id=row["device_id"],
                    md5=row["md5"],
                    sha256=row["sha256"],
                    file_name=row["file_name"],
                    matched_hash_type=row["matched_hash_type"],
                    name=row["name"],
                    category=row["category"],
                    severity=row["severity"],
                    verdict=row["verdict"],
                    reported_at=datetime.fromisoformat(row["reported_at"]),
                )
                for row in rows
            ]

    def device_statuses(self, limit: int) -> list[DeviceStatus]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    d.device_id,
                    COUNT(*) AS detections,
                    latest.reported_at AS last_seen_at,
                    latest.verdict AS last_verdict,
                    latest.name AS last_threat
                FROM detections d
                JOIN detections latest
                    ON latest.id = (
                        SELECT id FROM detections
                        WHERE device_id = d.device_id
                        ORDER BY id DESC
                        LIMIT 1
                    )
                GROUP BY d.device_id
                ORDER BY latest.id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [
                DeviceStatus(
                    device_id=row["device_id"],
                    detections=row["detections"],
                    last_seen_at=datetime.fromisoformat(row["last_seen_at"]),
                    last_verdict=row["last_verdict"],
                    last_threat=row["last_threat"],
                )
                for row in rows
            ]

    def _migrate_existing_tables(self, conn: sqlite3.Connection) -> None:
        signature_columns = self._columns(conn, "signatures")
        if signature_columns and "md5" not in signature_columns:
            conn.execute("ALTER TABLE signatures ADD COLUMN md5 TEXT NOT NULL DEFAULT ''")

        detection_columns = self._columns(conn, "detections")
        if detection_columns and "md5" not in detection_columns:
            conn.execute("ALTER TABLE detections ADD COLUMN md5 TEXT")
        if detection_columns and "file_name" not in detection_columns:
            conn.execute("ALTER TABLE detections ADD COLUMN file_name TEXT")
        if detection_columns and "matched_hash_type" not in detection_columns:
            conn.execute(
                "ALTER TABLE detections "
                "ADD COLUMN matched_hash_type TEXT NOT NULL DEFAULT 'sha256'"
            )

    def _columns(self, conn: sqlite3.Connection, table: str) -> set[str]:
        rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
        return {row["name"] for row in rows}

    def _load_signature_bundle(self, conn: sqlite3.Connection) -> None:
        if not self._signatures_json.exists():
            return

        bundle = json.loads(self._signatures_json.read_text(encoding="utf-8"))
        row = conn.execute("SELECT version FROM bundle_meta WHERE id = 1").fetchone()
        if row is not None and row["version"] == bundle["version"]:
            return

        conn.execute("DELETE FROM signatures")
        conn.executemany(
            "INSERT INTO signatures (sha256, md5, name, category, severity) "
            "VALUES (?, ?, ?, ?, ?)",
            [
                (s["sha256"], s["md5"], s["name"], s["category"], s["severity"])
                for s in bundle["signatures"]
            ],
        )
        conn.execute(
            "INSERT INTO bundle_meta (id, version) VALUES (1, ?) "
            "ON CONFLICT(id) DO UPDATE SET version = excluded.version",
            (bundle["version"],),
        )
