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
    FleetStats,
    IngestResult,
    Signature,
    SignatureBundle,
    SignatureDelta,
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS signatures (
    sha256 TEXT PRIMARY KEY,
    md5 TEXT NOT NULL,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    -- Bundle version this row entered (or last changed in). Deltas are
    -- "everything with first_seen_version > the device's version".
    first_seen_version INTEGER NOT NULL DEFAULT 0
);

-- Tombstones. A delta must be able to say "drop this hash", which is
-- impossible if deleted rows simply vanish.
CREATE TABLE IF NOT EXISTS removed_signatures (
    sha256 TEXT PRIMARY KEY,
    removed_in_version INTEGER NOT NULL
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
    detection_method TEXT NOT NULL DEFAULT 'signature',
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    score INTEGER NOT NULL DEFAULT 100,
    reasons_json TEXT NOT NULL DEFAULT '[]',
    verdict TEXT NOT NULL,
    reported_at TEXT NOT NULL
);
"""

# Created after _migrate_existing_tables, not with the tables above: on a
# database that predates first_seen_version, CREATE TABLE IF NOT EXISTS leaves
# the old table untouched, so indexing that column would fail before the
# migration ever gets a chance to add it.
INDEXES = """
CREATE INDEX IF NOT EXISTS idx_signatures_first_seen
    ON signatures (first_seen_version);
CREATE INDEX IF NOT EXISTS idx_removed_version
    ON removed_signatures (removed_in_version);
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
            conn.executescript(INDEXES)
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

    def add_signatures(self, signatures: list[Signature]) -> IngestResult:
        """Add newly-collected signatures, bumping the version if any are new.

        The version bump is what carries these to devices: the delta the app
        already syncs is computed from `first_seen_version`, so a hash inserted
        at the new version flows out on the next sync with no extra plumbing.

        Only genuinely new hashes count. A feed re-listing the same sample every
        few hours -- which every real feed does -- must not advance the version
        and force the whole fleet to re-sync for nothing; so the version moves
        only when at least one hash was not already held.
        """
        with self._connect() as conn:
            existing = {
                r["sha256"]
                for r in conn.execute("SELECT sha256 FROM signatures").fetchall()
            }
            fresh = [s for s in signatures if s.sha256.lower() not in existing]
            if not fresh:
                version_row = conn.execute(
                    "SELECT version FROM bundle_meta WHERE id = 1"
                ).fetchone()
                return IngestResult(added=0, version=version_row["version"] if version_row else 0)

            current = conn.execute("SELECT version FROM bundle_meta WHERE id = 1").fetchone()
            new_version = (current["version"] if current else 0) + 1

            conn.executemany(
                "INSERT INTO signatures "
                "(sha256, md5, name, category, severity, first_seen_version) "
                "VALUES (?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(sha256) DO NOTHING",
                [
                    (s.sha256.lower(), s.md5, s.name, s.category, s.severity, new_version)
                    for s in fresh
                ],
            )
            # A re-added hash loses any tombstone, or a device applying the
            # removed-list would drop a signature we just restored.
            conn.executemany(
                "DELETE FROM removed_signatures WHERE sha256 = ?",
                [(s.sha256.lower(),) for s in fresh],
            )
            conn.execute(
                "INSERT INTO bundle_meta (id, version) VALUES (1, ?) "
                "ON CONFLICT(id) DO UPDATE SET version = excluded.version",
                (new_version,),
            )
            return IngestResult(added=len(fresh), version=new_version)

    def get_stats(self) -> FleetStats:
        """Counts for the dashboard, computed in SQL.

        Exists so the dashboard can show the signature version and count
        without `GET /signatures` — that returns the whole 2.5 MB bundle, and
        downloading it to read one integer would be absurd.
        """
        with self._connect() as conn:
            version_row = conn.execute("SELECT version FROM bundle_meta WHERE id = 1").fetchone()
            return FleetStats(
                signature_version=version_row["version"] if version_row else 0,
                signature_count=conn.execute("SELECT COUNT(*) c FROM signatures").fetchone()["c"],
                device_count=conn.execute(
                    "SELECT COUNT(DISTINCT device_id) c FROM detections"
                ).fetchone()["c"],
                detection_count=conn.execute("SELECT COUNT(*) c FROM detections").fetchone()["c"],
                quarantined_count=conn.execute(
                    "SELECT COUNT(*) c FROM detections WHERE verdict = 'quarantined'"
                ).fetchone()["c"],
                by_severity={
                    r["severity"]: r["c"]
                    for r in conn.execute(
                        "SELECT severity, COUNT(*) c FROM detections GROUP BY severity"
                    ).fetchall()
                },
                by_category={
                    r["category"]: r["c"]
                    for r in conn.execute(
                        "SELECT category, COUNT(*) c FROM detections GROUP BY category "
                        "ORDER BY c DESC LIMIT 8"
                    ).fetchall()
                },
            )

    def get_delta(self, since: int) -> SignatureDelta:
        """What changed between bundle version [since] and the current one.

        Falls back to a full bundle when a delta cannot be trusted: an unknown
        or future `since`, or a device older than the history we hold. Sending
        too much is wasteful; sending too little would leave a device silently
        missing signatures, so this errs toward the former.
        """
        with self._connect() as conn:
            version_row = conn.execute(
                "SELECT version FROM bundle_meta WHERE id = 1"
            ).fetchone()
            current = version_row["version"] if version_row else 0

            if since < 1 or since > current:
                bundle = self.get_bundle()
                return SignatureDelta(
                    version=bundle.version, added=bundle.signatures, removed=[], full=True
                )

            added = [
                Signature(
                    md5=r["md5"],
                    sha256=r["sha256"],
                    name=r["name"],
                    category=r["category"],
                    severity=r["severity"],
                )
                for r in conn.execute(
                    "SELECT md5, sha256, name, category, severity FROM signatures "
                    "WHERE first_seen_version > ? ORDER BY name",
                    (since,),
                ).fetchall()
            ]
            removed = [
                r["sha256"]
                for r in conn.execute(
                    "SELECT sha256 FROM removed_signatures WHERE removed_in_version > ?",
                    (since,),
                ).fetchall()
            ]
            return SignatureDelta(version=current, added=added, removed=removed, full=False)

    def add(self, detection: Detection) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO detections "
                "(device_id, md5, sha256, file_name, matched_hash_type, detection_method, "
                "name, category, severity, score, reasons_json, verdict, reported_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    detection.device_id,
                    detection.md5,
                    detection.sha256,
                    detection.file_name,
                    detection.matched_hash_type,
                    detection.detection_method,
                    detection.name,
                    detection.category,
                    detection.severity,
                    detection.score,
                    json.dumps(detection.reasons),
                    detection.verdict,
                    detection.reported_at.isoformat(),
                ),
            )
            return int(cur.lastrowid)

    def recent(self, limit: int) -> list[DetectionRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, device_id, md5, sha256, file_name, matched_hash_type, detection_method, "
                "name, category, severity, score, reasons_json, verdict, reported_at "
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
                    detection_method=row["detection_method"],
                    name=row["name"],
                    category=row["category"],
                    severity=row["severity"],
                    score=row["score"],
                    reasons=json.loads(row["reasons_json"]),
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
        if signature_columns and "first_seen_version" not in signature_columns:
            # Existing rows have no history. Stamp them with the version already
            # on disk: a device on that version correctly gets nothing, and an
            # older device correctly gets everything. The first delta after this
            # migration is a full resend, and every one after it is small.
            conn.execute(
                "ALTER TABLE signatures ADD COLUMN first_seen_version INTEGER NOT NULL DEFAULT 0"
            )
            row = conn.execute("SELECT version FROM bundle_meta WHERE id = 1").fetchone()
            conn.execute(
                "UPDATE signatures SET first_seen_version = ?",
                (row["version"] if row else 0,),
            )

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
        if detection_columns and "detection_method" not in detection_columns:
            conn.execute(
                "ALTER TABLE detections "
                "ADD COLUMN detection_method TEXT NOT NULL DEFAULT 'signature'"
            )
        if detection_columns and "score" not in detection_columns:
            conn.execute(
                "ALTER TABLE detections ADD COLUMN score INTEGER NOT NULL DEFAULT 100"
            )
        if detection_columns and "reasons_json" not in detection_columns:
            conn.execute(
                "ALTER TABLE detections ADD COLUMN reasons_json TEXT NOT NULL DEFAULT '[]'"
            )

    def _columns(self, conn: sqlite3.Connection, table: str) -> set[str]:
        rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
        return {row["name"] for row in rows}

    def _load_signature_bundle(self, conn: sqlite3.Connection) -> None:
        """Reconcile the on-disk bundle into the table, recording what changed.

        Deliberately not a DELETE-then-INSERT: that would lose the history a
        delta is computed from, and would make every row look new on every
        restart, so every device would re-download the whole bundle forever.
        """
        if not self._signatures_json.exists():
            return

        bundle = json.loads(self._signatures_json.read_text(encoding="utf-8"))
        version = int(bundle["version"])
        row = conn.execute("SELECT version FROM bundle_meta WHERE id = 1").fetchone()
        if row is not None and row["version"] == version:
            return

        incoming = {s["sha256"].lower(): s for s in bundle["signatures"]}
        existing = {
            r["sha256"]: r
            for r in conn.execute(
                "SELECT sha256, md5, name, category, severity FROM signatures"
            ).fetchall()
        }

        # Changed metadata counts as new: the device is holding a stale label
        # and must be told, or it would keep showing the old severity forever.
        touched = [
            s
            for sha, s in incoming.items()
            if sha not in existing or _metadata_differs(existing[sha], s)
        ]
        removed = [sha for sha in existing if sha not in incoming]

        conn.executemany(
            "INSERT INTO signatures (sha256, md5, name, category, severity, first_seen_version) "
            "VALUES (?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(sha256) DO UPDATE SET "
            "md5 = excluded.md5, name = excluded.name, category = excluded.category, "
            "severity = excluded.severity, first_seen_version = excluded.first_seen_version",
            [
                (s["sha256"].lower(), s["md5"], s["name"], s["category"], s["severity"], version)
                for s in touched
            ],
        )

        if removed:
            conn.executemany("DELETE FROM signatures WHERE sha256 = ?", [(s,) for s in removed])
            conn.executemany(
                "INSERT INTO removed_signatures (sha256, removed_in_version) VALUES (?, ?) "
                "ON CONFLICT(sha256) DO UPDATE SET removed_in_version = excluded.removed_in_version",
                [(s, version) for s in removed],
            )

        # A hash that comes back must lose its tombstone, or a device that
        # applies both lists in the wrong order would drop a live signature.
        conn.executemany(
            "DELETE FROM removed_signatures WHERE sha256 = ?",
            [(sha,) for sha in incoming],
        )

        conn.execute(
            "INSERT INTO bundle_meta (id, version) VALUES (1, ?) "
            "ON CONFLICT(id) DO UPDATE SET version = excluded.version",
            (version,),
        )


def _metadata_differs(existing: sqlite3.Row, incoming: dict) -> bool:
    """True when a stored signature's labels no longer match the bundle.

    The hash is the identity, so a changed name/severity is not a new
    signature — but a device holding the old label would keep showing it, so
    the row still has to ride the next delta.
    """
    return (
        existing["md5"] != incoming["md5"]
        or existing["name"] != incoming["name"]
        or existing["category"] != incoming["category"]
        or existing["severity"] != incoming["severity"]
    )
