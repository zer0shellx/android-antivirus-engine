"""PostgreSQL storage, the deployment-grade backing the brief names for D3.

A faithful port of the SQLite store's behaviour -- same tables, same delta
history, same "reconcile the bundle, do not wipe and reload" discipline -- in
Postgres dialect. The SQLite store stays the zero-setup default for a laptop;
this is what a real deployment points at, selected by a DATABASE_URL.

The legacy-column migration the SQLite store carries is deliberately absent: it
exists only to upgrade databases that predate a column, and a Postgres
deployment starts on the current schema, so there is nothing to migrate.

psycopg is imported lazily, inside the methods, so the backend runs on SQLite
with no Postgres driver installed at all -- the import cost is paid only by a
deployment that actually chose Postgres.
"""

from __future__ import annotations

import json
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
    first_seen_version INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS removed_signatures (
    sha256 TEXT PRIMARY KEY,
    removed_in_version INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS bundle_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    version INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS detections (
    id BIGSERIAL PRIMARY KEY,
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
CREATE INDEX IF NOT EXISTS idx_signatures_first_seen ON signatures (first_seen_version);
CREATE INDEX IF NOT EXISTS idx_removed_version ON removed_signatures (removed_in_version);
"""


def _metadata_differs(existing: dict, incoming: dict) -> bool:
    return (
        existing["md5"] != incoming["md5"]
        or existing["name"] != incoming["name"]
        or existing["category"] != incoming["category"]
        or existing["severity"] != incoming["severity"]
    )


class PostgresStore:
    def __init__(self, dsn: str, signatures_json: Path) -> None:
        self._dsn = dsn
        self._signatures_json = signatures_json

    @contextmanager
    def _connect(self) -> Iterator:
        import psycopg
        from psycopg.rows import dict_row

        conn = psycopg.connect(self._dsn, row_factory=dict_row)
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def initialize(self) -> None:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(SCHEMA)
            self._load_signature_bundle(conn)

    def get_bundle(self) -> SignatureBundle:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT version FROM bundle_meta WHERE id = 1")
            version_row = cur.fetchone()
            cur.execute(
                "SELECT md5, sha256, name, category, severity FROM signatures ORDER BY name"
            )
            rows = cur.fetchall()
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
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT sha256 FROM signatures")
            existing = {r["sha256"] for r in cur.fetchall()}
            fresh = [s for s in signatures if s.sha256.lower() not in existing]
            if not fresh:
                cur.execute("SELECT version FROM bundle_meta WHERE id = 1")
                row = cur.fetchone()
                return IngestResult(added=0, version=row["version"] if row else 0)

            cur.execute("SELECT version FROM bundle_meta WHERE id = 1")
            row = cur.fetchone()
            new_version = (row["version"] if row else 0) + 1

            cur.executemany(
                "INSERT INTO signatures "
                "(sha256, md5, name, category, severity, first_seen_version) "
                "VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT (sha256) DO NOTHING",
                [
                    (s.sha256.lower(), s.md5, s.name, s.category, s.severity, new_version)
                    for s in fresh
                ],
            )
            cur.executemany(
                "DELETE FROM removed_signatures WHERE sha256 = %s",
                [(s.sha256.lower(),) for s in fresh],
            )
            cur.execute(
                "INSERT INTO bundle_meta (id, version) VALUES (1, %s) "
                "ON CONFLICT (id) DO UPDATE SET version = EXCLUDED.version",
                (new_version,),
            )
            return IngestResult(added=len(fresh), version=new_version)

    def get_stats(self) -> FleetStats:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT version FROM bundle_meta WHERE id = 1")
            version_row = cur.fetchone()
            cur.execute("SELECT COUNT(*) c FROM signatures")
            sig_count = cur.fetchone()["c"]
            cur.execute("SELECT COUNT(DISTINCT device_id) c FROM detections")
            device_count = cur.fetchone()["c"]
            cur.execute("SELECT COUNT(*) c FROM detections")
            det_count = cur.fetchone()["c"]
            cur.execute("SELECT COUNT(*) c FROM detections WHERE verdict = 'quarantined'")
            quar = cur.fetchone()["c"]
            cur.execute("SELECT severity, COUNT(*) c FROM detections GROUP BY severity")
            by_sev = {r["severity"]: r["c"] for r in cur.fetchall()}
            cur.execute(
                "SELECT category, COUNT(*) c FROM detections "
                "GROUP BY category ORDER BY c DESC LIMIT 8"
            )
            by_cat = {r["category"]: r["c"] for r in cur.fetchall()}
            return FleetStats(
                signature_version=version_row["version"] if version_row else 0,
                signature_count=sig_count,
                device_count=device_count,
                detection_count=det_count,
                quarantined_count=quar,
                by_severity=by_sev,
                by_category=by_cat,
            )

    def get_delta(self, since: int) -> SignatureDelta:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT version FROM bundle_meta WHERE id = 1")
            row = cur.fetchone()
            current = row["version"] if row else 0

            if since < 1 or since > current:
                bundle = self.get_bundle()
                return SignatureDelta(
                    version=bundle.version, added=bundle.signatures, removed=[], full=True
                )

            cur.execute(
                "SELECT md5, sha256, name, category, severity FROM signatures "
                "WHERE first_seen_version > %s ORDER BY name",
                (since,),
            )
            added = [
                Signature(
                    md5=r["md5"],
                    sha256=r["sha256"],
                    name=r["name"],
                    category=r["category"],
                    severity=r["severity"],
                )
                for r in cur.fetchall()
            ]
            cur.execute(
                "SELECT sha256 FROM removed_signatures WHERE removed_in_version > %s",
                (since,),
            )
            removed = [r["sha256"] for r in cur.fetchall()]
            return SignatureDelta(version=current, added=added, removed=removed, full=False)

    def add(self, detection: Detection) -> int:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                "INSERT INTO detections "
                "(device_id, md5, sha256, file_name, matched_hash_type, detection_method, "
                "name, category, severity, score, reasons_json, verdict, reported_at) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id",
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
            return int(cur.fetchone()["id"])

    def recent(self, limit: int) -> list[DetectionRecord]:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT id, device_id, md5, sha256, file_name, matched_hash_type, "
                "detection_method, name, category, severity, score, reasons_json, "
                "verdict, reported_at FROM detections ORDER BY id DESC LIMIT %s",
                (limit,),
            )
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
                for row in cur.fetchall()
            ]

    def device_statuses(self, limit: int) -> list[DeviceStatus]:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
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
                GROUP BY d.device_id, latest.reported_at, latest.verdict, latest.name, latest.id
                ORDER BY latest.id DESC
                LIMIT %s
                """,
                (limit,),
            )
            return [
                DeviceStatus(
                    device_id=row["device_id"],
                    detections=row["detections"],
                    last_seen_at=datetime.fromisoformat(row["last_seen_at"]),
                    last_verdict=row["last_verdict"],
                    last_threat=row["last_threat"],
                )
                for row in cur.fetchall()
            ]

    def _load_signature_bundle(self, conn) -> None:
        """Reconcile the on-disk bundle into the table, recording what changed.

        The same discipline as the SQLite store: not a wipe-and-reload, or every
        restart would look like a full change set and every device would
        re-download the whole bundle forever.
        """
        if not self._signatures_json.exists():
            return

        bundle = json.loads(self._signatures_json.read_text(encoding="utf-8"))
        version = int(bundle["version"])

        with conn.cursor() as cur:
            cur.execute("SELECT version FROM bundle_meta WHERE id = 1")
            row = cur.fetchone()
            if row is not None and row["version"] == version:
                return

            incoming = {s["sha256"].lower(): s for s in bundle["signatures"]}
            cur.execute("SELECT sha256, md5, name, category, severity FROM signatures")
            existing = {r["sha256"]: r for r in cur.fetchall()}

            touched = [
                s
                for sha, s in incoming.items()
                if sha not in existing or _metadata_differs(existing[sha], s)
            ]
            removed = [sha for sha in existing if sha not in incoming]

            cur.executemany(
                "INSERT INTO signatures "
                "(sha256, md5, name, category, severity, first_seen_version) "
                "VALUES (%s, %s, %s, %s, %s, %s) "
                "ON CONFLICT (sha256) DO UPDATE SET "
                "md5 = EXCLUDED.md5, name = EXCLUDED.name, category = EXCLUDED.category, "
                "severity = EXCLUDED.severity, first_seen_version = EXCLUDED.first_seen_version",
                [
                    (s["sha256"].lower(), s["md5"], s["name"], s["category"], s["severity"], version)
                    for s in touched
                ],
            )
            if removed:
                cur.executemany(
                    "DELETE FROM signatures WHERE sha256 = %s", [(s,) for s in removed]
                )
                cur.executemany(
                    "INSERT INTO removed_signatures (sha256, removed_in_version) VALUES (%s, %s) "
                    "ON CONFLICT (sha256) DO UPDATE SET removed_in_version = EXCLUDED.removed_in_version",
                    [(s, version) for s in removed],
                )
            # A hash that comes back loses its tombstone.
            cur.executemany(
                "DELETE FROM removed_signatures WHERE sha256 = %s",
                [(sha,) for sha in incoming if sha in {r for r in removed}],
            )
            cur.execute(
                "INSERT INTO bundle_meta (id, version) VALUES (1, %s) "
                "ON CONFLICT (id) DO UPDATE SET version = EXCLUDED.version",
                (version,),
            )
