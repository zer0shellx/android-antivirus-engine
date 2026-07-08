"""SQLite storage for the prototype: signature bundle + detection telemetry.

Kept deliberately simple (stdlib sqlite3, no ORM) since the prototype only
needs two small tables. Swap for a real database once this grows past a
single-instance demo.
"""

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

DB_PATH = Path(__file__).resolve().parent / "avengine.db"
SIGNATURES_JSON = Path(__file__).resolve().parent / "signatures.json"

SCHEMA = """
CREATE TABLE IF NOT EXISTS signatures (
    sha256 TEXT PRIMARY KEY,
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
    sha256 TEXT NOT NULL,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    verdict TEXT NOT NULL,
    reported_at TEXT NOT NULL
);
"""


@contextmanager
def get_conn() -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    with get_conn() as conn:
        conn.executescript(SCHEMA)
        load_signature_bundle(conn)


def load_signature_bundle(conn: sqlite3.Connection) -> None:
    """Seed/refresh the signatures table from signatures.json.

    Re-runs on every startup so editing signatures.yaml + generate.py and
    restarting the server is enough to pick up changes -- no manual DB
    migration needed for a prototype.
    """
    if not SIGNATURES_JSON.exists():
        return

    bundle = json.loads(SIGNATURES_JSON.read_text(encoding="utf-8"))
    row = conn.execute("SELECT version FROM bundle_meta WHERE id = 1").fetchone()
    if row is not None and row["version"] == bundle["version"]:
        return

    conn.execute("DELETE FROM signatures")
    conn.executemany(
        "INSERT INTO signatures (sha256, name, category, severity) VALUES (?, ?, ?, ?)",
        [
            (s["sha256"], s["name"], s["category"], s["severity"])
            for s in bundle["signatures"]
        ],
    )
    conn.execute(
        "INSERT INTO bundle_meta (id, version) VALUES (1, ?) "
        "ON CONFLICT(id) DO UPDATE SET version = excluded.version",
        (bundle["version"],),
    )


def get_signature_bundle() -> dict:
    with get_conn() as conn:
        version_row = conn.execute("SELECT version FROM bundle_meta WHERE id = 1").fetchone()
        rows = conn.execute("SELECT sha256, name, category, severity FROM signatures").fetchall()
        return {
            "version": version_row["version"] if version_row else 0,
            "signatures": [dict(r) for r in rows],
        }


def insert_detection(detection: dict) -> int:
    with get_conn() as conn:
        cur = conn.execute(
            "INSERT INTO detections "
            "(device_id, sha256, name, category, severity, verdict, reported_at) "
            "VALUES (:device_id, :sha256, :name, :category, :severity, :verdict, :reported_at)",
            detection,
        )
        return cur.lastrowid


def list_detections(limit: int = 100) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT id, device_id, sha256, name, category, severity, verdict, reported_at "
            "FROM detections ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]
