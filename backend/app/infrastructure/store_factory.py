"""Chooses the storage backend from the environment.

SQLite is the default: zero setup, one file, right for a laptop or a demo.
A deployment sets DATABASE_URL to a Postgres DSN and gets the Postgres store
instead, with no code change anywhere above this line -- both satisfy the same
repository protocol, so the API neither knows nor cares which it holds.
"""

from __future__ import annotations

import os
from pathlib import Path


def create_store(signatures_json: Path, db_path: Path):
    dsn = os.getenv("DATABASE_URL", "").strip()
    if dsn.startswith("postgres"):
        from app.infrastructure.postgres_repositories import PostgresStore

        return PostgresStore(dsn=dsn, signatures_json=signatures_json)

    from app.infrastructure.sqlite_repositories import SQLiteStore

    return SQLiteStore(db_path=db_path, signatures_json=signatures_json)
