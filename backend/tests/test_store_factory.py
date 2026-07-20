from __future__ import annotations

import os
import unittest
from pathlib import Path

from app.infrastructure.postgres_repositories import PostgresStore
from app.infrastructure.sqlite_repositories import SQLiteStore
from app.infrastructure.store_factory import create_store


class StoreFactoryTests(unittest.TestCase):
    """The backend picks its storage from the environment, nothing else."""

    def setUp(self) -> None:
        self._saved = os.environ.get("DATABASE_URL")
        self.addCleanup(self._restore)

    def _restore(self) -> None:
        if self._saved is None:
            os.environ.pop("DATABASE_URL", None)
        else:
            os.environ["DATABASE_URL"] = self._saved

    def test_sqlite_is_the_default(self) -> None:
        os.environ.pop("DATABASE_URL", None)

        store = create_store(Path("signatures.json"), Path("x.db"))

        self.assertIsInstance(store, SQLiteStore)

    def test_a_postgres_url_selects_postgres(self) -> None:
        os.environ["DATABASE_URL"] = "postgresql://u:p@db:5432/avengine"

        store = create_store(Path("signatures.json"), Path("x.db"))

        self.assertIsInstance(store, PostgresStore)

    def test_a_blank_url_falls_back_to_sqlite(self) -> None:
        # An empty or whitespace value is "not configured", not "Postgres".
        os.environ["DATABASE_URL"] = "   "

        store = create_store(Path("signatures.json"), Path("x.db"))

        self.assertIsInstance(store, SQLiteStore)

    def test_both_stores_satisfy_the_same_repository_surface(self) -> None:
        # The API depends on this method set; both stores must expose it, or
        # swapping the backend by env would fail at runtime rather than here.
        required = {
            "initialize", "get_bundle", "get_delta", "add_signatures",
            "get_stats", "add", "recent", "device_statuses",
        }
        for cls in (SQLiteStore, PostgresStore):
            missing = required - set(dir(cls))
            self.assertEqual(set(), missing, f"{cls.__name__} is missing {missing}")


if __name__ == "__main__":
    unittest.main()
