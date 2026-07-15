from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from app.application.services import SignatureService
from app.infrastructure.sqlite_repositories import SQLiteStore


def _sig(n: int, name: str = "Demo-Trojan", severity: str = "high") -> dict:
    return {
        "md5": f"{n:032x}",
        "sha256": f"{n:064x}",
        "name": name,
        "category": "trojan",
        "severity": severity,
    }


def _sha(n: int) -> str:
    return f"{n:064x}"


class SignatureDeltaTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.json_path = Path(self._tmp.name) / "signatures.json"
        self.store = SQLiteStore(
            db_path=Path(self._tmp.name) / "test.db",
            signatures_json=self.json_path,
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _publish(self, version: int, sigs: list[dict]) -> None:
        """Write a bundle to disk and reload it, as a restart would."""
        self.json_path.write_text(json.dumps({"version": version, "signatures": sigs}))
        self.store.initialize()

    def test_device_on_current_version_gets_nothing(self) -> None:
        self._publish(1, [_sig(1), _sig(2)])

        delta = self.store.get_delta(since=1)

        self.assertEqual(delta.added, [])
        self.assertEqual(delta.removed, [])
        self.assertFalse(delta.full)

    def test_delta_carries_only_the_change(self) -> None:
        """The whole point: adding one hash must not resend the database."""
        self._publish(1, [_sig(1), _sig(2), _sig(3)])
        self._publish(2, [_sig(1), _sig(2), _sig(3), _sig(4)])

        delta = self.store.get_delta(since=1)

        self.assertEqual([s.sha256 for s in delta.added], [_sha(4)])
        self.assertEqual(delta.removed, [])

    def test_removed_signature_is_reported_as_a_tombstone(self) -> None:
        self._publish(1, [_sig(1), _sig(2)])
        self._publish(2, [_sig(1)])

        delta = self.store.get_delta(since=1)

        self.assertEqual(delta.removed, [_sha(2)])
        self.assertEqual(delta.added, [])

    def test_relabelled_signature_rides_the_delta(self) -> None:
        """Same hash, new severity: a device holding the old label must be told."""
        self._publish(1, [_sig(1, severity="high")])
        self._publish(2, [_sig(1, severity="low")])

        delta = self.store.get_delta(since=1)

        self.assertEqual([s.sha256 for s in delta.added], [_sha(1)])
        self.assertEqual(delta.added[0].severity, "low")

    def test_returning_hash_clears_its_tombstone(self) -> None:
        """Re-added after deletion: it must not still be marked for removal, or
        a device applying both lists would drop a live signature."""
        self._publish(1, [_sig(1), _sig(2)])
        self._publish(2, [_sig(1)])
        self._publish(3, [_sig(1), _sig(2)])

        delta = self.store.get_delta(since=2)

        self.assertEqual([s.sha256 for s in delta.added], [_sha(2)])
        self.assertEqual(delta.removed, [])

    def test_unknown_version_falls_back_to_a_full_bundle(self) -> None:
        """Under-sending would leave a device silently missing signatures, so an
        impossible `since` must resend everything rather than nothing."""
        self._publish(1, [_sig(1), _sig(2)])

        for since in (0, 99):
            with self.subTest(since=since):
                delta = self.store.get_delta(since=since)
                self.assertTrue(delta.full)
                self.assertEqual(len(delta.added), 2)

    def test_reload_of_same_version_does_not_churn_history(self) -> None:
        """A restart must not make every row look new; that would resend the
        whole database to every device, forever."""
        self._publish(1, [_sig(1), _sig(2)])
        self.store.initialize()  # same version again, as a restart would

        self.assertEqual(self.store.get_delta(since=1).added, [])

    def test_service_rejects_a_negative_version(self) -> None:
        self._publish(1, [_sig(1)])
        service = SignatureService(self.store)

        with self.assertRaises(ValueError):
            service.delta_since(-1)

    def test_upgrades_a_database_that_predates_delta_support(self) -> None:
        """The pre-delta schema has no first_seen_version and no tombstone table.

        Every other test starts from an empty file, so none of them exercise the
        upgrade path -- which is the only path a real deployment takes, and which
        crashed on startup until the index was moved after the migration.
        """
        db_path = Path(self._tmp.name) / "legacy.db"
        # closing(), not `with sqlite3.connect(...)`: the connection context
        # manager commits but does not close, and Windows will not delete a file
        # that still has an open handle.
        with closing(sqlite3.connect(db_path)) as conn:
            conn.executescript(
                """
                CREATE TABLE signatures (
                    sha256 TEXT PRIMARY KEY,
                    md5 TEXT NOT NULL,
                    name TEXT NOT NULL,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL
                );
                CREATE TABLE bundle_meta (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    version INTEGER NOT NULL
                );
                INSERT INTO bundle_meta (id, version) VALUES (1, 1);
                INSERT INTO signatures VALUES
                    ('%s', 'a', 'Old-Sig', 'trojan', 'high');
                """
                % _sha(1)
            )
            conn.commit()

        self.json_path.write_text(json.dumps({"version": 1, "signatures": [_sig(1)]}))
        legacy = SQLiteStore(db_path=db_path, signatures_json=self.json_path)

        legacy.initialize()  # must not raise

        # The existing row is stamped with the on-disk version, so a device
        # already on v1 is correctly told there is nothing new.
        self.assertEqual(legacy.get_delta(since=1).added, [])
        self.assertEqual(len(legacy.get_bundle().signatures), 1)

    def test_bundle_still_reflects_adds_and_removes(self) -> None:
        self._publish(1, [_sig(1), _sig(2)])
        self._publish(2, [_sig(2), _sig(3)])

        shas = {s.sha256 for s in self.store.get_bundle().signatures}

        self.assertEqual(shas, {_sha(2), _sha(3)})
        self.assertEqual(self.store.get_bundle().version, 2)


if __name__ == "__main__":
    unittest.main()
