from __future__ import annotations

import importlib
import os
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app.infrastructure.auth import Principal, TenantAuth


class PrincipalTests(unittest.TestCase):
    def test_role_ranking_is_at_least(self) -> None:
        admin = Principal("acme", "admin")
        operator = Principal("acme", "operator")
        device = Principal("acme", "device")

        # An admin satisfies every lesser requirement.
        self.assertTrue(admin.can("admin"))
        self.assertTrue(admin.can("operator"))
        self.assertTrue(admin.can("device"))
        # A device satisfies only its own.
        self.assertTrue(device.can("device"))
        self.assertFalse(device.can("operator"))
        self.assertFalse(operator.can("admin"))


class TenantAuthTests(unittest.TestCase):
    def setUp(self) -> None:
        self._saved = {
            k: os.environ.get(k)
            for k in ("AVENGINE_API_KEYS", "AVENGINE_ADMIN_KEY", "AVENGINE_API_KEY")
        }
        self.addCleanup(self._restore)
        for k in self._saved:
            os.environ.pop(k, None)

    def _restore(self) -> None:
        for k, v in self._saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def test_open_when_nothing_configured(self) -> None:
        self.assertFalse(TenantAuth.from_env().configured)

    def test_rich_keys_parse_into_principals(self) -> None:
        os.environ["AVENGINE_API_KEYS"] = (
            '[{"key":"k-admin","tenant":"acme","role":"admin"},'
            ' {"key":"k-view","tenant":"acme","role":"operator"},'
            ' {"key":"k-dev","tenant":"beta","role":"device"}]'
        )
        auth = TenantAuth.from_env()

        self.assertTrue(auth.configured)
        self.assertEqual("admin", auth.principal_for("k-admin").role)
        self.assertEqual("beta", auth.principal_for("k-dev").tenant)
        self.assertIsNone(auth.principal_for("nope"))

    def test_legacy_keys_still_map_to_roles(self) -> None:
        os.environ["AVENGINE_ADMIN_KEY"] = "legacy-admin"
        os.environ["AVENGINE_API_KEY"] = "legacy-op"
        auth = TenantAuth.from_env()

        self.assertEqual("admin", auth.principal_for("legacy-admin").role)
        self.assertEqual("operator", auth.principal_for("legacy-op").role)

    def test_a_bad_role_falls_back_to_operator(self) -> None:
        os.environ["AVENGINE_API_KEYS"] = '[{"key":"k","role":"superuser"}]'
        self.assertEqual("operator", TenantAuth.from_env().principal_for("k").role)

    def test_malformed_config_fails_closed(self) -> None:
        os.environ["AVENGINE_API_KEYS"] = "{not json"
        # Must not crash; just yields no rich keys.
        self.assertFalse(TenantAuth.from_env().configured)


class RbacEndpointTests(unittest.TestCase):
    """Roles enforced at the HTTP edge, end to end."""

    def _client(self) -> TestClient:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        (root / "signatures.json").write_text('{"version": 0, "signatures": []}', encoding="utf-8")

        env = {
            "AVENGINE_API_KEYS": (
                '[{"key":"admin-key","tenant":"acme","role":"admin"},'
                ' {"key":"view-key","tenant":"acme","role":"operator"},'
                ' {"key":"dev-key","tenant":"acme","role":"device"}]'
            ),
            "AVENGINE_DB_PATH": str(root / "t.db"),
            "AVENGINE_SIGNATURES": str(root / "signatures.json"),
            "AVENGINE_FEED_INTERVAL_HOURS": "0",
        }
        saved = {k: os.environ.get(k) for k in env}
        os.environ.update(env)

        def restore() -> None:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

        self.addCleanup(restore)
        from app.presentation import api as api_module

        importlib.reload(api_module)
        return TestClient(api_module.create_app())

    def test_no_key_is_rejected_when_auth_is_on(self) -> None:
        with self._client() as client:
            self.assertEqual(401, client.get("/stats").status_code)

    def test_operator_can_read_but_not_ingest(self) -> None:
        with self._client() as client:
            self.assertEqual(200, client.get("/stats", headers={"X-API-Key": "view-key"}).status_code)
            # Ingest is admin-only: an operator is forbidden, not merely unknown.
            self.assertEqual(
                403, client.post("/admin/ingest", headers={"X-API-Key": "view-key"}).status_code
            )

    def test_device_can_only_report(self) -> None:
        with self._client() as client:
            # A device key cannot read the whole fleet's detections.
            self.assertEqual(
                403, client.get("/stats", headers={"X-API-Key": "dev-key"}).status_code
            )

    def test_admin_can_do_everything(self) -> None:
        with self._client() as client:
            self.assertEqual(200, client.get("/stats", headers={"X-API-Key": "admin-key"}).status_code)
            # Admin reaches ingest; 503 (no feed) proves it passed the role gate.
            self.assertEqual(
                503, client.post("/admin/ingest", headers={"X-API-Key": "admin-key"}).status_code
            )


if __name__ == "__main__":
    unittest.main()
