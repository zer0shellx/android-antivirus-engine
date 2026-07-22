from __future__ import annotations

import base64
import importlib
import json
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

RULE = {
    "id": "ALPHA",
    "name": "Alpha",
    "category": "trojan",
    "severity": "medium",
    "score": 30,
    "description": "A rule used to exercise the heuristic endpoint in tests.",
    "permissions_any": ["SMS"],
}


class HeuristicEndpointTests(unittest.TestCase):
    """Covers GET /heuristics.

    Rules decide what counts as malicious, so this channel is a way to switch
    the scanner off from the network if it is not signed: hand a device a
    bundle that scores everything zero and every scan comes back clean, with
    the app still reporting the device protected. These tests are mostly about
    that -- that the response is signed, and that the signature covers the
    whole of what the device will act on.
    """

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)

        self.key = ec.generate_private_key(ec.SECP256R1())
        key_path = root / "signing_key.pem"
        key_path.write_bytes(
            self.key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

        self.heuristics = root / "heuristics.json"
        self.heuristics.write_text(
            json.dumps({"version": 7, "rules": [RULE]}), encoding="utf-8"
        )

        self.env = {
            "AVENGINE_SIGNING_KEY": str(key_path),
            "AVENGINE_HEURISTICS": str(self.heuristics),
            "AVENGINE_DB_PATH": str(root / "test.db"),
            "AVENGINE_SIGNATURES": str(root / "signatures.json"),
        }
        (root / "signatures.json").write_text(
            json.dumps({"version": 1, "signatures": []}), encoding="utf-8"
        )

    def _client(self, **overrides: str) -> TestClient:
        """A fresh app, since the module reads its paths at import time."""
        import os

        env = {**self.env, **overrides}
        self.saved = {k: os.environ.get(k) for k in env}
        os.environ.update(env)

        def restore() -> None:
            for k, v in self.saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

        self.addCleanup(restore)

        from app.presentation import api as api_module

        importlib.reload(api_module)
        return TestClient(api_module.create_app())

    def _verify(self, body: bytes, signature_b64: str) -> None:
        self.key.public_key().verify(
            base64.b64decode(signature_b64), body, ec.ECDSA(hashes.SHA256())
        )

    def test_serves_the_rule_bundle(self) -> None:
        response = self._client().get("/heuristics")

        self.assertEqual(200, response.status_code)
        payload = response.json()
        self.assertEqual(7, payload["version"])
        self.assertEqual(["ALPHA"], [r["id"] for r in payload["rules"]])

    def test_response_is_signed(self) -> None:
        response = self._client().get("/heuristics")

        signature = response.headers.get("X-Signature")
        self.assertIsNotNone(signature, "an unsigned rule bundle is unusable")
        # Verify the exact bytes received, which is what the device checks.
        self._verify(response.content, signature)

    def test_signature_covers_the_revocation_list(self) -> None:
        """The kill switch has to be inside the signed body.

        If revocations travelled outside the signature, anyone able to strip a
        header could keep a withdrawn rule alive on every device -- which is
        exactly the rule we already know is misbehaving.
        """
        client = self._client(AVENGINE_REVOKED_RULES="ALPHA")

        response = client.get("/heuristics")
        payload = response.json()

        self.assertEqual(["ALPHA"], payload["revoked"])
        self._verify(response.content, response.headers["X-Signature"])

    def test_revocation_list_is_present_even_when_empty(self) -> None:
        """A device must tell "nothing revoked" from "no revocation support"."""
        response = self._client().get("/heuristics")

        self.assertIn("revoked", response.json())
        self.assertEqual([], response.json()["revoked"])

    def test_tampering_breaks_verification(self) -> None:
        response = self._client().get("/heuristics")
        tampered = response.content.replace(b'"score": 30', b'"score": 0')

        with self.assertRaises(Exception):
            self._verify(tampered, response.headers["X-Signature"])

    def test_missing_bundle_fails_loudly(self) -> None:
        """Serving nothing beats serving something a device would act on."""
        self.heuristics.unlink()

        response = self._client().get("/heuristics")

        self.assertEqual(503, response.status_code)

    def test_directory_at_signing_key_path_does_not_crash_startup(self) -> None:
        """A missing Docker bind source used to become a directory here."""
        key_path = Path(self.env["AVENGINE_SIGNING_KEY"])
        key_path.unlink()
        key_path.mkdir()

        client = self._client()

        self.assertEqual(200, client.get("/health").status_code)
        self.assertIsNone(client.get("/heuristics").headers.get("X-Signature"))


if __name__ == "__main__":
    unittest.main()
