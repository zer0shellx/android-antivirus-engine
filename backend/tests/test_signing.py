from __future__ import annotations

import base64
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from app.infrastructure.signing import BundleSigner

PAYLOAD = b'{"version":3,"signatures":[]}'


def _public_key_of(signer_key: ec.EllipticCurvePrivateKey) -> ec.EllipticCurvePublicKey:
    """Round-trip through PEM the way the app loads its bundled public key."""
    pem = signer_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return serialization.load_pem_public_key(pem)


def _private_pem(key) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


class BundleSignerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.signer = BundleSigner(self.key)

    def _verify(self, public_key, payload: bytes, signature_b64: str) -> None:
        public_key.verify(
            base64.b64decode(signature_b64), payload, ec.ECDSA(hashes.SHA256())
        )

    def test_signature_verifies_with_matching_public_key(self) -> None:
        signature = self.signer.sign_b64(PAYLOAD)

        # Does not raise == the device would accept this bundle.
        self._verify(_public_key_of(self.key), PAYLOAD, signature)

    def test_tampered_payload_is_rejected(self) -> None:
        """The whole point: a MITM editing the bundle must not pass."""
        signature = self.signer.sign_b64(PAYLOAD)
        forged = PAYLOAD.replace(b'"signatures":[]', b'"signatures":[{"evil":1}]')

        with self.assertRaises(Exception):
            self._verify(_public_key_of(self.key), forged, signature)

    def test_signature_from_another_key_is_rejected(self) -> None:
        """An attacker signing with their own key must not pass either."""
        attacker = BundleSigner(ec.generate_private_key(ec.SECP256R1()))
        signature = attacker.sign_b64(PAYLOAD)

        with self.assertRaises(Exception):
            self._verify(_public_key_of(self.key), PAYLOAD, signature)

    def test_key_id_is_stable_and_distinguishes_keys(self) -> None:
        self.assertEqual(self.signer.key_id, BundleSigner(self.key).key_id)
        self.assertNotEqual(
            self.signer.key_id,
            BundleSigner(ec.generate_private_key(ec.SECP256R1())).key_id,
        )

    def test_from_pem_file_loads_a_p256_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "key.pem"
            path.write_bytes(_private_pem(self.key))

            self.assertEqual(BundleSigner.from_pem_file(path).key_id, self.signer.key_id)

    def test_from_pem_file_rejects_non_p256_curve(self) -> None:
        """A P-384 key would sign fine here but break every client below API 33,
        where Android's JCA only speaks P-256. Fail at load, not on device."""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "p384.pem"
            path.write_bytes(_private_pem(ec.generate_private_key(ec.SECP384R1())))

            with self.assertRaises(TypeError):
                BundleSigner.from_pem_file(path)

    def test_from_pem_file_rejects_non_ec_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "rsa.pem"
            path.write_bytes(
                _private_pem(rsa.generate_private_key(public_exponent=65537, key_size=2048))
            )

            with self.assertRaises(TypeError):
                BundleSigner.from_pem_file(path)


if __name__ == "__main__":
    unittest.main()
