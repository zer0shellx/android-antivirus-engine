from __future__ import annotations

import base64
import hashlib
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


class BundleSigner:
    """Signs signature-bundle bytes with ECDSA P-256 / SHA-256.

    The device holds the matching public key in its APK and verifies the exact
    response bytes before trusting a bundle, so a network attacker cannot swap
    in forged definitions (e.g. one that marks real malware clean).

    P-256 rather than Ed25519 because the Android client supports API 24+, and
    Ed25519 only reaches the platform JCA at API 33. The DER signature this
    produces is what Java's "SHA256withECDSA" expects.
    """

    def __init__(self, private_key: ec.EllipticCurvePrivateKey) -> None:
        self._key = private_key
        self.key_id = _key_id(private_key.public_key())

    @classmethod
    def from_pem_file(cls, path: Path) -> "BundleSigner":
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey):
            raise TypeError(f"{path} is not an EC private key")
        if not isinstance(key.curve, ec.SECP256R1):
            raise TypeError(f"{path} must use the P-256 curve, got {key.curve.name}")
        return cls(key)

    def sign_b64(self, payload: bytes) -> str:
        """Base64 DER signature over the exact bytes served to the device."""
        return base64.b64encode(
            self._key.sign(payload, ec.ECDSA(hashes.SHA256()))
        ).decode("ascii")


def _key_id(public_key: ec.EllipticCurvePublicKey) -> str:
    """Short stable id for a public key, so a device can tell which key signed."""
    der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest()[:16]
