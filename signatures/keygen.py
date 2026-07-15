"""Generate the ECDSA P-256 keypair that signs signature bundles.

The backend signs every `GET /signatures` response with the private key; the
Android app verifies it with the public key baked into the APK. Without this,
anyone able to intercept the connection can feed the scanner forged
definitions — including ones that mark real malware clean.

    python signatures/keygen.py            # generate (refuses to overwrite)
    python signatures/keygen.py --force    # rotate to a fresh keypair

Writes:
    backend/signing_key.pem                 private key  (gitignored, never commit)
    android-app/app/src/main/assets/signing_key.pub   public key (ships in the APK)

Rotating the key means every device must ship a new APK before it can sync
again, so only --force when the private key is compromised.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

REPO = Path(__file__).resolve().parents[1]
PRIVATE_KEY = REPO / "backend" / "signing_key.pem"
PUBLIC_KEY = REPO / "android-app" / "app" / "src" / "main" / "assets" / "signing_key.pub"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--force",
        action="store_true",
        help="overwrite an existing keypair (invalidates every deployed APK)",
    )
    args = parser.parse_args()

    if PRIVATE_KEY.exists() and not args.force:
        print(f"refusing to overwrite {PRIVATE_KEY}\nuse --force to rotate the key")
        return 1

    private_key = ec.generate_private_key(ec.SECP256R1())

    PRIVATE_KEY.parent.mkdir(parents=True, exist_ok=True)
    PRIVATE_KEY.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    # Best-effort on Windows, which ignores the mode; the .gitignore entry is
    # what actually keeps this key out of the repo.
    PRIVATE_KEY.chmod(0o600)

    public_der = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    PUBLIC_KEY.parent.mkdir(parents=True, exist_ok=True)
    PUBLIC_KEY.write_bytes(
        private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )

    key_id = hashlib.sha256(public_der).hexdigest()[:16]
    print(f"key id      {key_id}")
    print(f"private key {PRIVATE_KEY}   (never commit this)")
    print(f"public key  {PUBLIC_KEY}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
