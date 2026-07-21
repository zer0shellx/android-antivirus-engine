#!/bin/sh
# Make `docker compose up` work on a fresh clone with no manual setup.
#
# The signing key is a git-ignored secret, so a clone has none. Without a key
# the /signatures bundle is served unsigned and every device rejects it. To keep
# the backend zero-setup AND signed, generate a development key on first boot if
# one isn't already present. A real deployment can mount its own key and point
# AVENGINE_SIGNING_KEY at it, in which case this leaves it untouched.
set -e

KEY_PATH="${AVENGINE_SIGNING_KEY:-/app/signing_key.pem}"

# -s: a non-empty regular file. Guards against both "missing" and the empty
# directory Docker leaves when a file bind mount's source doesn't exist.
if [ ! -s "$KEY_PATH" ]; then
    echo "-------------------------------------------------------------------"
    echo " Sentinel backend: no signing key at $KEY_PATH."
    echo " Generating a DEVELOPMENT key so the backend can sign bundles."
    echo ""
    echo " This dev key won't match the public key baked into a released APK,"
    echo " so the app will reject synced bundles until you run"
    echo "     python signatures/keygen.py"
    echo " and rebuild the app with the matching public key."
    echo "-------------------------------------------------------------------"
    python - "$KEY_PATH" <<'PY'
import sys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

path = sys.argv[1]
key = ec.generate_private_key(ec.SECP256R1())
pem = key.private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption(),
)
with open(path, "wb") as f:
    f.write(pem)
print(f"[entrypoint] wrote development signing key to {path}")
PY
fi

exec "$@"
