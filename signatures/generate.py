"""Generate JSON signature bundles from signatures.yaml.

Outputs:
  - backend/signatures.json              (served by GET /signatures)
  - android-app/app/src/main/assets/signatures.json  (bundled into the app)

Run this after editing signatures.yaml so both consumers stay in sync.
"""

import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
SOURCE = Path(__file__).resolve().parent / "signatures.yaml"
BACKEND_OUT = ROOT / "backend" / "signatures.json"
ANDROID_OUT = ROOT / "android-app" / "app" / "src" / "main" / "assets" / "signatures.json"
MD5_RE = re.compile(r"^[0-9a-fA-F]{32}$")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def main() -> None:
    with SOURCE.open("r", encoding="utf-8") as f:
        data = yaml.safe_load(f)

    signatures = data["signatures"]
    for entry in signatures:
        if not _valid_hash(entry.get("md5"), MD5_RE, "dummy-md5-"):
            print(f"error: '{entry['name']}' has an invalid md5", file=sys.stderr)
            sys.exit(1)
        if not _valid_hash(entry.get("sha256"), SHA256_RE, "dummy-"):
            print(f"error: '{entry['name']}' has an invalid sha256", file=sys.stderr)
            sys.exit(1)

    bundle = {
        "version": data["version"],
        "signatures": signatures,
    }

    for out_path in (BACKEND_OUT, ANDROID_OUT):
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {out_path.relative_to(ROOT)}")


def _valid_hash(value: str | None, regex: re.Pattern[str], demo_prefix: str) -> bool:
    if not value:
        return False
    return bool(regex.match(value) or value.startswith(demo_prefix))


if __name__ == "__main__":
    main()
