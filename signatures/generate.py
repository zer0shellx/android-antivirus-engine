"""Generate JSON signature bundles from signatures.yaml.

Outputs:
  - backend/signatures.json              (served by GET /signatures)
  - android-app/app/src/main/assets/signatures.json  (bundled into the app)

Run this after editing signatures.yaml so both consumers stay in sync.
"""

import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
SOURCE = Path(__file__).resolve().parent / "signatures.yaml"
BACKEND_OUT = ROOT / "backend" / "signatures.json"
ANDROID_OUT = ROOT / "android-app" / "app" / "src" / "main" / "assets" / "signatures.json"


def main() -> None:
    with SOURCE.open("r", encoding="utf-8") as f:
        data = yaml.safe_load(f)

    signatures = data["signatures"]
    for entry in signatures:
        if len(entry["sha256"]) != 64:
            print(f"error: '{entry['name']}' has an invalid sha256 length", file=sys.stderr)
            sys.exit(1)

    bundle = {
        "version": data["version"],
        "signatures": signatures,
    }

    for out_path in (BACKEND_OUT, ANDROID_OUT):
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {out_path.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
