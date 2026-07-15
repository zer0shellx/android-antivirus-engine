"""Generate JSON signature bundles from signatures.yaml (+ imported.json).

Sources, merged in order:
  - signatures.yaml   curated, hand-edited definitions (EICAR + demo entries)
  - imported.json     bulk MalwareBazaar feed, written by import_bazaar.py
                      (optional — skipped when absent)

Curated entries win on a hash collision, so a hand-written name/severity is
never overwritten by an imported one.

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
HERE = Path(__file__).resolve().parent
SOURCE = HERE / "signatures.yaml"
IMPORTED = HERE / "imported.json"
BACKEND_OUT = ROOT / "backend" / "signatures.json"
ANDROID_OUT = ROOT / "android-app" / "app" / "src" / "main" / "assets" / "signatures.json"
MD5_RE = re.compile(r"^[0-9a-fA-F]{32}$")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def main() -> None:
    with SOURCE.open("r", encoding="utf-8") as f:
        data = yaml.safe_load(f)

    curated = data["signatures"]
    for entry in curated:
        _validate(entry)

    signatures = list(curated)
    if IMPORTED.exists():
        seen = {e["sha256"].lower() for e in curated}
        imported = json.loads(IMPORTED.read_text(encoding="utf-8"))["signatures"]
        added = 0
        for entry in imported:
            _validate(entry)
            sha256 = entry["sha256"].lower()
            if sha256 in seen:
                continue
            seen.add(sha256)
            signatures.append(entry)
            added += 1
        print(f"merged {added} imported signatures from {IMPORTED.name}")
    else:
        print(f"no {IMPORTED.name} found; using curated signatures only")

    bundle = {
        "version": data["version"],
        "signatures": signatures,
    }

    for out_path in (BACKEND_OUT, ANDROID_OUT):
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
        size_mb = out_path.stat().st_size / 1e6
        print(f"wrote {out_path.relative_to(ROOT)} ({len(signatures)} signatures, {size_mb:.1f} MB)")


def _validate(entry: dict) -> None:
    if not _valid_hash(entry.get("md5"), MD5_RE, "dummy-md5-"):
        print(f"error: '{entry.get('name')}' has an invalid md5", file=sys.stderr)
        sys.exit(1)
    if not _valid_hash(entry.get("sha256"), SHA256_RE, "dummy-"):
        print(f"error: '{entry.get('name')}' has an invalid sha256", file=sys.stderr)
        sys.exit(1)


def _valid_hash(value: str | None, regex: re.Pattern[str], demo_prefix: str) -> bool:
    if not value:
        return False
    return bool(regex.match(value) or value.startswith(demo_prefix))


if __name__ == "__main__":
    main()
