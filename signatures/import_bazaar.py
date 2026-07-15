"""Import Android malware hashes from MalwareBazaar into imported.json.

MalwareBazaar (abuse.ch) publishes a free dump of every sample it has
catalogued, with SHA-256 / MD5, file type, and signature family. This script
downloads that dump, keeps the Android-relevant rows (apk/dex/jar), and writes
them to `imported.json` — the bulk feed that `generate.py` merges with the
curated `signatures.yaml`.

Usage:
    python import_bazaar.py                 # all Android samples (~13k)
    python import_bazaar.py --limit 5000    # cap the number imported
    python import_bazaar.py --types apk,dex # narrow the file types
    python import_bazaar.py --keep-download # reuse full.zip on the next run

Then run `python generate.py` to regenerate the JSON consumed by the backend
and bundled into the app. Requires: pip install requests

Why the CSV dump and not the REST API: the `get_recent` endpoint caps at the
1000 most recent samples (overwhelmingly Windows exe/dll), which yields only a
handful of APKs per call and cannot populate a real database. The dump is the
only endpoint that returns the full Android corpus. It also needs no auth key,
whereas mb-api.abuse.ch now rejects unauthenticated queries with HTTP 401.

Only hashes and metadata are downloaded — never malware samples.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import sys
import zipfile
from pathlib import Path

try:
    import requests
except ImportError:
    print("error: pip install requests", file=sys.stderr)
    sys.exit(1)

HERE = Path(__file__).resolve().parent
OUT = HERE / "imported.json"
DUMP_URL = "https://bazaar.abuse.ch/export/csv/full/"
DUMP_CACHE = HERE / "full.zip"

# apk/dex are Android proper; jar is JVM bytecode that shows up in Android
# droppers. Generic `zip` is deliberately excluded — MalwareBazaar holds ~59k
# of them and they are mostly not Android, so including them would inflate the
# signature count without improving Android detection.
DEFAULT_TYPES = "apk,dex,jar"

# CSV columns (see the dump's own header comment):
# first_seen, sha256, md5, sha1, reporter, file_name, file_type_guess, mime, signature, ...
COL_SHA256, COL_MD5, COL_FILE_NAME, COL_TYPE, COL_SIGNATURE = 1, 2, 5, 6, 8

# Map MalwareBazaar signature families / tags to our coarse categories.
CATEGORY_HINTS = {
    "trojan": "trojan",
    "banker": "trojan",
    "ransom": "trojan",
    "dropper": "trojan",
    "spy": "spyware",
    "spyware": "spyware",
    "stealer": "spyware",
    "rat": "spyware",
    "adware": "pua",
    "pua": "pua",
    "riskware": "pua",
    "hack": "pua",
}


def classify(signature: str, file_name: str) -> str:
    haystack = f"{signature} {file_name}".lower()
    for needle, category in CATEGORY_HINTS.items():
        if needle in haystack:
            return category
    return "trojan"


def severity_for(category: str) -> str:
    return {"trojan": "high", "spyware": "medium", "pua": "low"}.get(category, "medium")


def download(dest: Path) -> None:
    if dest.exists():
        print(f"reusing cached {dest.name} ({dest.stat().st_size / 1e6:.0f} MB)")
        return
    print(f"downloading {DUMP_URL} ...")
    resp = requests.get(DUMP_URL, timeout=300, stream=True)
    resp.raise_for_status()
    written = 0
    with dest.open("wb") as f:
        for chunk in resp.iter_content(256 * 1024):
            f.write(chunk)
            written += len(chunk)
    print(f"downloaded {written / 1e6:.0f} MB")


def extract(dump: Path, types: set[str], limit: int | None) -> list[dict]:
    out: list[dict] = []
    seen: set[str] = set()
    skipped = 0

    with zipfile.ZipFile(dump) as z:
        name = z.namelist()[0]
        with z.open(name) as raw:
            text = io.TextIOWrapper(raw, encoding="utf-8", errors="replace")
            rows = csv.reader(
                (line for line in text if not line.startswith("#")),
                skipinitialspace=True,
            )
            for row in rows:
                if limit is not None and len(out) >= limit:
                    break
                if len(row) <= COL_SIGNATURE:
                    continue
                if row[COL_TYPE].strip().lower() not in types:
                    continue

                sha256 = row[COL_SHA256].strip().lower()
                md5 = row[COL_MD5].strip().lower()
                # generate.py enforces these shapes; drop malformed rows here so
                # one bad row can't fail the whole bundle build.
                if len(sha256) != 64 or len(md5) != 32 or sha256 in seen:
                    skipped += 1
                    continue
                seen.add(sha256)

                file_name = row[COL_FILE_NAME].strip()
                signature = row[COL_SIGNATURE].strip()
                file_type = row[COL_TYPE].strip().lower()
                # ~48% of rows are unnamed ("n/a"); give them a stable label
                # rather than surfacing "n/a" as a threat name in the UI.
                if not signature or signature.lower() == "n/a":
                    name_label = f"MalwareBazaar-{file_type.upper()}-Generic"
                else:
                    name_label = signature

                category = classify(signature, file_name)
                out.append(
                    {
                        "md5": md5,
                        "sha256": sha256,
                        "name": name_label,
                        "category": category,
                        "severity": severity_for(category),
                    }
                )

    if skipped:
        print(f"skipped {skipped} malformed/duplicate rows")
    return out


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int, default=None, help="cap imported signatures")
    parser.add_argument("--types", default=DEFAULT_TYPES, help=f"file types (default: {DEFAULT_TYPES})")
    parser.add_argument("--keep-download", action="store_true", help="keep full.zip for reuse")
    args = parser.parse_args()

    types = {t.strip().lower() for t in args.types.split(",") if t.strip()}

    download(DUMP_CACHE)
    try:
        signatures = extract(DUMP_CACHE, types, args.limit)
    finally:
        if not args.keep_download and DUMP_CACHE.exists():
            DUMP_CACHE.unlink()

    if not signatures:
        print("no signatures matched the filter; nothing written")
        return

    OUT.write_text(
        json.dumps({"source": "MalwareBazaar", "signatures": signatures}, indent=1) + "\n",
        encoding="utf-8",
    )
    by_type = ", ".join(sorted(types))
    print(f"wrote {OUT.name}: {len(signatures)} signatures ({by_type})")
    print("now run: python generate.py")


if __name__ == "__main__":
    main()
