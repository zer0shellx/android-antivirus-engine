"""Download benign APKs from F-Droid for the labelled corpus.

The zero-day model can only be fit on a corpus that has BOTH classes. The
malicious half comes from MalwareBazaar (ml/download_samples.py); this pulls
the benign half from F-Droid, whose repository is free, indexable, and -- being
curated open source -- about as close to a guaranteed-clean APK set as exists.

Usage:
  python ml/download_benign_fdroid.py --count 60 --out ml/samples/benign
"""

from __future__ import annotations

import argparse
import json
import random
import sys
import time
import urllib.request
from pathlib import Path

INDEX = "https://f-droid.org/repo/index-v1.json"
REPO = "https://f-droid.org/repo/"
MAX_APK_BYTES = 30 * 1024 * 1024  # skip huge apps; they slow the scan harness


def fetch(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "AVEngine-research"})
    with urllib.request.urlopen(request, timeout=120) as response:
        return response.read()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--count", type=int, default=60, help="how many APKs")
    parser.add_argument("--out", default="ml/samples/benign", help="output folder")
    args = parser.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    print("fetching F-Droid index (large, one time) ...")
    index = json.loads(fetch(INDEX))
    packages = index.get("packages", {})

    # Latest version per package, small enough to be practical.
    candidates = []
    for pkg, versions in packages.items():
        if not versions:
            continue
        latest = max(versions, key=lambda v: v.get("versionCode", 0))
        name = latest.get("apkName")
        size = latest.get("size", 0)
        if name and 0 < size <= MAX_APK_BYTES:
            candidates.append(name)
    random.Random(42).shuffle(candidates)
    print(f"{len(candidates)} candidates; downloading {args.count} ...")

    saved = 0
    for i, apk_name in enumerate(candidates, 1):
        if saved >= args.count:
            break
        target = out / apk_name
        if target.exists():
            saved += 1
            continue
        try:
            data = fetch(REPO + apk_name)
        except Exception as exc:
            print(f"  [{i}] error {apk_name}: {exc}", file=sys.stderr)
            continue
        if data[:2] != b"PK":  # not actually an APK/zip
            continue
        target.write_bytes(data)
        saved += 1
        print(f"  [{saved}/{args.count}] saved {apk_name}")
        time.sleep(0.3)

    print(f"\ndone: {saved} benign APKs in {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
