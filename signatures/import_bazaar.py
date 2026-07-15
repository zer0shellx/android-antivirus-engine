"""Import recent malware hashes from MalwareBazaar into signatures.yaml.

MalwareBazaar (abuse.ch) publishes a free feed of recent malware samples with
SHA-256 / MD5 hashes, signature family, and file type. This script pulls a
batch, keeps Android-relevant entries (APK/DEX/JAR or any sample when
--all is given), and merges them into signatures.yaml, bumping the version.

Usage:
    python import_bazaar.py                # recent APKs, up to 500
    python import_bazaar.py --limit 2000   # grow the DB toward the PDF's 10k+
    python import_bazaar.py --all          # any file type, not just Android

Then run `python generate.py` to regenerate the JSON consumed by the backend
and bundled into the app. Requires: pip install requests pyyaml

Note: MalwareBazaar's API is free but may require an Auth-Key header for some
endpoints; set MALWAREBAZAAR_API_KEY if your queries are rejected.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

try:
    import requests
    import yaml
except ImportError:
    print("error: pip install requests pyyaml", file=sys.stderr)
    sys.exit(1)

SOURCE = Path(__file__).resolve().parent / "signatures.yaml"
API = "https://mb-api.abuse.ch/api/v1/"
ANDROID_TYPES = {"apk", "dex", "jar", "zip"}

# Map MalwareBazaar tags/signatures to our coarse categories.
CATEGORY_HINTS = {
    "trojan": "trojan",
    "banker": "trojan",
    "spy": "spyware",
    "spyware": "spyware",
    "adware": "pua",
    "pua": "pua",
    "riskware": "pua",
    "ransom": "trojan",
}


def classify(signature: str | None, tags: list[str]) -> str:
    haystack = " ".join([(signature or "").lower(), *[t.lower() for t in tags]])
    for needle, category in CATEGORY_HINTS.items():
        if needle in haystack:
            return category
    return "trojan"


def severity_for(category: str) -> str:
    return {"trojan": "high", "spyware": "medium", "pua": "low"}.get(category, "medium")


def fetch(limit: int) -> list[dict]:
    headers = {}
    key = os.getenv("MALWAREBAZAAR_API_KEY")
    if key:
        headers["Auth-Key"] = key
    # get_recent returns the latest 100/1000 additions.
    selector = "1000" if limit > 100 else "100"
    resp = requests.post(API, data={"query": "get_recent", "selector": selector}, headers=headers, timeout=30)
    resp.raise_for_status()
    payload = resp.json()
    if payload.get("query_status") != "ok":
        print(f"error: MalwareBazaar returned {payload.get('query_status')}", file=sys.stderr)
        sys.exit(2)
    return payload.get("data", [])


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int, default=500)
    parser.add_argument("--all", action="store_true", help="include non-Android file types")
    args = parser.parse_args()

    with SOURCE.open("r", encoding="utf-8") as f:
        data = yaml.safe_load(f)

    existing = {s["sha256"].lower() for s in data["signatures"]}
    added = 0

    for entry in fetch(args.limit):
        if added >= args.limit:
            break
        file_type = (entry.get("file_type") or "").lower()
        if not args.all and file_type not in ANDROID_TYPES:
            continue
        sha256 = (entry.get("sha256_hash") or "").lower()
        md5 = (entry.get("md5_hash") or "").lower()
        if not sha256 or sha256 in existing:
            continue

        category = classify(entry.get("signature"), entry.get("tags") or [])
        name = entry.get("signature") or f"MalwareBazaar-{file_type or 'sample'}"
        data["signatures"].append(
            {
                "md5": md5 or f"dummy-md5-{sha256[:22]}",
                "sha256": sha256,
                "name": name,
                "category": category,
                "severity": severity_for(category),
            }
        )
        existing.add(sha256)
        added += 1

    if added == 0:
        print("no new signatures matched the filter; nothing changed")
        return

    data["version"] = int(data.get("version", 1)) + 1
    with SOURCE.open("w", encoding="utf-8") as f:
        yaml.safe_dump(data, f, sort_keys=False, allow_unicode=True)

    print(f"added {added} signatures, bumped version to {data['version']}")
    print("now run: python generate.py")


if __name__ == "__main__":
    main()
