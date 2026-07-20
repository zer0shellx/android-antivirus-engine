"""Download Android (APK) malware samples from MalwareBazaar.

For building the labelled corpus the accuracy harness and the model trainer
need: real Android malware to measure detection rate against and to fit the
zero-day model on. MalwareBazaar (abuse.ch) is a free, well-known repository;
this pulls recent APK samples through its API, unzips each (they ship password-
protected with the password "infected", a standard so a sample cannot detonate
by accident), and writes them as <sha256>.apk into an output folder the corpus
harness can read directly.

We only ever *scan* these files statically -- never execute them -- so a folder
of them is inert. Still, put the folder on a Windows Defender exclusion first,
or Defender may quarantine samples mid-download.

Usage:
  python ml/download_samples.py --key <AUTH_KEY> --count 40 --out ml/samples/malware
"""

from __future__ import annotations

import argparse
import io
import json
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

API = "https://mb-api.abuse.ch/api/v1/"


def _post(fields: dict, auth_key: str) -> bytes:
    body = urllib.parse.urlencode(fields).encode()
    request = urllib.request.Request(
        API, data=body, headers={"Auth-Key": auth_key, "User-Agent": "AVEngine-research"}
    )
    with urllib.request.urlopen(request, timeout=90) as response:
        return response.read()


def list_apks(auth_key: str, limit: int) -> list[dict]:
    raw = _post({"query": "get_file_type", "file_type": "apk", "limit": str(limit)}, auth_key)
    payload = json.loads(raw)
    status = payload.get("query_status")
    if status != "ok":
        print(f"error: MalwareBazaar returned query_status={status}", file=sys.stderr)
        if status == "unauthenticated":
            print("  -> the Auth-Key is missing or wrong.", file=sys.stderr)
        return []
    return payload.get("data", [])


def download_zip(sha256: str, auth_key: str) -> bytes | None:
    data = _post({"query": "get_file", "sha256_hash": sha256}, auth_key)
    # An error comes back as small JSON; a real sample is a zip (starts with PK).
    if data[:2] != b"PK":
        return None
    return data


def extract_apk(zip_bytes: bytes, out: Path, sha256: str) -> bool:
    """Unzip the password-protected sample to <sha256>.apk. Returns success."""
    try:
        import pyzipper

        with pyzipper.AESZipFile(io.BytesIO(zip_bytes)) as z:
            z.setpassword(b"infected")
            names = z.namelist()
            if not names:
                return False
            payload = z.read(names[0])
    except Exception:
        # Fall back to the stdlib for a non-AES (ZipCrypto) archive.
        try:
            import zipfile

            with zipfile.ZipFile(io.BytesIO(zip_bytes)) as z:
                names = z.namelist()
                payload = z.read(names[0], pwd=b"infected")
        except Exception as exc:
            print(f"  extract failed for {sha256[:12]}: {exc}", file=sys.stderr)
            return False

    (out / f"{sha256}.apk").write_bytes(payload)
    return True


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--key", required=True, help="MalwareBazaar Auth-Key")
    parser.add_argument("--count", type=int, default=40, help="how many samples")
    parser.add_argument("--out", default="ml/samples/malware", help="output folder")
    args = parser.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    print(f"listing up to {args.count} APK samples from MalwareBazaar ...")
    samples = list_apks(args.key, args.count)
    if not samples:
        return 1
    print(f"got {len(samples)} candidates; downloading ...")

    saved = 0
    for i, sample in enumerate(samples, 1):
        sha = sample.get("sha256_hash")
        if not sha:
            continue
        target = out / f"{sha}.apk"
        if target.exists():
            saved += 1
            continue
        try:
            zip_bytes = download_zip(sha, args.key)
        except Exception as exc:
            print(f"  [{i}] download error {sha[:12]}: {exc}", file=sys.stderr)
            continue
        if zip_bytes and extract_apk(zip_bytes, out, sha):
            saved += 1
            print(f"  [{i}/{len(samples)}] saved {sha[:12]}  ({sample.get('signature') or '?'})")
        time.sleep(0.4)  # be polite to the free service

    print(f"\ndone: {saved} APK samples in {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
