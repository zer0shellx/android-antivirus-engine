"""Download the MH-1M permissions-only dataset (18 split-7z parts, ~185 MB).

MH-1M (Malware-Hunter/MH-1M on GitHub) is 1,340,515 VirusTotal-labelled APKs
with 214 permission features -- the large-scale labelled corpus the on-device
permissions model is fit on. Only the permissions subset is pulled; the full
feature set would be ~46 GB.

The archive is a 7z split into 10 MiB volumes. Split 7z volumes are plain
byte-splits of a single archive, so extraction is: concatenate the parts in
order, then open the result with py7zr -- no 7-Zip install needed.

Usage:
  python ml/download_mh1m_permissions.py --out ml/mh1m-permissions
"""

from __future__ import annotations

import argparse
import sys
import urllib.request
from pathlib import Path

PARTS = 18
NAME = "amex-1M_binary-dataset-[permissions].npz.zip.7z"
RAW = (
    "https://raw.githubusercontent.com/Malware-Hunter/MH-1M/main/"
    "data/compressed/zip-permissions/"
    "amex-1M_binary-dataset-%5Bpermissions%5D.npz.zip.7z"
)
# raw.githubusercontent.com refuses blobs at/above ~10 MiB; the media host
# serves the same files without that cap.
MEDIA = RAW.replace(
    "raw.githubusercontent.com/Malware-Hunter/MH-1M/main",
    "media.githubusercontent.com/media/Malware-Hunter/MH-1M/main",
)


def fetch(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "AVEngine-research"})
    with urllib.request.urlopen(request, timeout=300) as response:
        return response.read()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default="ml/mh1m-permissions", help="output folder")
    args = parser.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    for part in range(1, PARTS + 1):
        suffix = f"{part:04d}"
        target = out / f"{NAME}.{suffix}"
        if target.exists() and target.stat().st_size > 0:
            print(f"  [{part}/{PARTS}] already have {target.name}", flush=True)
            continue
        try:
            data = fetch(f"{RAW}.{suffix}")
        except Exception:
            print(f"  [{part}/{PARTS}] raw host failed, trying media host ...", flush=True)
            try:
                data = fetch(f"{MEDIA}.{suffix}")
            except Exception as exc:
                print(f"  [{part}/{PARTS}] download failed: {exc}", file=sys.stderr, flush=True)
                return 1
        target.write_bytes(data)
        print(f"  [{part}/{PARTS}] saved {target.name} ({len(data) / 1e6:.1f} MB)", flush=True)

    combined = out / (NAME[: -len(".7z")] + ".joined.7z")
    with combined.open("wb") as fh:
        for part in range(1, PARTS + 1):
            fh.write((out / f"{NAME}.{part:04d}").read_bytes())
    print(f"\njoined archive: {combined} ({combined.stat().st_size / 1e6:.0f} MB)", flush=True)
    print("next: extract with py7zr, then unzip the inner .zip", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
