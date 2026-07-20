"""Exporting the fleet's detections for blocking and hunting.

A detection that only lives in this dashboard helps no one else. Real defence
means the indicators leave here in formats other tools already speak: a CSV an
analyst opens in a spreadsheet or feeds to a blocklist, and a STIX 2.1 bundle a
threat-intelligence platform ingests without translation.

Each exported indicator is tagged with the MITRE ATT&CK techniques its category
maps to, so a detection lands in the same shared vocabulary defenders use to
reason about behaviour. The mapping is category-level and deliberately modest --
it says "spyware of this kind tends to do these things", not "this exact sample
did" -- and it is documented as such rather than dressed up as per-sample truth.
"""

from __future__ import annotations

import csv
import io
import uuid
from typing import Iterable

from app.domain.models import DetectionRecord

# A stable namespace so a given hash always yields the same STIX id -- ingest is
# idempotent, and the export is reproducible (and testable) rather than random.
_STIX_NAMESPACE = uuid.UUID("6ba7b811-9dad-11d1-80b4-00c04fd430c8")

# Category -> MITRE ATT&CK for Mobile technique IDs. Category-level, so it names
# the behaviours a family tends toward, not what one sample provably did.
ATTACK_BY_CATEGORY: dict[str, list[str]] = {
    "trojan": ["T1407", "T1541", "T1626"],   # runtime code load, foreground persist, elevate
    "spyware": ["T1636", "T1430", "T1417"],  # protected user data, location, input capture
    "banker": ["T1417", "T1516", "T1636"],   # input capture, injected UI, protected data
    "ransomware": ["T1471", "T1626"],        # data encrypted for impact, elevate
    "adware": ["T1516", "T1437"],            # injected UI, C2 over app-layer protocol
    "rootkit": ["T1626", "T1407"],           # elevate control, download new code
    "dropper": ["T1407", "T1644"],           # download/run new code, out-of-band stage
}

# Techniques for a category we do not recognise: the generic malicious-app set.
_DEFAULT_ATTACK = ["T1407"]


def attack_for(category: str) -> list[str]:
    return ATTACK_BY_CATEGORY.get(category.lower(), _DEFAULT_ATTACK)


def detections_to_csv(records: Iterable[DetectionRecord]) -> str:
    """Detections as CSV, one row each, ready for a spreadsheet or a blocklist."""
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(
        [
            "reported_at", "device_id", "verdict", "severity", "score",
            "name", "category", "detection_method", "sha256", "md5",
            "file_name", "attack_techniques",
        ]
    )
    for r in records:
        writer.writerow(
            [
                r.reported_at.isoformat(),
                r.device_id,
                r.verdict,
                r.severity,
                r.score,
                r.name,
                r.category,
                r.detection_method,
                r.sha256,
                r.md5 or "",
                r.file_name or "",
                " ".join(attack_for(r.category)),
            ]
        )
    return out.getvalue()


def detections_to_stix(records: Iterable[DetectionRecord]) -> dict:
    """Detections as a STIX 2.1 bundle of indicator objects.

    One indicator per distinct malicious hash -- a device re-reporting the same
    sample must not multiply it in the feed -- each carrying a STIX file-hash
    pattern and external references to the ATT&CK techniques its category maps
    to. Timestamps come from the detection, and ids from the hash, so the bundle
    is deterministic: the same input yields byte-identical output.
    """
    objects: list[dict] = []
    seen: set[str] = set()

    for r in records:
        sha = r.sha256.lower()
        if sha in seen:
            continue
        seen.add(sha)

        indicator_id = f"indicator--{uuid.uuid5(_STIX_NAMESPACE, sha)}"
        stamp = r.reported_at.isoformat()
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": indicator_id,
                "created": stamp,
                "modified": stamp,
                "name": r.name,
                "description": f"{r.category} detected by AVEngine ({r.detection_method})",
                "indicator_types": ["malicious-activity"],
                "pattern": f"[file:hashes.'SHA-256' = '{sha}']",
                "pattern_type": "stix",
                "valid_from": stamp,
                "labels": [r.category, r.severity],
                "external_references": [
                    {
                        "source_name": "mitre-attack",
                        "external_id": technique,
                        "url": f"https://attack.mitre.org/techniques/{technique}/",
                    }
                    for technique in attack_for(r.category)
                ],
            }
        )

    bundle_id = f"bundle--{uuid.uuid5(_STIX_NAMESPACE, 'avengine-export')}"
    return {"type": "bundle", "id": bundle_id, "objects": objects}
