"""Generate the heuristic rule bundle from heuristics.yaml.

Deliverable D4: "Signature & Heuristic Rule Engine -- YAML/JSON rule
definitions + Python generators". The signature half is generate.py; this is
the heuristic half.

Rules live in YAML because they are edited by humans and reviewed like prose --
each one has to justify itself. The app reads JSON because parsing YAML on a
phone would mean shipping a parser for no benefit.

    python signatures/generate_heuristics.py

Writes:
    backend/heuristics.json                              (served + signed)
    android-app/app/src/main/assets/heuristics.json      (bundled in the APK)

Validation is strict and fails the build rather than shipping a broken rule: a
rule with no conditions matches every app on the device, and a rule whose score
alone exceeds the HIGH_RISK threshold is a single-indicator accusation -- which
is exactly the false-positive engine this design exists to avoid.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

try:
    import yaml
except ImportError:
    print("error: pip install pyyaml", file=sys.stderr)
    sys.exit(1)

ROOT = Path(__file__).resolve().parent.parent
SOURCE = Path(__file__).resolve().parent / "heuristics.yaml"
BACKEND_OUT = ROOT / "backend" / "heuristics.json"
ANDROID_OUT = ROOT / "android-app" / "app" / "src" / "main" / "assets" / "heuristics.json"

# Mirrors VerdictEngine.HIGH_RISK_SCORE / SUSPICIOUS_SCORE.
HIGH_RISK_SCORE = 70

CONDITIONS = {
    "permissions_all",
    "permissions_any",
    "strings_all",
    "strings_any",
    "entropy_above",
    "native_libs_min",
    "installer_unknown",
    "exported_unprotected",
}

REQUIRED = {"id", "name", "category", "severity", "score", "description"}
SEVERITIES = {"info", "low", "medium", "high", "critical"}


def main() -> int:
    data = yaml.safe_load(SOURCE.read_text(encoding="utf-8"))
    rules = data.get("rules") or []
    if not rules:
        print("error: no rules defined", file=sys.stderr)
        return 1

    seen_ids: set[str] = set()
    for rule in rules:
        error = validate(rule, seen_ids)
        if error:
            print(f"error: rule '{rule.get('id', '?')}': {error}", file=sys.stderr)
            return 1
        seen_ids.add(rule["id"])

    bundle = {"version": data["version"], "rules": rules}

    for out_path in (BACKEND_OUT, ANDROID_OUT):
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {out_path.relative_to(ROOT)} ({len(rules)} rules)")

    max_score = sum(r["score"] for r in rules)
    print(f"\nrule version {data['version']}, {len(rules)} rules, max combined score {max_score}")
    print(f"thresholds: >= {HIGH_RISK_SCORE} HIGH_RISK, >= 30 SUSPICIOUS")
    return 0


def validate(rule: dict, seen_ids: set[str]) -> str | None:
    missing = REQUIRED - rule.keys()
    if missing:
        return f"missing {', '.join(sorted(missing))}"

    if rule["id"] in seen_ids:
        return "duplicate id"
    if not rule["id"].isupper():
        return "id must be UPPER_SNAKE_CASE"
    if rule["severity"] not in SEVERITIES:
        return f"severity must be one of {sorted(SEVERITIES)}"

    score = rule["score"]
    if not isinstance(score, int) or not 1 <= score <= 99:
        # 100 is reserved for a confirmed hash match.
        return "score must be an int in 1..99"
    if score >= HIGH_RISK_SCORE:
        return (
            f"score {score} would make this rule alone reach HIGH_RISK "
            f"({HIGH_RISK_SCORE}). Heuristics are guesses about behaviour; no "
            f"single one should convict an app on its own"
        )

    conditions = CONDITIONS & rule.keys()
    if not conditions:
        return "no conditions -- this rule would fire on every app installed"

    for key in ("permissions_all", "permissions_any", "strings_all", "strings_any"):
        value = rule.get(key)
        if value is not None and (not isinstance(value, list) or not value):
            return f"{key} must be a non-empty list"

    entropy = rule.get("entropy_above")
    if entropy is not None and not (0 < float(entropy) <= 8):
        return "entropy_above must be within 0..8 (Shannon bits per byte)"

    if len(rule["description"].strip()) < 40:
        return "description too short -- a rule must explain why it accuses an app"

    return None


if __name__ == "__main__":
    sys.exit(main())
