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
import re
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
    # Structural: resolved from the DEX method reference table, so a hit proves
    # the app links against the API rather than merely mentioning the name.
    "api_calls_all",
    "api_calls_any",
    # Signing certificate facts.
    "cert_debug",
    "cert_expired",
    "cert_self_signed",
    "cert_weak_signature",
    "cert_key_bits_below",
    "cert_validity_days_below",
    "signer_changed",
    "split_signer_mismatch",
    # Indicators of compromise recovered from the strings.
    "ioc_domains_any",
    "ioc_ips_min",
    "ioc_suspicious_tld_min",
    "ioc_cleartext_urls_min",
    "ioc_crypto_address",
    # Compiled-manifest component facts.
    "exported_unprotected_min",
    "exported_unprotected_type",
    "manifest_debuggable",
    "manifest_cleartext",
    "deep_link_scheme_any",
    "receiver_actions_any",
    # ELF dynamic symbol facts from bundled native libraries.
    "native_imports_any",
    "native_imports_all",
    # Anti-evasion: what the APK does to make analysis fail.
    "obfuscation_score_above",
    "packer_detected",
    "hidden_payload",
    "hidden_payload_format",
    "zip_bomb",
    "archive_malformed",
    "emulator_checks_min",
    "antivirus_checks_min",
    # Data-flow: a sensitive source reaching an exfiltration sink.
    "taint_source_any",
    "taint_sink",
    # Third-party hash reputation from the cloud backend.
    "reputation_malicious_min",
    "reputation_bad_indicator",
}

# The source and sink kinds TaintAnalyzer actually produces. A rule naming
# anything outside these could never fire, so it is rejected at generation time
# rather than shipped dead.
TAINT_SOURCES = {
    "location", "device-id", "contacts", "accounts", "clipboard", "installed-apps",
}
TAINT_SINKS = {"network", "sms"}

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

    # ATT&CK tags are metadata, not a condition: a list of technique ids like
    # T1636 or T1636.004. Validated so a typo does not ship a dead reference.
    attack = rule.get("attack")
    if attack is not None:
        if not isinstance(attack, list) or not attack:
            return "attack must be a non-empty list of technique ids"
        for technique in attack:
            if not re.fullmatch(r"T\d{4}(\.\d{3})?", str(technique)):
                return f"attack id '{technique}' is not a MITRE technique (e.g. T1636)"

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

    for key in (
        "permissions_all",
        "permissions_any",
        "strings_all",
        "strings_any",
        "api_calls_all",
        "api_calls_any",
        "ioc_domains_any",
        "deep_link_scheme_any",
        "receiver_actions_any",
        "native_imports_any",
        "native_imports_all",
        "taint_source_any",
    ):
        value = rule.get(key)
        if value is not None and (not isinstance(value, list) or not value):
            return f"{key} must be a non-empty list"

    sink = rule.get("taint_sink")
    if sink is not None and sink not in TAINT_SINKS:
        return f"taint_sink must be one of {sorted(TAINT_SINKS)}"
    for src in rule.get("taint_source_any") or []:
        if src not in TAINT_SOURCES:
            return f"taint_source_any has unknown source '{src}'; known: {sorted(TAINT_SOURCES)}"
    # A source list without a sink can never match, since a flow is defined by
    # where it ends. Catch the incomplete rule at build time.
    if rule.get("taint_source_any") and not sink:
        return "taint_source_any needs taint_sink -- a flow has to have an end"

    entropy = rule.get("entropy_above")
    if entropy is not None and not (0 < float(entropy) <= 8):
        return "entropy_above must be within 0..8 (Shannon bits per byte)"

    bits = rule.get("cert_key_bits_below")
    if bits is not None and not (0 < int(bits) <= 16384):
        return "cert_key_bits_below must be a sensible key length"

    component_type = rule.get("exported_unprotected_type")
    if component_type is not None and component_type not in {
        "activity", "service", "receiver", "provider"
    }:
        return "exported_unprotected_type must be activity, service, receiver or provider"

    for key in ("ioc_ips_min", "ioc_suspicious_tld_min", "ioc_cleartext_urls_min",
                "exported_unprotected_min", "emulator_checks_min", "antivirus_checks_min",
                "reputation_malicious_min"):
        value = rule.get(key)
        if value is not None and (not isinstance(value, int) or value < 1):
            return f"{key} must be a positive integer"

    days = rule.get("cert_validity_days_below")
    if days is not None and not (0 < int(days) <= 36500):
        return "cert_validity_days_below must be within 1..36500"

    obfuscation = rule.get("obfuscation_score_above")
    if obfuscation is not None and not (0 <= int(obfuscation) <= 100):
        return "obfuscation_score_above must be within 0..100"

    payload_format = rule.get("hidden_payload_format")
    if payload_format is not None and payload_format not in {"dex", "elf", "zip"}:
        return "hidden_payload_format must be dex, elf or zip"

    # Minification is on by default in Android release builds, so most of the
    # Play Store scores high here. Alone this would accuse the entire ecosystem
    # of a build setting; it is a qualifier on other evidence, not a finding.
    if rule.get("obfuscation_score_above") is not None and len(CONDITIONS & rule.keys()) == 1:
        return (
            "obfuscation_score_above alone would match most release builds -- "
            "combine it with another condition"
        )

    # A self-signed certificate is the norm on Android, not a finding. Scoring it
    # alone would flag essentially every app on the device.
    if rule.get("cert_self_signed") and len(CONDITIONS & rule.keys()) == 1:
        return (
            "cert_self_signed alone would match almost every Android app -- "
            "combine it with another condition"
        )

    if len(rule["description"].strip()) < 40:
        return "description too short -- a rule must explain why it accuses an app"

    return None


if __name__ == "__main__":
    sys.exit(main())
