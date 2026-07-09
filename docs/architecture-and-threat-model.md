# Architecture & Threat Model

## 1. Project Overview

Android Antivirus Engine is a prototype Android threat detection and response platform.

The Android app scans user-selected folders, calculates MD5 and SHA-256 hashes, matches files
against a local or cloud-synced signature database, quarantines detected threats, and reports
detection metadata to a backend dashboard.

This document maps the main architecture and the key security risks for the current MVP.

## 2. Main Components

- Android Antivirus App
- Scanner Engine
- Signature Repository
- Quarantine Manager
- Backend API
- Telemetry Storage
- Dashboard

## 3. Data Flow

1. Android app loads bundled signatures from local assets.
2. User syncs latest signatures from the backend.
3. Backend returns the current signature bundle.
4. User selects a folder to scan.
5. Scanner recursively reads files in the selected folder.
6. Scanner calculates MD5 and SHA-256 hashes.
7. Signature matcher compares hashes with known signatures.
8. If a match is found, the file is quarantined.
9. Detection metadata is sent to the backend.
10. Backend stores telemetry.
11. Dashboard displays detection and device status data.

```text
Android App
    |
    | sync signatures
    v
Backend API
    |
    | signature bundle
    v
Signature Repository
    |
    | selected folder
    v
Scanner Engine
    |
    | MD5 / SHA-256 hashes
    v
Signature Matcher
    |
    | match found
    v
Quarantine Manager
    |
    | detection metadata
    v
Backend Telemetry API
    |
    v
Dashboard
```

## 4. Trust Boundaries

- Android device storage is untrusted input.
- Files selected by the user may be malicious or malformed.
- Backend API is a remote trust boundary.
- Signature updates must be protected from tampering.
- Telemetry data must be validated server-side.
- Dashboard must not be publicly exposed without authentication.

## 5. Threat Model

| Threat | Impact | Current Mitigation | Future Mitigation |
|---|---|---|---|
| Signature tampering | Malware may be missed or clean files may be flagged | Bundle versioning and local generated signatures | HTTPS, signed signature bundles, verification in Android app |
| Fake telemetry | Dashboard may contain false detections | Input validation and optional API key | Device enrollment, rate limiting, replay protection |
| Unsafe quarantine | File loss or incomplete remediation | Copy/encrypt before delete, app-private quarantine | Restore workflow, metadata audit trail |
| Privacy leakage | Sensitive paths or filenames may be exposed | No file content upload, hash-only detection | Anonymized device IDs, configurable telemetry minimization |
| Public dashboard exposure | Detection data may be visible to attackers | Local/demo deployment warning | Dashboard authentication and RBAC |
| Backend unavailable | App cannot fetch latest signatures | Bundled and cached local signatures | Offline policy, retry queue, delta updates |
| Resource exhaustion | Large folders may impact performance | Streamed hashing and bounded recursion depth | Benchmarks, cancellation, background scheduling |

## 6. Current Security Assumptions

- The app does not upload file contents to the backend.
- Detection is currently signature-based.
- EICAR is used as a safe test file.
- The backend is intended for local/demo use unless hardened.
- Signature bundles are trusted in the current MVP.
- True system-level real-time monitoring requires privileged Android deployment.

## 7. Current Protections

- Clean Architecture separates domain logic from Android and backend infrastructure.
- Android scanner calculates hashes locally.
- Quarantine files are encrypted using AES-GCM with Android Keystore.
- Backend validates telemetry fields.
- Backend exposes an optional `AVENGINE_API_KEY` check for telemetry.
- Dashboard is server-rendered and intended for local demonstration.

## 8. Future Improvements

- Signed signature bundles.
- Mandatory backend authentication.
- Dashboard login and RBAC.
- PostgreSQL backend storage.
- Incremental delta signature updates.
- APK static analysis.
- Permission-based heuristic rules.
- Risk scoring.
- Performance benchmark report.
- Foreground/background scheduled scanning for user-approved folders.

## Mentor Summary

The first working demo is complete and documented. The architecture explains how the Android app,
scanner engine, signature sync, quarantine, backend telemetry, and dashboard work together. The
threat model identifies risks such as signature tampering, fake telemetry, unsafe quarantine,
privacy leakage, dashboard exposure, backend unavailability, and resource exhaustion, with current
and future mitigations.
