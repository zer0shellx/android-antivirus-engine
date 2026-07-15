# Architecture — Prototype Slice

This covers the **prototype** built to prove the core concept end-to-end. It is a deliberately
thin slice of the full "Android Antivirus Engine" project brief — see that doc for the complete
production scope (real-time daemon, ML classification, fleet management, etc).

> For the full, current architecture see
> [architecture-and-threat-model.md](architecture-and-threat-model.md). This file is the short
> version.

## Flow

```
 signatures/signatures.yaml ──┐
 signatures/imported.json  ───┤ generate.py
                              v
 backend/signatures.json  ──GET /signatures──> android-app (Backend -> BundleVerifier
        ^                     + X-Signature                      -> SignatureDb)
        |                                                |
 backend (FastAPI + SQLite) <──POST /telemetry──  DeviceScanner / ApkScanner /
        |                                          StorageScanner -> Quarantine
        v
 GET /dashboard  (Jinja2 HTML table)
```

1. `AppCatalog` enumerates installed apps via `PackageManager`. Three scanners exist:
   `DeviceScanner` (every installed APK), `StorageScanner` (a user-granted folder tree via the
   Storage Access Framework), `ApkScanner` (one picked file).
2. `Hashing` computes MD5 + SHA-256 in one pass; `SignatureDb.match()` checks SHA-256 first, MD5
   as a fallback.
3. On a match, `Quarantine` encrypts a copy into app-private storage (AES-GCM, Android Keystore)
   and records whether the original could actually be removed.
4. `Backend.reportDetection()` reports hash + metadata only — never file content.
5. The backend stores it in SQLite; `/dashboard` renders it as a table.
6. Tapping the dashboard's database card pulls a fresh bundle from `GET /signatures`.
   `BundleVerifier` checks its ECDSA signature before the app will trust it.

## What's in scope vs. deferred

| In this prototype | Deferred |
|---|---|
| Full-device scan, folder scan (SAF), single-file scan | Real-time filesystem monitor (fanotify/inotify), install prevention — needs a signed system-level app |
| MD5 + SHA-256 matching against ~13k real hashes | Dynamic/behavioral analysis, on-device ML anomaly detection |
| Permission/service risk scoring (ranks apps; never detects on its own) | API hooking, runtime instrumentation |
| Encrypted quarantine (AES-GCM + Keystore), explicit removal outcome | Quarantine restore, anti-tamper/anti-uninstall hardening |
| Post-install detection via `PACKAGE_ADDED` | Blocking an install (not possible from user space) |
| Signed bundles (ECDSA P-256), verified on device | HTTPS transport, delta updates, scheduled/daily sync |
| FastAPI + SQLite, auth opt-in | Multi-tenant fleet management, RBAC, PostgreSQL |
| Server-rendered HTML dashboard | React/Vue admin dashboard (D6) |

## Safety & ethics caveats

- **No malware samples are stored or downloaded anywhere.** The database holds ~13k real
  MalwareBazaar **hashes** (identifiers only) plus the industry-standard
  [EICAR test file](https://en.wikipedia.org/wiki/EICAR_test_file) — a safe string every real
  antivirus recognizes for exactly this purpose — and a few made-up `dummy-*` hashes that can
  never match a real file. Live detections are demonstrated with EICAR.
- Imported category/severity labels are **guesses**: `import_bazaar.py` infers them from the
  MalwareBazaar family string and defaults to `trojan`/`high` when unknown. The hash match is
  sound; the label beside it is low-confidence.
- The backend's telemetry auth is **opt-in** (`AVENGINE_API_KEY`) and the dashboard has none. Fine
  for local/demo use; do not expose it to the internet as-is.
- Telemetry is hash + metadata only, never file contents, matching the "privacy-first telemetry"
  objective in the brief.
