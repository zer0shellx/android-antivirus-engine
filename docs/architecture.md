# Architecture — Prototype Slice

This covers the **prototype** built to prove the core concept end-to-end. It is a deliberately
thin slice of the full "Android Antivirus Engine" project brief — see that doc for the complete
production scope (real-time daemon, ML classification, fleet management, etc).

## Flow

```
 signatures/signatures.yaml  (source of truth)
        |  generate.py
        v
 backend/signatures.json  ---GET /signatures--->  android-app (SignatureRepository)
        ^                                                |
        |                                                v
 backend (FastAPI + SQLite)  <---POST /telemetry---  ScanEngine -> QuarantineManager
        |
        v
 GET /dashboard  (Jinja2 HTML table)
```

1. A tester picks a folder on the Android device via the system file picker (Storage Access
   Framework — no broad storage permission needed).
2. `ScanEngine` SHA-256-hashes every file in that folder and checks it against the current
   signature list.
3. On a match, `QuarantineManager` copies the file into app-private storage, deletes the
   original, and fires a notification.
4. `TelemetryClient` reports the detection (hash + metadata only — never file content) to the
   backend.
5. The backend stores it in SQLite; `/dashboard` renders it as a table.
6. `SignatureRepository` can pull a fresh signature bundle from `GET /signatures` on demand
   ("cloud signature sync").

## What's in scope vs. deferred

| In this prototype | Deferred (see source doc's MVP/stretch goals) |
|---|---|
| On-demand scan of one user-picked folder | Full-device scan, background real-time monitor (fanotify/inotify) |
| SHA-256 signature matching, pure Kotlin | Heuristic/behavioral analysis, on-device ML anomaly detection |
| Basic quarantine (copy + delete + notify) | Encrypted quarantine sandbox, anti-tamper/anti-uninstall hardening |
| Manual "sync signatures" button | Automated background delta sync over HTTPS |
| FastAPI + SQLite, no auth | Multi-tenant fleet management, RBAC, production hardening |
| Server-rendered HTML dashboard | React/Vue admin dashboard (D6 in the source doc) |

## Safety & ethics caveats

- **No real malware is used anywhere.** Detections are demonstrated with the industry-standard
  [EICAR test file](https://en.wikipedia.org/wiki/EICAR_test_file) — a safe string every real
  antivirus engine recognizes for exactly this purpose — plus a few made-up "dummy-*" hashes
  that will never match a real file.
- The backend has **no authentication**. It's fine for local/demo use; do not expose it to the
  internet as-is.
- Telemetry is hash + metadata only, never file contents, matching the "privacy-first telemetry"
  objective in the source project brief.
