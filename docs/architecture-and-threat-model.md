# Architecture & Threat Model — AVEngine (Project 4: Android Antivirus Engine)

**Deliverable:** D1 — Architecture & Threat Model Document
**Status:** Day 1
**Scope:** Android scanner app + FastAPI backend + signature pipeline, as they exist in this repository today.

This document is written directly against the current source tree. Every claim of "implemented"
points to a real file and line. Anything not present in code is explicitly marked **Missing** or
**Planned** — nothing here is aspirational unless labeled as such.

---

## 1. Executive Summary

AVEngine is a working prototype of an Android antivirus engine plus a companion backend. The
Android app lets a user pick a folder, hashes files with MD5 and SHA-256, matches those hashes
against a signature bundle, encrypts and removes matches into a local quarantine, and reports
detection metadata to a backend. The backend stores that telemetry in SQLite and renders a simple
server-side dashboard.

The system is a **hash-signature scanner**, not a heuristic or behavioral engine, and it is an
**on-demand, user-space scanner**, not a real-time file-system monitor — both are deliberate scope
decisions documented in `docs/mvp-status.md` and confirmed by reading the scan and detection code.

Security posture today is "demo-safe, not production-safe": encryption at rest for quarantine is
real and correctly implemented (AES-GCM + Android Keystore), but backend authentication is
opt-in and off by default, the dashboard has no login, and signature bundles are not signed or
verified. These are called out in detail in Sections 13–14.

---

## 2. Current Implementation Scope

**Implemented and verified in code:**
- On-demand folder scan via Android Storage Access Framework (SAF).
- MD5 + SHA-256 hashing, single pass per file.
- Hash-based signature matching (SHA-256 primary, MD5 fallback).
- AES-GCM encrypted quarantine using Android Keystore-backed keys.
- Detection telemetry POST to backend, with optional API-key gate.
- Cloud signature sync (full bundle replace, version-gated).
- Server-rendered admin dashboard (device status + detection log).
- Security response headers on all backend responses.
- Strict Pydantic input validation on the telemetry endpoint.

**Explicitly out of scope for this MVP (per `docs/mvp-status.md`):**
- Real-time file-system monitoring (inotify/fanotify) — requires system/privileged app status Android does not grant to a normal APK.
- Heuristic, behavioral, or static/dynamic malware analysis — hash matching only.
- Production-scale signature set — 4 demo entries today, not the "10,000+" target.
- Delta/incremental signature updates — full bundle re-sync only.

**Not yet built (gaps, not scope decisions) — detailed in Section 14:**
- Signature bundle signing/verification.
- Mandatory backend authentication.
- Dashboard authentication/RBAC.
- Rate limiting, replay protection, audit logging.

---

## 3. Repository Structure Overview

```
AVEngine/
├── android-app/app/src/main/
│   ├── AndroidManifest.xml
│   ├── assets/signatures.json                 (bundled signature snapshot)
│   └── java/com/avengine/antivirus/
│       ├── domain/model/       Signature.kt, ScanModels.kt
│       ├── domain/ports/       FileScanner.kt, SignatureRepository.kt,
│       │                       QuarantineRepository.kt, TelemetryReporter.kt
│       ├── domain/usecase/     ScanFolderUseCase.kt, HandleThreatUseCase.kt,
│       │                       SyncSignaturesUseCase.kt
│       ├── data/network/       ApiClient.kt, ApiService.kt
│       ├── data/repository/    AndroidSignatureRepository.kt, BackendTelemetryReporter.kt
│       ├── platform/           AndroidFileScanner.kt, AndroidQuarantineRepository.kt
│       └── ui/                 MainActivity.kt
├── backend/
│   ├── main.py                                (ASGI entrypoint only)
│   ├── db.py                                  (legacy compatibility shim over SQLiteStore)
│   ├── app/
│   │   ├── domain/models.py
│   │   ├── application/ports.py, services.py
│   │   ├── infrastructure/sqlite_repositories.py
│   │   └── presentation/api.py, schemas.py
│   ├── templates/dashboard.html
│   ├── signatures.json                        (generated, not hand-edited)
│   ├── avengine.db                             (gitignored, local SQLite file)
│   └── tests/test_application_services.py
├── signatures/
│   ├── signatures.yaml                        (source of truth)
│   └── generate.py                             (writes both signatures.json copies)
└── docs/
    ├── mvp-status.md
    └── clean-architecture.md
```

Both `android-app` and `backend` independently follow the same Clean Architecture direction:
domain (pure) → application/use-cases → infrastructure/platform adapters → presentation/UI. This
is documented in `docs/clean-architecture.md` and confirmed by reading every layer's source.

---

## 4. Android App Architecture

Dependency direction: `ui → data/platform → domain` (domain has no Android or network imports).

| Layer | File(s) | Responsibility |
|---|---|---|
| `domain/model` | `Signature.kt`, `ScanModels.kt` | Pure data: `Signature`, `SignatureBundle`, `ScannedFile`, `ScanMatch`, `QuarantineResult`, `ThreatHandlingResult` |
| `domain/ports` | `FileScanner.kt`, `SignatureRepository.kt`, `QuarantineRepository.kt`, `TelemetryReporter.kt` | Interfaces domain use cases depend on, implemented by `data/`/`platform/` |
| `domain/usecase` | `ScanFolderUseCase.kt`, `HandleThreatUseCase.kt`, `SyncSignaturesUseCase.kt` | Orchestration logic, no Android APIs |
| `data/network` | `ApiClient.kt`, `ApiService.kt` | Retrofit + OkHttp + kotlinx.serialization client, DTOs |
| `data/repository` | `AndroidSignatureRepository.kt`, `BackendTelemetryReporter.kt` | Adapts network DTOs to domain models; SharedPreferences signature cache |
| `platform` | `AndroidFileScanner.kt`, `AndroidQuarantineRepository.kt` | SAF-based file access, hashing, AES-GCM quarantine, notifications |
| `ui` | `MainActivity.kt` | Manual dependency wiring (`wireDependencies()`), button-driven scan/sync |

There is no DI framework (Hilt/Koin) — `MainActivity.wireDependencies()`
(`android-app/app/src/main/java/com/avengine/antivirus/ui/MainActivity.kt:62-74`) manually
constructs every use case and adapter. This is fine at current scale but doesn't scale past a
single-screen app.

**Manifest posture** (`android-app/app/src/main/AndroidManifest.xml`):
- Permissions: `INTERNET`, `POST_NOTIFICATIONS` (lines 5-6).
- `android:allowBackup="false"` (line 9) — quarantine/signature data excluded from Android auto-backup.
- `android:usesCleartextTraffic="true"` (line 12) — plaintext HTTP allowed app-wide, commented in the manifest itself as temporary for reaching the dev backend over `10.0.2.2`.

---

## 5. Backend Architecture

FastAPI app, same layered structure as Android:

```
presentation/  FastAPI routes, Pydantic schemas, auth check, Jinja2 rendering  → api.py, schemas.py
application/   Use cases + repository Protocols                                → services.py, ports.py
domain/        Pure dataclasses, no framework/DB/HTTP imports                   → models.py
infrastructure/ SQLite adapter implementing the application Protocols          → sqlite_repositories.py
main.py        ASGI entrypoint only: `app = create_app()`
db.py          Legacy compatibility wrapper, delegates to the same SQLiteStore
```

- `create_app()` (`backend/app/presentation/api.py:22-95`) builds one `SQLiteStore`, one
  `SignatureService`, one `TelemetryService`, registers a security-headers middleware, and defines
  six routes: `GET /health`, `GET /signatures`, `POST /telemetry`, `GET /telemetry`, `GET /devices`,
  `GET /dashboard`.
- `SQLiteStore` (`backend/app/infrastructure/sqlite_repositories.py:48`) owns three tables:
  `signatures`, `bundle_meta`, `detections`, with column-migration logic
  (`_migrate_existing_tables`, line 173) so an older on-disk DB gets new columns added in place.
- `SignatureService.current_bundle()` and `TelemetryService.record_detection/recent_detections/device_statuses`
  (`backend/app/application/services.py`) are thin pass-throughs, with only range validation on
  `limit` (lines 23-24, 28-29).
- `backend/db.py` is a documented legacy shim ("New code should use the clean architecture modules
  under `app/`") — it is not dead code, it re-exports the same `SQLiteStore` instance shape for any
  older imports.

---

## 6. Signature Engine Architecture

Single source of truth: `signatures/signatures.yaml` — currently `version: 2`, 4 entries: one real
EICAR test signature and three fabricated "dummy-*" demo entries for trojan/PUA/spyware categories
(`signatures/signatures.yaml:14-39`).

`signatures/generate.py`:
- Validates each entry's hash format: 32-hex MD5 / 64-hex SHA256, **or** a `dummy-*`-prefixed
  string as an explicit demo escape hatch (lines 21-22, 49-52).
- Writes the **same** JSON bundle to two locations: `backend/signatures.json` and
  `android-app/app/src/main/assets/signatures.json` (lines 19-20, 43-46) — this is the only place
  the two copies are kept in sync, and it is a manual step (`python generate.py`), not triggered
  by CI or a build hook.

Backend load path: `SQLiteStore._load_signature_bundle()`
(`backend/app/infrastructure/sqlite_repositories.py:193-215`) reads `backend/signatures.json` on
startup and only replaces the `signatures` table if `bundle_meta.version` differs from the file's
version.

Android load path: `AndroidSignatureRepository.currentBundle()`
(`android-app/.../data/repository/AndroidSignatureRepository.kt:21-30`) reads from a SharedPreferences
cache, falling back to the bundled `assets/signatures.json` on first launch and seeding the cache
from it.

**Gap:** the `dummy-*` hash escape hatch exists in both `generate.py` and the backend's
`DetectionIn` validator (`backend/app/presentation/schemas.py:10-11, 29, 39`). It is intentional
for demo purposes but is effectively a validation bypass and must not reach a non-demo deployment
without removal or environment-gating.

---

## 7. Runtime Flows

### 7.1 On-demand scan flow
1. User taps "pick folder" → `ActivityResultContracts.OpenDocumentTree()`, app takes a persistable
   URI permission (`MainActivity.kt:36-46`).
2. User taps "scan" → `ScanFolderUseCase.scan()` (`domain/usecase/ScanFolderUseCase.kt:11-33`)
   loads the current signature bundle and builds SHA256/MD5 lookup maps.
3. `AndroidFileScanner.scan()` (`platform/AndroidFileScanner.kt:14-18`) recurses the SAF
   `DocumentFile` tree on `Dispatchers.IO`, depth-capped by `MAX_SCAN_DEPTH` (line 25), hashing
   each file once for both MD5 and SHA-256.

### 7.2 Threat detection flow
- `ScanFolderUseCase.scan()` maps each hashed file against the bundle: SHA-256 match checked
  first, MD5 checked only as a fallback (`ScanFolderUseCase.kt:16-32`). A match produces a
  `ScanMatch` carrying which hash type matched.

### 7.3 Quarantine / handling flow
1. `HandleThreatUseCase.handle()` (`domain/usecase/HandleThreatUseCase.kt:12-17`) calls
   `AndroidQuarantineRepository.quarantine()`.
2. That method (`platform/AndroidQuarantineRepository.kt:33-59`) opens the file via
   `ContentResolver`, AES/GCM-encrypts it with a key generated/retrieved from Android Keystore
   (`getOrCreateKey()`, lines 74-91), writes IV-prefixed ciphertext into an app-private
   `quarantine/` directory, then deletes the original via `DocumentFile.delete()`.
3. Outcome is captured explicitly, not assumed: `QuarantineResult(copied, originalDeleted, reason)`
   distinguishes "copy failed" from "encrypted but original delete failed" (lines 42-58); the
   `quarantined` flag is only true if **both** steps succeeded (`ScanModels.kt:22-23`).
4. On success, a local notification is shown, gated on the `POST_NOTIFICATIONS` runtime permission
   for API 33+ (`AndroidQuarantineRepository.kt:93-111`).
5. `HandleThreatUseCase` derives a verdict (`"quarantined"` or `"flagged"`) and always calls the
   telemetry reporter next, regardless of quarantine success (`HandleThreatUseCase.kt:13-15`).

### 7.4 Telemetry reporting flow
1. `BackendTelemetryReporter.report()` (`data/repository/BackendTelemetryReporter.kt:22-38`) builds
   a `DetectionReport` (device ID from `Settings.Secure.ANDROID_ID`, hashes, filename, signature
   metadata, verdict) and POSTs to `/telemetry`, wrapped in `runCatching` with **no retry and no
   failure surfaced to the use case** — a failed POST is silently dropped.
2. Backend `POST /telemetry` (`backend/app/presentation/api.py:53-64`) validates the body against
   `DetectionIn` (`presentation/schemas.py:14-41`: length caps, hash-format regex, literal
   `verdict`/`matched_hash_type` enums) and requires `_require_api_key` (line 56).
3. `_require_api_key` (`api.py:98-104`) is **opt-in**: if `AVENGINE_API_KEY` is unset, the check
   returns immediately with no verification; if set, it does a constant-time comparison
   (`hmac.compare_digest`) against `X-API-Key`.
4. On success, `TelemetryService.record_detection()` persists via `SQLiteStore.add()`
   (`infrastructure/sqlite_repositories.py:91-111`).

### 7.5 Signature generation / sync flow
1. Maintainer edits `signatures/signatures.yaml`, bumps `version`, runs `python generate.py`
   manually.
2. `generate.py` validates every entry and writes both `backend/signatures.json` and
   `android-app/.../assets/signatures.json` (see Section 6).
3. Backend picks up the new bundle on next process start (`_load_signature_bundle`, version-gated).
4. Android picks up the new bundle only when the user taps "sync," which calls
   `SyncSignaturesUseCase.sync()` → `AndroidSignatureRepository.refreshFromBackend()`
   (`AndroidSignatureRepository.kt:32-41`): calls `GET /signatures`, compares `version`, and only
   overwrites the local cache if the version changed. This is a **full replace**, not a delta.

### 7.6 Dashboard/admin view flow
1. Operator requests `GET /dashboard` (`backend/app/presentation/api.py:83-93`) — **no
   authentication dependency on this route**.
2. Handler fetches up to 200 recent detections and 100 device statuses via `TelemetryService`,
   passes them to Jinja2, which autoescapes values into `backend/templates/dashboard.html`.
3. Two tables render: device status (id, detection count, last verdict/threat, last-seen) and the
   full detection log (all fields, including hashes).

---

## 8. Data Flow Diagram Explanation

No diagram is included in this document (per current instructions); this section explains the
shape a diagram would take, for Day 2 diagramming work.

The system has exactly two data-carrying edges crossing the Android ↔ Backend trust boundary:

- **Signature bundle, backend → Android**: `GET /signatures` returns the full `SignatureBundle`
  JSON. One-directional, pull-based, unauthenticated, unsigned.
- **Detection telemetry, Android → backend**: `POST /telemetry` sends one `DetectionReport` per
  quarantine/flag event. One-directional, push-based, optionally authenticated via API key.

Everything else is local to one side:
- Inside Android: folder URI → file bytes → hashes → signature match → quarantine file (encrypted,
  app-private storage) + notification.
- Inside backend: SQLite is the single data store read by both the telemetry endpoints and the
  dashboard — there is no separate analytics store or message queue.

A diagram should show these as two boxes (Android device, Backend server) connected by exactly
those two arrows, with the signature YAML/generation pipeline drawn as an offline, human-triggered
process feeding both boxes independently (not a live third node).

---

## 9. Trust Boundaries

| Boundary | Description | Evidence |
|---|---|---|
| User-selected file content | Untrusted — arbitrary bytes from user-picked folders | `AndroidFileScanner.scan()`, `platform/AndroidFileScanner.kt:14-18` |
| Android app ↔ Backend network | Untrusted transport by default — plaintext HTTP allowed | `AndroidManifest.xml:12`, `ApiClient.kt:11` |
| Backend ↔ Android signature bundle | Backend response is trusted blindly by the app — no signing/verification | `AndroidSignatureRepository.refreshFromBackend()`, lines 32-41 |
| Client-reported telemetry | Backend trusts client-supplied hashes/metadata beyond schema-level validation — no device identity proof | `presentation/schemas.py:14-41`, `_require_api_key` opt-in at `api.py:98-104` |
| Backend ↔ Dashboard viewer | Anyone reaching the HTTP port is implicitly trusted — no auth boundary exists here today | `api.py:83-93` has no `Depends()` |
| Backend ↔ Local filesystem/DB | SQLite file (`backend/avengine.db`) is trusted backend-local state, correctly excluded from git (`backend/.gitignore:4`) | verified via `git ls-files` |

---

## 10. Assets to Protect

1. **Quarantined malware samples** (on-device, encrypted) — must not be readable/exfiltratable by
   other apps or restorable without authorization.
2. **Signature bundle integrity** — a tampered bundle could hide real malware (remove a hash) or
   cause false positives (add innocuous hashes) app-wide.
3. **Detection telemetry / device inventory** (backend DB + dashboard) — reveals which devices are
   infected, with what, and when; sensitive from a privacy and OpSec standpoint.
4. **Backend API key** (`AVENGINE_API_KEY` env var) — the only credential in the system today.
5. **Android Keystore quarantine key** — compromise would let an attacker decrypt all quarantined
   samples on that device.
6. **Dashboard availability/confidentiality** — currently the single pane of glass for all
   detection data across all devices, unauthenticated.

---

## 11. Attack Surface Map

| Surface | Exposure | Notes |
|---|---|---|
| `GET /signatures` | Network, unauthenticated (by design — public signature feed) | No integrity signing; MITM-substitutable bundle |
| `POST /telemetry` | Network, optionally authenticated | Off by default; input validated but hash format has a `dummy-*` bypass |
| `GET /telemetry`, `GET /devices` | Network, **unauthenticated always** | No auth dependency exists on these routes at all |
| `GET /dashboard` | Network, **unauthenticated always** | Full detection log + device list, HTML rendered server-side |
| User-picked folder contents | Local, adversary-controlled bytes | Parsed only for hashing — no file-format parsing, so limited parser attack surface |
| SAF `DocumentFile` recursion | Local | Depth-capped (`MAX_SCAN_DEPTH`) to bound recursion cost |
| Android IPC | `MainActivity` exported with `android.intent.category.LAUNCHER` | Standard launcher exposure only; no custom exported components beyond the launcher activity (`AndroidManifest.xml:19-26`) |
| Cleartext network transport | Network (MITM) | `usesCleartextTraffic="true"`, plaintext dev backend URL |

---

## 12. STRIDE Threat Model Table

| Category | Threat | Affected Component | Current Mitigation | Gap |
|---|---|---|---|---|
| **Spoofing** | Fake device submits fabricated detections | `POST /telemetry` | Optional API key (shared secret) | No per-device identity/credential; API key off by default |
| **Spoofing** | Malicious backend (MITM/DNS spoof) serves a fake signature bundle | `GET /signatures` | None | No bundle signing or TLS pinning; cleartext allowed |
| **Tampering** | Signature bundle modified in transit or at rest to hide a hash | Signature sync flow | Bundle versioning (detects change, not malicious change) | No cryptographic signature/HMAC over the bundle |
| **Tampering** | Quarantined file tampered on-device | `platform/AndroidQuarantineRepository.kt` | AES-GCM (provides integrity + confidentiality for the ciphertext itself) | No separate manifest/audit log of quarantine actions |
| **Repudiation** | No record of who changed signatures or viewed dashboard data | Backend admin surface | None | No audit logging anywhere in `backend/app/` |
| **Information Disclosure** | Dashboard leaks full detection log + device inventory to anyone who can reach the port | `GET /dashboard`, `GET /telemetry`, `GET /devices` | None (server-rendered, same-origin only) | No auth; explicitly documented as unauthenticated in `docs/clean-architecture.md:96` |
| **Information Disclosure** | Plaintext network traffic readable by a network attacker | Android ↔ Backend transport | None for the default dev config | `usesCleartextTraffic="true"`; HTTPS not enforced |
| **Denial of Service** | Flood of `/telemetry` POSTs exhausts SQLite/disk | `POST /telemetry` | None | No rate limiting anywhere in `api.py` |
| **Denial of Service** | Deeply nested or huge folder selected for scan | `AndroidFileScanner.scanDirectory()` | Depth cap (`MAX_SCAN_DEPTH`) | No file-count/size cap, no cancellation control exposed to the user |
| **Elevation of Privilege** | N/A at current scope — app runs in standard user-space sandbox | Android app | Standard Android app sandboxing | Not applicable; no privileged mode requested (by design, see `docs/mvp-status.md`) |

---

## 13. Existing Security Controls

Verified in code:

- **Quarantine encryption at rest**: AES/GCM with a key generated in and never leaving Android
  Keystore (`AndroidQuarantineRepository.kt:74-91`), `PURPOSE_ENCRYPT/DECRYPT`, GCM block mode,
  no-padding, randomized encryption required.
- **Backup exclusion**: `android:allowBackup="false"` (`AndroidManifest.xml:9`) prevents Android
  auto-backup from exfiltrating quarantine/signature cache data.
- **Explicit partial-failure tracking** in quarantine: the domain model refuses to report success
  unless both copy and delete succeeded (`ScanModels.kt:22-23`).
- **Strict server-side input validation**: field length caps, hash-format regex, literal enum
  fields on every telemetry POST (`presentation/schemas.py:14-41`).
- **Constant-time API key comparison**: `hmac.compare_digest` used, not `==`
  (`presentation/api.py:103`) — avoids timing side-channels when the key check is enabled.
- **Security response headers on every response**: `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`
  (`presentation/api.py:33-39`).
- **Privacy-by-design telemetry**: only hashes + metadata are transmitted, never file content
  (confirmed across `DetectionReport`/`DetectionIn`, no file-body field exists anywhere in either
  schema).
- **Secrets/DB hygiene**: `backend/avengine.db` and `android-app/local.properties` are gitignored
  and confirmed absent from git history (`backend/.gitignore:4`, `git ls-files` check).
- **Notification permission gating**: quarantine notifications check `POST_NOTIFICATIONS` grant
  status before calling `notify()` on API 33+ (`AndroidQuarantineRepository.kt:104-110`).

---

## 14. Missing Security Controls / Gaps

Everything below is **not implemented** — confirmed by absence in the source, and largely
corroborated by the project's own `docs/clean-architecture.md` "Security Hardening Roadmap"
(lines 75-88):

| Gap | Impact | Status |
|---|---|---|
| Signature bundle signing/verification | App/backend blindly trust `GET /signatures` response | **Missing** |
| Mandatory backend authentication | `_require_api_key` is a no-op unless an env var is manually set | **Missing (opt-in only)** |
| Dashboard authentication/RBAC | `GET /dashboard`, `GET /telemetry`, `GET /devices` are fully open | **Missing** |
| HTTPS enforcement | Cleartext HTTP allowed app-wide | **Missing** |
| Device identity / enrollment | `ANDROID_ID` self-reported, no registration or token issuance | **Missing** |
| Replay protection | No nonce/timestamp signing on telemetry | **Missing** |
| Rate limiting | No throttling on any endpoint | **Missing** |
| Audit logging | No record of signature changes or dashboard access | **Missing** |
| Quarantine restore/management | One-way quarantine; no UI or use case to inspect/restore/delete | **Missing** |
| Telemetry delivery guarantees | Failed POSTs are silently dropped, no retry/queue | **Missing** |
| Automated test coverage | Only 2 tests exist, covering `TelemetryService` alone (`backend/tests/test_application_services.py`) | **Minimal — CodeGraph flags nearly every Android symbol and most backend infra/presentation code as untested** |
| Production datastore | SQLite only; no Postgres/migration path yet | **Planned** (per `docs/mvp-status.md:24`) |
| Delta/incremental signature sync | Full-bundle replace only | **Planned** (per `docs/mvp-status.md:25`) |
| `dummy-*` hash validation bypass | Demo convenience doubles as a validation weak point | **Present by design — must be removed/gated before any non-demo deployment** |

---

## 15. Privacy Considerations

- Telemetry payload (`DetectionReport` / `DetectionIn`) contains: device ID (`ANDROID_ID`), file
  hashes, file **name** (not full path — SAF gives a relative display name), signature metadata,
  and verdict. No file content is ever transmitted — confirmed by inspecting both the Android DTO
  (`data/network/ApiService.kt:23-34`) and the backend schema (`presentation/schemas.py:14-23`);
  neither has a body/content field.
- File **names** can still be privacy-sensitive (e.g., a filename embedding a person's name or a
  path fragment) and are stored in plaintext in SQLite and shown in the unauthenticated dashboard —
  this is a privacy gap combined with the dashboard-auth gap in Section 14.
- Device ID is `Settings.Secure.ANDROID_ID`, which is app+device+user scoped on modern Android (not
  a global hardware identifier), which is a reasonable default, but it is still a stable
  per-device identifier persisted server-side indefinitely with no expiry/rotation.
- No consent flow, privacy notice, or opt-out control exists in the app for telemetry reporting —
  reporting happens unconditionally as part of `HandleThreatUseCase.handle()`.

---

## 16. Open Questions / Day 2 Risks

1. Who is the intended operator of the dashboard, and does it ever need to be internet-facing?
   This determines whether dashboard auth is a Day 2 blocker or a later hardening item.
2. Should `AVENGINE_API_KEY` become mandatory (fail closed) rather than optional (fail open) before
   any deployment beyond a laptop demo?
3. What is the actual threat model for the signature bundle transport — is a self-signed
   HMAC/signature scheme sufficient, or does this need full TLS + bundle signing?
4. Is a background/scheduled scan (foreground service) in scope for Day 2, and if so, what battery
   and permission-prompt UX does that require?
5. Does the "quarantine" need a restore path for false positives before this goes near real users,
   given there is currently no way to get a file back out?
6. What is the retention/deletion policy for telemetry data (file names, device IDs) once this
   moves past a demo?
7. Is SQLite acceptable for Day 2 scale, or does the Postgres migration need to happen before more
   test devices are added?

---

## 17. Day 1 Completion Summary

Day 1 architecture and threat-modeling work is complete for the current MVP scope:

- Full Android and backend architectures mapped to real files, layer by layer.
- All six runtime flows (scan, detection, quarantine, telemetry, signature sync, dashboard) traced
  end-to-end with file/line evidence.
- Trust boundaries, assets, attack surface, and a full STRIDE table produced against actual code,
  not assumptions.
- Existing controls (Keystore-backed quarantine encryption, input validation, security headers,
  constant-time key comparison, gitignored secrets/DB) are verified as real and working.
- Missing controls (dashboard auth, mandatory telemetry auth, bundle signing, rate limiting, audit
  logging, replay protection) are enumerated and cross-checked against the project's own
  `docs/clean-architecture.md` roadmap, which independently confirms the same gaps.
- No feature in this document is overclaimed: every "Missing"/"Planned" label was verified by
  absence-of-code, not inferred from documentation alone.

This document supersedes the previous lighter-weight `docs/architecture-and-threat-model.md` and
is the baseline for Day 2 planning (diagrams, prioritized hardening backlog, and any new runtime
flows added after this point).
