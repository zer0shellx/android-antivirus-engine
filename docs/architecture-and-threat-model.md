# Architecture & Threat Model — AVEngine (Project 4: Android Antivirus Engine)

**Deliverable:** D1 — Architecture & Threat Model Document
**Scope:** Android scanner app + FastAPI backend + signature pipeline, as they exist in this repository today.

This document is written directly against the current source tree. Every claim of "implemented"
points to a real file. Anything not present in code is explicitly marked **Missing** or
**Planned** — nothing here is aspirational unless labeled as such.

> **Revision note.** An earlier version of this document described the `com.avengine.antivirus`
> module (`ScanFolderUseCase`, `AndroidFileScanner`, Retrofit `ApiClient`, …) that commit
> `4abdb04` deleted and replaced with the `com.sentinel.antivirus` app. Those classes no longer
> exist; the document was rewritten against the real tree. Claims below were re-verified by
> reading the current source, not carried over.

---

## 1. Executive Summary

AVEngine is a working prototype of an Android antivirus engine plus a companion backend. The
Android app enumerates installed apps, hashes APKs and user-picked files with MD5 and SHA-256,
matches those hashes against a ~13k-entry signature bundle, encrypts matches into a local
quarantine vault, and reports detection metadata to a backend. The backend stores that telemetry
in SQLite and renders a server-side dashboard.

Detection fuses **hash signatures** with static manifest, DEX-string, entropy, native-library, and
multi-condition heuristic evidence. There is **no real-time file-system monitor**: the app learns
about a package from post-install events, which fire after installation, so it can detect but
never prevent. These are deliberate scope decisions —
see `docs/mvp-status.md`.

Security posture today is "demo-safe, not production-safe". Real and correctly implemented:
AES-GCM + Android Keystore quarantine encryption, and ECDSA P-256 signature-bundle verification
(added after the first revision of this document — see Sections 6 and 13). Still open: backend
authentication is opt-in and off by default, the dashboard has no login, and transport is
cleartext HTTP. See Sections 13–14.

---

## 2. Current Implementation Scope

**Implemented and verified in code:**
- Installed-app enumeration via `PackageManager` (`data/AppCatalog.kt`).
- Full-device scan: adaptive fast/deep/cached analysis of every installed APK
  (`data/DeviceScanner.kt`, `data/deep/ScanOrchestrator.kt`).
- On-demand folder scan via Storage Access Framework (`data/StorageScanner.kt`).
- Single-file scan with APK metadata parsing (`data/ApkScanner.kt`).
- MD5 + SHA-256 hashing, single pass per file (`data/Hashing.kt`).
- Hash-based signature matching, SHA-256 primary / MD5 fallback (`data/SignatureDb.kt`).
- Permission + service risk scoring over real app data (`data/RiskEngine.kt`).
- Post-install/update deep analysis via `PackageInstallReceiver` → `PackageScanJobService`.
- Explainable verdict fusion and de-duplicated local scan history.
- AES-GCM encrypted quarantine using Android Keystore-backed keys (`data/Quarantine.kt`).
- **ECDSA P-256 signature-bundle verification** (`data/BundleVerifier.kt`,
  `backend/app/infrastructure/signing.py`).
- Detection telemetry POST to backend, with optional API-key gate (`data/Backend.kt`).
- Cloud signature sync (full bundle replace, version-gated).
- Server-rendered admin dashboard (device status + detection log).
- Security response headers on all backend responses.
- Strict Pydantic input validation on the telemetry endpoint.

**Explicitly out of scope for this MVP (per `docs/mvp-status.md`):**
- Real-time file-system monitoring (inotify/fanotify) and install *prevention* — the brief assumes
  a signed system-level app; this is a normal user-installed APK, so the honest ceiling is
  post-install detection.
- Dynamic/behavioral analysis (API hooking, runtime instrumentation) — static hashing plus
  manifest-derived risk scoring only.
- On-device ML zero-day classification.

**Not yet built (gaps, not scope decisions) — detailed in Section 14:**
- Mandatory backend authentication.
- Dashboard authentication/RBAC.
- HTTPS enforcement.
- Delta/incremental signature updates — full bundle re-sync only.
- Scheduled/background sync — sync is a manual tap.
- Rate limiting, replay protection, audit logging.

---

## 3. Repository Structure Overview

```
AVEngine/
├── android-app/app/src/main/
│   ├── AndroidManifest.xml
│   ├── assets/signatures.json                 (bundled signature snapshot, ~13k entries)
│   ├── assets/signing_key.pub                 (public key for bundle verification)
│   └── java/com/sentinel/antivirus/
│       ├── MainActivity.kt      screen stack, bottom nav, Nav implementation
│       ├── core/                Prefs.kt, Ui.kt (view DSL), LinkScanner.kt
│       ├── data/                AppCatalog, Hashing, SignatureDb, BundleVerifier,
│       │                        Backend, DeviceScanner, ApkScanner, StorageScanner,
│       │                        Quarantine, RiskEngine, ProtectionLog, Models, SampleData
│       ├── service/             ProtectionService, PackageInstallReceiver,
│       │                        FloatingShieldService
│       └── ui/                  Navigator.kt (Screen graph + Nav), RingView.kt,
│                                screens/ (one builder per screen)
├── backend/
│   ├── main.py                                (ASGI entrypoint only)
│   ├── db.py                                  (legacy compatibility shim over SQLiteStore)
│   ├── signing_key.pem                        (gitignored — bundle signing private key)
│   ├── app/
│   │   ├── domain/models.py
│   │   ├── application/ports.py, services.py
│   │   ├── infrastructure/sqlite_repositories.py, signing.py
│   │   └── presentation/api.py, schemas.py
│   ├── templates/dashboard.html
│   ├── signatures.json                        (generated, not hand-edited)
│   ├── avengine.db                             (gitignored, local SQLite file)
│   └── tests/test_application_services.py, test_signing.py
├── signatures/
│   ├── signatures.yaml                        (curated source of truth)
│   ├── imported.json                          (bulk MalwareBazaar feed)
│   ├── import_bazaar.py                       (writes imported.json)
│   ├── keygen.py                              (generates the signing keypair)
│   └── generate.py                             (merges both, writes signatures.json ×2)
└── docs/
```

**The backend follows Clean Architecture; the Android app does not.** The backend has a real
domain → application → infrastructure/presentation dependency direction (Section 5). The Android
app is organised by technical role (`core` / `data` / `service` / `ui`) with no domain layer, no
ports, and no use-case objects: screens call `data/` singletons directly, and `MainActivity`
implements the `Nav` interface that screens depend on. That is a reasonable shape at this size,
but it should not be described as Clean Architecture.

---

## 4. Android App Architecture

Dependency direction: `ui → data → platform APIs`. There is no domain layer; `data/` objects call
Android APIs directly.

| Layer | File(s) | Responsibility |
|---|---|---|
| `core` | `Prefs.kt`, `Ui.kt`, `LinkScanner.kt` | SharedPreferences store; programmatic view DSL; offline URL heuristics |
| `data` (models) | `Models.kt`, `SampleData.kt` | `AppInfo`, `Signature`, `SigMatch`, `ServiceInfo`, `Weight`; fallback dataset + scoring weights |
| `data` (engine) | `Hashing.kt`, `SignatureDb.kt`, `RiskEngine.kt`, `deep/` | Hash signatures; DEX/static rules; verdict fusion and caching |
| `data` (sources) | `AppCatalog.kt`, `DeviceScanner.kt`, `ApkScanner.kt`, `StorageScanner.kt` | `PackageManager` enumeration; full-device, single-file and SAF-tree scans |
| `data` (response) | `Quarantine.kt`, `ProtectionLog.kt`, `ScanHistory.kt`, `ScanResultProcessor.kt` | AES-GCM vault; persistent evidence; notification/telemetry policy |
| `data` (network) | `Backend.kt`, `BundleVerifier.kt` | `HttpURLConnection` client (no Retrofit); ECDSA bundle verification |
| `service` | `ProtectionService.kt`, `PackageInstallReceiver.kt`, `PackageScanJobService.kt`, `FloatingShieldService.kt` | Event trigger; durable post-install deep scan; overlay link scanner |
| `ui` | `Navigator.kt`, `screens/`, `RingView.kt` | `Screen` graph + `Nav` interface; one builder function per screen |

There is no DI framework and no wiring layer — `data/` objects are Kotlin `object` singletons,
initialised with a `Context` in `MainActivity.onCreate` (`Prefs.init`, `Quarantine.init`,
`ProtectionLog.init`, `AppCatalog.load`). Simple at this scale; it makes the engine harder to
unit-test, which is why `SignatureDb`/`RiskEngine` tests run against the compiled-in fallback and
`BundleVerifier`'s crypto is split into a pure-JVM `Ecdsa` object.

**Manifest posture** (`android-app/app/src/main/AndroidManifest.xml`):
- Permissions: `INTERNET`, `POST_NOTIFICATIONS`, `FOREGROUND_SERVICE`,
  `FOREGROUND_SERVICE_SPECIAL_USE`, `SYSTEM_ALERT_WINDOW`, `QUERY_ALL_PACKAGES`.
- `QUERY_ALL_PACKAGES` is required to enumerate every installed app for analysis and would need a
  Play policy declaration before publishing.
- `android:allowBackup="false"` — quarantine records and the passcode hash are excluded from
  Android auto-backup. (The vault ciphertext is unreadable off-device regardless: its Keystore key
  is never backed up.)
- Release builds reject cleartext traffic; debug permits loopback development hosts only.
- Only `MainActivity` is exported (launcher). Services are `exported="false"`.
- `PackageInstallReceiver` is **registered at runtime** by `ProtectionService`, not in the
  manifest — `PACKAGE_ADDED` is not delivered to manifest-declared receivers on modern Android.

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

Two sources, merged by `signatures/generate.py`:

- `signatures/signatures.yaml` — curated, `version: 3`, 4 entries: one real EICAR test signature
  and three fabricated `dummy-*` demo entries for trojan/PUA/spyware categories.
- `signatures/imported.json` — 13,325 real Android malware hashes (apk/dex/jar) pulled from the
  MalwareBazaar CSV dump by `signatures/import_bazaar.py`. **Hashes and metadata only — no
  samples are ever downloaded.**

Merged total: **13,329 signatures**, satisfying the brief's 10,000+ MVP target. Curated entries
win on a SHA-256 collision, and `generate.py` dedupes by SHA-256 (required: the backend's
`signatures` table uses `sha256` as PRIMARY KEY).

`generate.py` validates each entry's hash format (32-hex MD5 / 64-hex SHA-256, **or** a
`dummy-*`-prefixed string as an explicit demo escape hatch) and writes the **same** JSON bundle to
`backend/signatures.json` and `android-app/app/src/main/assets/signatures.json`. This is the only
thing keeping the two copies in sync, and it is a manual step — not CI or a build hook.

**Bundle signing** (`signatures/keygen.py`, `backend/app/infrastructure/signing.py`,
`android-app/.../data/BundleVerifier.kt`):
- `keygen.py` generates an ECDSA **P-256** keypair. Private half → `backend/signing_key.pem`
  (gitignored); public half → `assets/signing_key.pub`, compiled into the APK.
- P-256 rather than Ed25519 because the platform JCA only gained Ed25519 at API 33 and `minSdk`
  is 24.
- `GET /signatures` serves pre-serialized bytes and signs *those exact bytes*, returning the
  detached signature in the `X-Signature` header (plus `X-Signature-Key-Id`). Signing the wire
  bytes rather than a re-serialization removes any chance of the two sides disagreeing about JSON
  formatting.
- The device verifies the received bytes before parsing and **fails closed**: no signature, no
  key, bad key, or mismatch all reject the bundle. A rejected bundle surfaces as "Sync blocked",
  distinct from "backend unreachable", so tampering is never mistaken for a network blip.

Backend load path: `SQLiteStore._load_signature_bundle()` reads `backend/signatures.json` on
startup and only replaces the `signatures` table if `bundle_meta.version` differs.

Android load path: `SignatureDb.load()` parses the bundled `assets/signatures.json`, then lets a
previously synced bundle in `filesDir` override it if its version is `>=`. Parsing ~2.5 MB of JSON
is done off the main thread and once per process; matching uses SHA-256/MD5 hash maps rather than
a scan.

**Gaps:**
- The `dummy-*` hash escape hatch exists in both `generate.py` and the backend's `DetectionIn`
  validator (`backend/app/presentation/schemas.py`). Intentional for demo purposes, but it is
  effectively a validation bypass and must not reach a non-demo deployment without removal or
  environment-gating.
- `import_bazaar.py` **guesses** category/severity from the MalwareBazaar signature string, and
  falls back to `trojan` / `high` when nothing matches. ~48% of dump rows are unnamed, so a large
  share of the imported corpus carries a default label rather than an evidenced one. The hash
  match itself is sound; the *category and severity shown next to it* are low-confidence.
- Bundles are re-read from SQLite, re-serialized and re-signed on **every** `GET /signatures` —
  ~2.5 MB per request, uncached.

---

## 7. Runtime Flows

### 7.1 Scan flows

There are three, all hashing with `Hashing.hash()` (one pass, MD5 + SHA-256) and matching with
`SignatureDb.match()`:

1. **Full-device scan** (`DeviceScanner.run`, Scan screen): iterates `AppCatalog.apps`, hashes each
   app's APK at `srcDir`, writes `sig`/`sha256` back onto the `AppInfo` so the whole UI reflects
   the result. Reports every match via telemetry unless the app is on the local ignore list.
2. **Folder scan** (`StorageScanner.scan`, Storage screen): user grants a tree via
   `ActivityResultContracts.OpenDocumentTree()`; walks it iteratively (explicit stack, not
   recursion), hashing every `apk/apks/xapk/dex/jar/zip`, capped at `MAX_FILES = 500`.
3. **Single-file scan** (`ApkScanner.scan`, APK screen): user picks any file via `GetContent`;
   copied to a cache temp file (needed for both hashing and `getPackageArchiveInfo`), hashed,
   parsed for APK metadata when valid, then matched. An EICAR test file detects end-to-end here.

All three run on a background `Thread` and call `SignatureDb.load()` first, which blocks until the
bundle is parsed.

### 7.2 Threat detection flow
- `SignatureDb.match()` checks SHA-256 first (stronger identifier), MD5 only as a fallback,
  against pre-built hash maps. A match returns a `SigMatch` carrying which hash type matched.
- `ScanOrchestrator` applies manifest rules, selectively opens APKs for DEX/static inspection, and
  caches unchanged SHA/rule-version results. `VerdictEngine` fuses the evidence; heuristics can
  produce `SUSPICIOUS` or `HIGH_RISK`, while only a known hash produces `MALICIOUS`.

### 7.3 Post-install detection flow
1. `ProtectionService` (foreground service) registers `PackageInstallReceiver` at runtime for
   `PACKAGE_ADDED` / `PACKAGE_REPLACED`.
2. The receiver only schedules `PackageScanJobService`; it performs no blocking work in
   `onReceive`.
3. The job refreshes package metadata and forces a deep static scan. `ScanResultProcessor`
   persists evidence, de-duplicates findings, notifies, and reports actionable telemetry.
4. **This is detection, not prevention.** `PACKAGE_ADDED` fires *after* the install completes, so
   the app is already on the device and able to run. The UI vocabulary reflects this: installs are
   "vetted", threats are "detected", never "blocked".

### 7.4 Quarantine / handling flow
1. `MainActivity.quarantineScannedFile()` calls `Quarantine.quarantine()` on a worker thread.
2. That opens the file via `ContentResolver`, AES/GCM-encrypts it with a key generated in and
   never leaving Android Keystore (`getOrCreateKey()`), and writes IV-prefixed ciphertext into an
   app-private `quarantine/` directory. The IV prefix makes each blob self-describing.
3. Removal of the original is attempted **only after** the copy is safely encrypted, via
   `DocumentsContract.deleteDocument`, and the outcome is recorded, not assumed:
   `QuarantineRecord.originalRemoved` distinguishes "vaulted and removed" from "vaulted, original
   still present". A file picked via `GetContent` is handed over read-only, so deletion usually
   fails — the UI says "original file still on device" rather than implying the threat is gone.
4. Telemetry is reported with verdict `quarantined`.

**Gap:** there is no restore path. A false positive can be deleted from the vault but not put back.

### 7.5 Telemetry reporting flow
1. `Backend.reportAnalysis()` builds the `DetectionIn` payload (anonymous device UUID from
   `Prefs.deviceId`, hashes, engine type, score, reasons, verdict) and POSTs to `/telemetry`.
   Failures are swallowed and return `false` — **no retry, no queue**, so a failed POST is
   silently dropped and scans keep working offline.
2. The device id is a **random UUID generated once and stored in SharedPreferences** — not
   `ANDROID_ID` or any hardware identifier.
3. Backend `POST /telemetry` validates the body against `DetectionIn` (length caps, hash-format
   regex, literal `verdict`/`matched_hash_type` enums) and depends on `_require_api_key`.
4. `_require_api_key` is **opt-in**: if `AVENGINE_API_KEY` is unset the check returns immediately;
   if set it does a constant-time comparison (`hmac.compare_digest`) against `X-API-Key`.
5. On success, `TelemetryService.record_detection()` persists via `SQLiteStore.add()`.

### 7.6 Signature generation / sync flow
1. Maintainer runs `import_bazaar.py` (optional, writes `imported.json`), edits
   `signatures/signatures.yaml`, bumps `version`, runs `python generate.py` manually.
2. `generate.py` merges + validates and writes both bundle copies (Section 6).
3. Backend picks up the new bundle on next process start (`_load_signature_bundle`, version-gated).
4. Android picks it up either on the dashboard's database card, or from `SignatureSyncJob` — a
   platform `JobScheduler` job that runs every 24h on an unmetered network and persists across
   reboot.
5. Either path calls `GET /signatures?since=<local version>`. The backend answers with a delta
   (added/relabelled rows plus removal tombstones), or a full bundle when it cannot compute one.
6. `Backend.fetchSignatures()` reads the exact response bytes, verifies the `X-Signature` header
   via `BundleVerifier`, and only then parses. `SignatureDb.applyUpdate()` merges the delta —
   tombstones removed, then additions appended — and writes the **merged full bundle** back to
   `filesDir`. Storing deltas instead would mean replaying every one on each cold start, and one
   lost file would silently corrupt the database.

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
- **Detection telemetry, Android → backend**: `POST /telemetry` sends one `DetectionIn` per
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
| User-selected file content | Untrusted — arbitrary bytes from user-picked files/folders | `StorageScanner.scan()`, `ApkScanner.scan()` |
| Installed APKs | Untrusted — arbitrary third-party code, read only for hashing | `DeviceScanner.run()`, `AppCatalog.load()` |
| Android app ↔ Backend network | Untrusted transport — plaintext HTTP allowed | `AndroidManifest.xml` (`usesCleartextTraffic`), `Backend.kt` |
| Backend → Android signature bundle | **Verified**: ECDSA P-256 over the exact response bytes; rejected unless it validates against the APK's public key | `BundleVerifier.verify()`, `signing.py` |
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
| SAF `DocumentFile` tree walk | Local | Iterative (explicit stack, no recursion to overflow); capped at `MAX_FILES = 500` |
| Android IPC | `MainActivity` exported with `android.intent.category.LAUNCHER` | Standard launcher exposure only; no custom exported components beyond the launcher activity (`AndroidManifest.xml:19-26`) |
| Cleartext network transport | Network (MITM) | `usesCleartextTraffic="true"`, plaintext dev backend URL |

---

## 12. STRIDE Threat Model Table

| Category | Threat | Affected Component | Current Mitigation | Gap |
|---|---|---|---|---|
| **Spoofing** | Fake device submits fabricated detections | `POST /telemetry` | Optional API key (shared secret) | No per-device identity/credential; API key off by default |
| **Spoofing** | Malicious backend (MITM/DNS spoof) serves a fake signature bundle | `GET /signatures` | None | No bundle signing or TLS pinning; cleartext allowed |
| **Tampering** | Signature bundle modified in transit or at rest to hide a hash | Signature sync flow | Bundle versioning (detects change, not malicious change) | No cryptographic signature/HMAC over the bundle |
| **Tampering** | Quarantined file tampered on-device | `data/Quarantine.kt` | AES-GCM (provides integrity + confidentiality for the ciphertext itself) | No separate manifest/audit log of quarantine actions |
| **Repudiation** | No record of who changed signatures or viewed dashboard data | Backend admin surface | None | No audit logging anywhere in `backend/app/` |
| **Information Disclosure** | Dashboard leaks full detection log + device inventory to anyone who can reach the port | `GET /dashboard`, `GET /telemetry`, `GET /devices` | None (server-rendered, same-origin only) | No auth; explicitly documented as unauthenticated in `docs/clean-architecture.md:96` |
| **Information Disclosure** | Plaintext network traffic readable by a network attacker | Android ↔ Backend transport | None for the default dev config | `usesCleartextTraffic="true"`; HTTPS not enforced |
| **Denial of Service** | Flood of `/telemetry` POSTs exhausts SQLite/disk | `POST /telemetry` | None | No rate limiting anywhere in `api.py` |
| **Denial of Service** | Deeply nested or huge folder selected for scan | `StorageScanner.scan()` | Iterative walk; `MAX_FILES = 500` cap | No per-file size cap, no cancellation control exposed to the user |
| **Elevation of Privilege** | N/A at current scope — app runs in standard user-space sandbox | Android app | Standard Android app sandboxing | Not applicable; no privileged mode requested (by design, see `docs/mvp-status.md`) |

---

## 13. Existing Security Controls

Verified in code:

- **Signature bundle signing/verification**: ECDSA P-256 over the exact served bytes, detached in
  the `X-Signature` header; the device verifies against a public key compiled into the APK and
  **fails closed** (`backend/app/infrastructure/signing.py`, `data/BundleVerifier.kt`). The
  private key is gitignored. Cross-language DER compatibility is pinned by a test that verifies a
  real backend-produced signature from Kotlin (`BundleVerifierTest`).
- **Quarantine encryption at rest**: AES/GCM with a key generated in and never leaving Android
  Keystore (`Quarantine.getOrCreateKey()`), `PURPOSE_ENCRYPT/DECRYPT`, GCM block mode, no-padding,
  randomized encryption required.
- **Cleartext blocked by policy**: `res/xml/network_security_config.xml` sets
  `cleartextTrafficPermitted="false"`; the release build permits no plaintext at all, and the
  debug variant only to loopback (`10.0.2.2`, `localhost`, `127.0.0.1`) for a dev backend. The
  previous app-wide `usesCleartextTraffic="true"` is gone. `Backend.isCleartextBlocked()` mirrors
  the rule so Settings can explain a refusal rather than let it surface as "unreachable".
- **Delta responses are signed like full bundles**: a forged delta is equally dangerous — dropping
  one hash blinds the scanner to it — so `GET /signatures?since=N` goes through the same
  sign-the-exact-bytes path and the same fail-closed verification.
- **Backup exclusion**: `android:allowBackup="false"` prevents Android auto-backup from copying
  quarantine records and the passcode hash off-device.
- **Explicit partial-failure tracking** in quarantine: `QuarantineRecord.originalRemoved` records
  whether the source was actually deleted, and the UI reports that rather than assuming success.
- **Sample data can never masquerade as a real detection**: when `PackageManager` enumeration
  fails, `AppCatalog.fallBackToSamples()` strips every `SigMatch` from the sample apps, so a
  demo-only match cannot appear on a real device (`AppCatalog.kt`).
- **Strict server-side input validation**: field length caps, hash-format regex, literal enum
  fields on every telemetry POST (`presentation/schemas.py`).
- **Constant-time API key comparison**: `hmac.compare_digest` used, not `==` — avoids timing
  side-channels when the key check is enabled.
- **Security response headers on every response**: `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`.
- **Privacy-by-design telemetry**: only hashes + metadata are transmitted, never file content — no
  file-body field exists in either schema. The device id is a random per-install UUID, not a
  hardware identifier.
- **Passcode stored hashed**: salted SHA-256, never clear text (`core/Prefs.kt`). Note this is a
  4-digit PIN gating a UI toggle, not a cryptographic control — a 4-digit space is trivially
  brute-forced offline if the prefs file is obtained.
- **Secrets/DB hygiene**: `backend/avengine.db`, `backend/signing_key.pem` and
  `android-app/local.properties` are gitignored and confirmed absent from git history.
- **Notification permission gating**: threat notifications check `POST_NOTIFICATIONS` grant status
  before calling `notify()` on API 33+.

---

## 14. Missing Security Controls / Gaps

Everything below is **not implemented** — confirmed by absence in the source, and largely
corroborated by the project's own `docs/clean-architecture.md` "Security Hardening Roadmap"
(lines 75-88):

| Gap | Impact | Status |
|---|---|---|
| Mandatory backend authentication | `_require_api_key` is a no-op unless an env var is manually set | **Missing (opt-in only)** |
| Dashboard authentication/RBAC | `GET /dashboard`, `GET /telemetry`, `GET /devices` are fully open | **Missing** |
| Device identity / enrollment | Device UUID is self-reported; no registration or token issuance, so any client can submit telemetry as any device | **Missing** |
| Replay protection | No nonce/timestamp signing on telemetry | **Missing** |
| Rate limiting | No throttling on any endpoint | **Missing** |
| Audit logging | No record of signature changes or dashboard access | **Missing** |
| Quarantine restore | Vaulted files can be listed and deleted, but never restored — a false positive is unrecoverable | **Missing** |
| Telemetry delivery guarantees | Failed POSTs are silently dropped, no retry/queue | **Missing** |
| Stale-bundle detection | The app never warns that definitions are old. The daily job reduces the risk but does not remove it: a device offline for weeks looks identical to one up to date | **Missing** |
| Signature key rotation | Rotating the signing key invalidates every deployed APK — no key-id negotiation or overlap window | **Missing** |
| Production datastore | SQLite only; no Postgres/migration path yet | **Planned** (per `docs/mvp-status.md`) |
| Imported category/severity confidence | ~48% of MalwareBazaar rows are unnamed and fall back to `trojan`/`high`; the UI presents these guesses as fact | **Present — see Section 6** |
| `dummy-*` hash validation bypass | Demo convenience doubles as a validation weak point | **Present by design — must be removed/gated before any non-demo deployment** |
| NDK component | D2 specifies "Kotlin/Java + NDK"; there is no native code or `externalNativeBuild` | **Missing** |
| Automated test coverage | 58 Android unit tests + 20 backend tests cover core hashing, signatures, DEX parsing, rules, verdicts, telemetry storage and update integrity. Android framework services, quarantine, `AppCatalog` and UI still need device tests | **Partial** |

---

## 15. Privacy Considerations

- Telemetry payload (`DetectionIn`) contains: device ID, file hashes, file **name** (or package
  name for installed apps), signature metadata, and verdict. No file content is ever transmitted —
  confirmed by inspecting both the Android payload builder (`Backend.reportDetection()`) and the
  backend schema (`presentation/schemas.py`); neither has a body/content field.
- File **names** can still be privacy-sensitive (e.g., a filename embedding a person's name or a
  path fragment) and are stored in plaintext in SQLite and shown in the unauthenticated dashboard —
  this is a privacy gap combined with the dashboard-auth gap in Section 14.
- Device ID is a **random UUID** generated once and stored in SharedPreferences (`Prefs.deviceId`)
  — not `ANDROID_ID` or any hardware identifier, and it resets if app data is cleared. This is a
  better default than the platform id, but it is still a stable per-install identifier persisted
  server-side indefinitely with no expiry or rotation.
- Scanning an installed app reports its **package name** as `file_name`, so the backend
  accumulates a partial inventory of what is installed on each device.
- No consent flow, privacy notice, or opt-out control exists for telemetry — every match is
  reported unconditionally. The only user control is the per-app ignore list, which suppresses
  reporting for that app in the full-device scan (`DeviceScanner` skips ignored apps).

---

## 16. Open Questions / Risks

1. Who is the intended operator of the dashboard, and does it ever need to be internet-facing?
   This determines whether dashboard auth is a blocker or a later hardening item.
2. Should `AVENGINE_API_KEY` become mandatory (fail closed) rather than optional (fail open) before
   any deployment beyond a laptop demo?
3. Bundle signing now covers forgery; HTTPS is still needed for confidentiality and to stop an
   attacker silently *withholding* updates. Does transport need TLS pinning as well, given the
   public key is already pinned in the APK?
4. How should key rotation work? Rotating today invalidates every deployed APK, since each carries
   exactly one public key with no key-id negotiation.
5. Does quarantine need a restore path for false positives before this goes near real users, given
   there is currently no way to get a file back out?
6. What is the retention/deletion policy for telemetry data (file names, package names, device IDs)
   once this moves past a demo?
7. Is SQLite acceptable at this scale, or does the Postgres migration need to happen before more
   test devices are added?
8. The risk engine awards +25 for "Accessibility service abuse" based on an app *declaring* the
   service in its manifest, not on the user having enabled it
   (`Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES` is never read). This likely inflates
   high-risk counts. Should scoring read actual enablement?

---

## 17. Verification Notes

How the claims in this document were checked, and what that does and does not cover:

- Android and backend architectures were mapped by reading every file under
  `android-app/app/src/main/java/` and `backend/app/`.
- Runtime flows were traced from entry point to storage in source. File references name real
  files; line numbers are deliberately omitted, since they rot faster than the code and an earlier
  revision of this document used precise-looking citations to files that did not exist.
- Existing controls (bundle signing, Keystore-backed quarantine encryption, input validation,
  security headers, constant-time key comparison, gitignored secrets) were verified by reading the
  implementation. Bundle signing was additionally exercised end-to-end against a running server:
  an honest bundle verifies, and a tampered bundle, an attacker-signed bundle, a stripped
  signature, and a truncated bundle are all rejected.
- "Missing" labels were verified by absence-of-code (grep across the tree), not inferred from
  documentation.
- **Not verified:** performance and battery claims. `docs/benchmarking.md` describes the method;
  the results table is empty because no measurement run has been done on a physical device. D7 is
  method-only until it is filled in.

Keep this document honest: if it and the code disagree, the code is right and this file is a bug.
