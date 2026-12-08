![Android Antivirus Engine banner](docs/assets/readme-banner-animated.gif)

# Android Antivirus Engine

[![Typing SVG](https://readme-typing-svg.demolab.com?font=Fira+Code&size=22&pause=1200&color=3DDC84&width=720&lines=Real-time+threat+detection+%26+response;13%2C329+signatures+%C2%B7+on-device+ML+%C2%B7+cloud+reputation;DNS+firewall+%C2%B7+memory+scanning+%C2%B7+quarantine)](https://git.io/typing-svg)

A working Android antivirus. It reads your real installed apps and picked files, and layers
several detection engines over them: **13,329 real malware signatures**, a heuristic rule
engine, an **on-device ML zero-day classifier** (TensorFlow Lite), and **cloud hash
reputation** (VirusTotal, hash-only). Detections are encrypted into a local vault and
reported to a FastAPI fleet backend with a dashboard.

The detection is real, not simulated — real `PackageManager` enumeration, real MD5/SHA-256
hashing, real MalwareBazaar hashes, and an EICAR test file that detects end to end. It is
**not production-ready**: auth is opt-in and the dashboard has no login. See
[Security Notes](#security-notes).

This project implements **Project 4: Android Antivirus Engine — Real-Time Threat Detection &
Response Platform** from the CyShield RedOps 2026 internship brief.

## Status against the brief's MVP Scope that you can work on it 

The brief defines five MVP items. Measured honestly:

| MVP requirement | Status |
|---|---|
| On-demand full-device scan, MD5/SHA-256, **10,000+** bundled signatures | **Done** — 13,329 |
| Admin dashboard: scan logs, threats, device status, single fleet | **Done** — React console + server-rendered page |
| Cloud signature sync, **daily incremental** via REST | **Done** — signed delta sync on a daily job; an unchanged sync costs 59 bytes instead of 2.5 MB |
| Basic quarantine: encrypted sandbox + notification + manual remediation | **Mostly** — vault is real; an *installed* app can't be auto-isolated (see below) |
| Real-time monitor of `/data/app/`, Downloads, storage, **with interception** | **Partial** — new installs are detected after the fact; a DNS firewall and runtime monitors now watch the network and (on rooted devices) live memory. Filesystem interception stays out of reach (see below) |

Roughly **85%** of the MVP. The one genuinely incomplete item is filesystem interception,
and the reason is a deployment tier this project cannot buy — see below.

### Why interception is missing

The brief specifies "a **signed system-level application**". This is a normal user-installed
APK. That tier cannot intercept filesystem writes or block an install — it needs platform
signing keys from the device vendor, device-owner deployment, root, or vendor/ROM support.
None were available, so the project was scoped to what a user-space app can honestly do:
**detect a new app after its install completes** (`PACKAGE_ADDED`).

This is a deployment-tier constraint, not an Android impossibility — and it shapes the UI's
vocabulary. Installs are "vetted", threats are "detected", nothing is ever "blocked".
Telling a user malware was blocked while it sits installed and running would be the worst
failure this project could have.

## Features

**Detection engines**

- Full-device scan of every installed APK, plus folder (Storage Access Framework) and
  single-file scanning.
- MD5 and SHA-256 hashing in one pass per file.
- Signature matching against a **13,329-entry** threat database (real MalwareBazaar Android
  hashes + EICAR), bundled in the APK and cloud-syncable.
- **Heuristic rule engine**: manifest, DEX-string, entropy, native-library, and
  multi-condition rules, served as a signed bundle with fleet-wide rule revocation
  (`AVENGINE_REVOKED_RULES`). Rules carry MITRE ATT&CK technique tags.
- **On-device ML zero-day classifier**: logistic regression over 18 evidence features,
  running on the real TensorFlow Lite runtime (`assets/zeroday.tflite`) with a pure-Kotlin
  fallback. It is a second opinion — it can raise a verdict, never lower one. Trained on
  real MalwareBazaar malware plus F-Droid benign apps; measured numbers are in
  [docs/detection-rate.md](docs/detection-rate.md).
- **Cloud hash reputation**: SHA-256 only (never file contents) against VirusTotal, proxied
  through the backend. Domains and IPs extracted from an APK are batch-checked with a
  ≥3-engine consensus, cached to conserve quota.
- Unified explainable verdicts (`UNKNOWN`, `CLEAN`, `SUSPICIOUS`, `HIGH_RISK`, `MALICIOUS`)
  with persistent de-duplicated history, scores, rule hits, and human-readable reasons.
  Flagged apps get remediation actions (uninstall / app settings).
- Adaptive full-device analysis: every app gets hash + manifest checks; risky candidates
  receive a deep code pass, while unchanged results are cached to control battery cost.

**Runtime & network**

- Post-install/update detection: package events schedule a durable background job that runs
  the full engine stack on the new app.
- **DNS-inspecting VPN firewall**: a local `VpnService` parses outbound DNS, refuses queries
  for blocklisted hosts, and passes everything else. Its signed ThreatFox domain list is
  persisted on the backend, synced daily and hot-reloaded on VPN start. It **fails open** —
  unknown or erroring traffic is allowed, and a tunnel error tears the VPN down rather than
  breaking networking.
- **Runtime layer (rooted devices / privileged deployment)**: live memory scanning for
  unpacked DEX, injected ELF, and writable-executable pages, plus file-access, process, and
  network watchers. See [docs/memory-scanning.md](docs/memory-scanning.md) and
  [docs/network-protection.md](docs/network-protection.md).
- **Signature-store tamper detection**: the on-device signature/rule store is HMAC-stamped
  with a per-install key; a failed check falls back to the bundled asset database.

**Platform**

- **Signed signature bundles**: ECDSA P-256 over the exact bytes served, verified on-device
  before a bundle is trusted. Fails closed.
- **Incremental delta sync on a daily job**: only what changed since the device's version.
  An unchanged sync costs 59 bytes instead of 2.5 MB. Deltas are signed like full bundles.
- **HTTPS enforced**: release builds refuse cleartext outright; the debug build permits it
  only to a loopback dev backend.
- Encrypted quarantine using AES-GCM and Android Keystore.
- Detection telemetry with hashes and metadata only, never file contents.

**Fleet backend**

- FastAPI backend for signatures, heuristics, telemetry, device status, reputation, and
  dashboard. Clean Architecture (domain / application / infrastructure / presentation).
- **Multi-tenant auth** with ranked roles (`device` < `operator` < `admin`) and per-key
  tenants. Fully open when no keys are configured — the prototype default.
- **IOC export**: detections as CSV, and detected hashes as a STIX 2.1 bundle tagged with
  ATT&CK techniques.
- **Live threat-feed ingestion** from MalwareBazaar on a 6-hour timer (or an admin-triggered
  pull), growing the signature database between releases.
- SQLite by default; **PostgreSQL** via `DATABASE_URL`. Docker Compose brings up the whole
  server stack in one command.
- React admin console (`dashboard/`): devices, detection log, severity breakdown, search
  and filters — plus a zero-dependency server-rendered page at `/dashboard`.

## Repository Structure

```text
android-app/        Android Kotlin app (com.sentinel.antivirus)
backend/            FastAPI backend, SQLite/PostgreSQL storage, bundle signing
dashboard/          React admin console (D6)
docs/               Architecture, threat model, setup, detection rate, benchmarking
ml/                 Zero-day model training, corpus downloaders, research models
signatures/         Signature sources, bundle generator, signing keygen, feed importer
docker-compose.yml  PostgreSQL + backend in one command
```

## How to run the project

Prerequisites: **Python 3.12+**, **Android Studio** (or JDK 17 + Android SDK), **Node 20+**
for the React dashboard, and optionally **Docker Desktop** for the containerised backend.

### 1. Generate the signing keypair — once per clone, required

The app rejects any bundle it cannot verify, so sync fails until a keypair exists:

```powershell
python signatures/keygen.py     # writes backend/signing_key.pem (gitignored)
                                # and android-app/.../assets/signing_key.pub
```

### 2. Backend — pick one

**Docker (PostgreSQL included):**

```powershell
docker compose up --build       # Postgres 16 + FastAPI on http://localhost:8000
```

**Local (SQLite, zero setup):**

```powershell
cd backend
python -m venv .venv
.venv/Scripts/activate
pip install -r requirements.txt
uvicorn main:app --reload --port 8000
```

Useful endpoints:

- `http://127.0.0.1:8000/health`
- `http://127.0.0.1:8000/signatures` — bundle; `?since=N` returns a signed delta; the
  detached signature is in the `X-Signature` header
- `http://127.0.0.1:8000/heuristics` — signed heuristic rule bundle
- `http://127.0.0.1:8000/telemetry`, `/devices`, `/stats`
- `http://127.0.0.1:8000/reputation?sha256=…` — VirusTotal hash reputation
- `http://127.0.0.1:8000/export/detections.csv`, `/export/stix.json` — IOC exports
- `http://127.0.0.1:8000/dashboard` — server-rendered dashboard

Backend configuration (all optional; the prototype runs with none set):

| Variable | Purpose |
|---|---|
| `DATABASE_URL` | `postgresql://…` switches storage from SQLite to PostgreSQL |
| `AVENGINE_API_KEYS` | JSON array `[{key, tenant, role}]` — multi-tenant auth (`device`/`operator`/`admin`) |
| `AVENGINE_API_KEY` / `AVENGINE_ADMIN_KEY` | Legacy single keys (operator / admin, tenant `default`) |
| `AVENGINE_VT_API_KEY` | VirusTotal key; enables `/reputation*` (devices fall back to local analysis without it) |
| `AVENGINE_SAFE_BROWSING_API_KEY` | Google Safe Browsing key; enables exact URL checks in the floating link scanner |
| `AVENGINE_THREATFOX_API_KEY` | Free abuse.ch Auth-Key; enables live C2-domain updates for the VPN firewall |
| `AVENGINE_INDICATOR_INTERVAL_HOURS` / `AVENGINE_INDICATOR_DAYS` | ThreatFox refresh interval (default 6h) and recent IOC window (default 1 day, maximum 7) |
| `AVENGINE_INDICATORS_PATH` | Persistent last-known-good network blocklist (Compose uses `/data/network_blocklist.json`) |
| `AVENGINE_FEED_API_KEY` | MalwareBazaar Auth-Key; enables threat-feed ingestion |
| `AVENGINE_FEED_INTERVAL_HOURS` | Feed poll interval (default 6; `0` = manual via `POST /admin/ingest`) |
| `AVENGINE_REVOKED_RULES` | Comma-separated heuristic rule ids to kill fleet-wide |
| `AVENGINE_CORS_ORIGINS` | Allowed dashboard origins (default: Vite dev server on 5173) |
| `AVENGINE_SIGNING_KEY` / `AVENGINE_SIGNATURES` / `AVENGINE_HEURISTICS` / `AVENGINE_DB_PATH` | File path overrides |

When any API key is set, clients must send it in the `X-API-Key` (or `X-Admin-Key`) header.

### 3. React dashboard (optional)

```powershell
cd dashboard
npm install
npm run dev                   # http://localhost:5173
```

The backend's server-rendered `/dashboard` needs no build step if you just want a look.

### 4. Android app

Open `android-app/` in Android Studio and Run, or build from the command line:

```powershell
cd android-app
./gradlew assembleDebug
```

The emulator reaches the host backend at `http://10.0.2.2:8000` — this is already the app's
default, so no code change is needed.

For a **physical device**, set the URL in the app: **Settings** (shield icon, top-right of
the dashboard) → **Backend URL**. It is a runtime setting; there is no base URL constant to
edit in source.

Note that **`http://` to a LAN IP will not work** — cleartext is blocked to anything but
loopback, and Settings tells you so when you save it. Either serve TLS, or tunnel to
loopback:

```powershell
adb reverse tcp:8000 tcp:8000     # then use http://localhost:8000
```

See [docs/deployment.md](docs/deployment.md#36-point-devices-at-the-backend) for both
routes.

### 5. Prove detection works

Scan an EICAR test file — see [Safe Test Detection](#safe-test-detection). The detection
appears on the dashboard within seconds.

### Optional: regenerate signatures / retrain the ML model

```powershell
python signatures/import_bazaar.py   # refresh the bulk feed (~13k Android hashes)
python signatures/generate.py        # merge + write backend/ and app-asset bundles
python ml/train_zeroday_model.py     # refit + export android-app/.../assets/zeroday.tflite
```

See [Signature Bundles](#signature-bundles) and [Machine learning](#machine-learning-ml).

## Architecture

The **backend** uses Clean Architecture with Ports and Adapters:

```text
presentation/API -> application services -> domain <- infrastructure
```

The **Android app** does not. It is organised by technical role, with no domain layer:

```text
MainActivity -> ui/screens -> data/ (engine, deep, net, runtime, sources, network) -> Android APIs
                              core/ (prefs, view DSL)
                              service/ (protection, VPN firewall, sync/scan jobs, receivers)
```

That is a reasonable shape at this size, but it is not Clean Architecture and this README
used to claim it was. See [docs/clean-architecture.md](docs/clean-architecture.md) for what
that costs (mainly testability) and the direction if it is ever revisited.

Related docs:

- [Understanding the Flow of the Project](docs/understanding-the-flow-of-the-project.md) — **start here** if you are new
- [Architecture & Threat Model](docs/architecture-and-threat-model.md) — D1 deliverable: trust boundaries, STRIDE, gaps
- [Architecture (short version)](docs/architecture.md)
- [Clean Architecture notes](docs/clean-architecture.md) — layering, and why the Android side isn't
- [Setup](docs/setup.md) — the short path: clone to a live detection in ten minutes
- [Deployment Guide](docs/deployment.md) — D8 deliverable: install, configure, update policies, hardening
- [Docker Deployment](docs/docker-deployment.md) — the Compose stack, SQLite vs PostgreSQL
- [Detection Rate](docs/detection-rate.md) — measured accuracy of the rule engine and the ML model
- [Signature Feed](docs/signature-feed.md) — live MalwareBazaar ingestion and delta sync
- [Network Protection](docs/network-protection.md) — the DNS firewall and runtime network monitoring
- [Memory Scanning](docs/memory-scanning.md) — the root-only runtime layer
- [Dashboard](dashboard/README.md) — D6 deliverable: the React console
- [Benchmarking (D7)](docs/benchmarking.md) — method written, **results table empty**
- [Demo Results](docs/demo-results.md)
- [MVP Status](docs/mvp-status.md)

## Signature Bundles

The database has two sources, merged by `generate.py`:

- `signatures/signatures.yaml` — curated entries (EICAR + `dummy-*` demo hashes), hand-edited.
- `signatures/imported.json` — 13,325 real Android malware hashes from MalwareBazaar, written
  by `import_bazaar.py`. **Hashes and metadata only; no samples are downloaded.**

```powershell
python signatures/import_bazaar.py   # optional: refresh the bulk feed (~13k Android hashes)
python signatures/generate.py        # merge + write both bundles
```

`generate.py` writes:

- `backend/signatures.json`
- `android-app/app/src/main/assets/signatures.json`

Bump `version` in `signatures.yaml` after any change — the app uses it to decide whether a
synced bundle is newer. Curated entries win on a hash collision.

Between releases, the backend can also grow the database itself from the live MalwareBazaar
feed (`AVENGINE_FEED_API_KEY`); devices pick the new entries up through the same signed
delta sync. See [docs/signature-feed.md](docs/signature-feed.md).

Note: imported **category and severity are inferred**, not authoritative. `import_bazaar.py`
maps the MalwareBazaar family string to a coarse category and falls back to
`trojan`/`high` when it cannot tell; roughly half the dump's rows are unnamed. The hash
match is exact — the label next to it is a guess.

## Machine learning (ml/)

- `train_zeroday_model.py` fits the on-device zero-day model on `ml/features.csv` (a
  99-app corpus: 39 real MalwareBazaar malware + 60 F-Droid benign, dumped by the app's
  `FeatureDumpTest` harness), cross-validates it, verifies the exported TFLite against the
  closed-form model, and writes `android-app/app/src/main/assets/zeroday.tflite`.
  Downloaders for both corpora are in the same directory (`download_samples.py`,
  `download_benign_fdroid.py`).
- Measured: ~81% cross-validated accuracy with a ~17% benign false-positive rate on unseen
  apps — useful as a second opinion, not a primary engine. The static rule engine detects
  **100% of statically-analysable real malware** in the corpus, but 67.5% of the samples
  are deliberately unreadable to static analysis (corrupted ZIP structures), which is what
  the runtime layer exists for. Full numbers and caveats:
  [docs/detection-rate.md](docs/detection-rate.md).
- `train_mh1m_permissions.py` is a permissions-only research model on the MH-1M dataset. It
  came out a coin flip (AUC ~0.50) because the published feature matrix is decoupled from
  the samples — the artifact is kept in `ml/models/mh1m-permissions/` for reference and
  **must not ship**.

## Safe Test Detection

EICAR is the industry-standard antivirus **test string** — safe, not malware, recognised by
every real engine for exactly this purpose. It is how you prove detection works without
touching a real sample.

Create a file containing exactly this, with **no trailing newline** (it changes the hash):

```text
X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*
```

Push it to a device and scan it:

```powershell
adb push eicar.txt /sdcard/Download/eicar.txt
```

In the app: **Scan → APK scanner → Choose a file to scan → eicar.txt**. It detects, and you
can quarantine it from that screen. The detection then appears on `/dashboard`.

Use the **APK scanner**, not the Storage scanner: the storage scan reports matches but has
no quarantine action. Windows Defender may block creating the file on your PC — create it
inside the emulator instead (`adb shell`), see
[docs/demo-results.md](docs/demo-results.md).

## Known Gaps

The MVP scorecard is at the [top](#status-against-the-briefs-mvp-scope). What is missing,
and why:

**Core MVP scope, still open:**

- **D7 measurements.** The method is written
  ([docs/benchmarking.md](docs/benchmarking.md)); the results table is empty, so the
  targets (sub-2% battery, sub-100MB idle) are **unverified**. Battery in particular needs
  a physical device — emulator battery stats are synthetic.

**Deliverable formats not met:** NDK (D2 — no native code). PostgreSQL (D3) is now
supported via `DATABASE_URL`; SQLite remains the default.

**Known accuracy issues:**

- Risk scoring reads the **manifest**, i.e. what an app *can* request — not what the user
  granted or enabled. "Accessibility service abuse" (+25) fires on an app merely
  *declaring* the service; `Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES` is never read.
  High-risk counts are probably overstated.
- Imported signature **category and severity are inferred**, not authoritative — see
  [Signature Bundles](#signature-bundles).
- The ML model is trained on 99 apps; treat its score as advisory
  ([docs/detection-rate.md](docs/detection-rate.md)).
- 67.5% of the real-malware corpus is unreadable to static analysis by design; those
  samples need the runtime layer, which is **root-only** and not measured.

**ATT&CK tags are not surfaced in the app UI.** Rules carry technique IDs and verdicts
aggregate them, but no screen renders them yet; they are only visible in the backend's
STIX export.

**No quarantine restore.** A vaulted file can be deleted but not put back, so a false
positive is unrecoverable.

Full mapping: [docs/mvp-status.md](docs/mvp-status.md). Threat model and STRIDE table:
[docs/architecture-and-threat-model.md](docs/architecture-and-threat-model.md).

## Security Notes

- **No malware samples are included or downloaded** by the signature pipeline — the
  database holds hashes only. (The `ml/` corpus downloaders do fetch real malware for
  offline training; they are opt-in, keyed, and never part of the app or backend.)
- Telemetry sends hashes and metadata only, not file contents. The device id is a random
  per-install UUID, not a hardware identifier.
- Quarantine files are encrypted locally with AES-GCM under an Android Keystore key that
  never leaves the device. `allowBackup="false"` keeps quarantine records off Android
  auto-backup.
- Signature bundles **and deltas** are signed (ECDSA P-256) and verified on-device, so a
  network attacker cannot push forged definitions — e.g. one marking real malware clean. A
  forged delta is as dangerous as a forged bundle, since dropping a single hash blinds the
  scanner to it, so both take the same path. Verification fails closed, and a rejected
  response is reported as "Sync blocked", distinct from "unreachable".
- Cleartext HTTP is **blocked by network security config**. Release builds permit none at
  all; debug builds permit it only to `10.0.2.2` / `localhost` / `127.0.0.1` so the
  emulator can reach a local dev backend. Set an `http://` URL for any other host and the
  app says so rather than failing later as "unreachable".
- **`backend/signing_key.pem` is the private signing key. It is gitignored — never commit
  it.** Rotating it (`keygen.py --force`) invalidates every already-installed APK. In
  Docker it is mounted as a read-only runtime secret, not baked into the image.
- Auth is **opt-in**: with no keys configured the backend is fully open, and the dashboard
  has no login even then. Configure `AVENGINE_API_KEYS` before exposing it to a network.
- The VirusTotal key lives only on the backend; devices send hashes, never files.
- Do not expose the prototype backend publicly without authentication, HTTPS, rate
  limiting, and a production database.

## Verification

Backend tests (82 — auth, exports, feeds, reputation, deltas, signing, stores):

```powershell
cd backend
.venv/Scripts/python.exe -m pytest tests
```

Android unit tests (364 — hashing, signature matching, risk scoring, heuristics and
ATT&CK tagging, ML classifier, reputation, bundle verification, tamper detection, DEX
parsing, DNS/filtering, memory scanning, and result policy):

```powershell
cd android-app
./gradlew testDebugUnitTest
```

Test results land in `app/build/test-results/testDebugUnitTest/`. Note that Gradle reports
`BUILD SUCCESSFUL` with everything `UP-TO-DATE` if nothing changed — add `--rerun-tasks`
to force a real run.

Not covered by tests: the scanners, quarantine, and `AppCatalog` all need a `Context`, and
the current design does not abstract Android APIs behind interfaces. The PostgreSQL store
is exercised only against a live database under Compose. See
[docs/clean-architecture.md](docs/clean-architecture.md).
