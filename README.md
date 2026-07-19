![Android Antivirus Engine banner](docs/assets/readme-banner.png)

# Android Antivirus Engine

A working Android antivirus. It reads your real installed apps, hashes them, and matches them
against **13,329 real malware signatures**. Detections are encrypted into a local vault and
reported to a FastAPI backend with a dashboard.

The detection is real, not simulated — real `PackageManager` enumeration, real MD5/SHA-256
hashing, real MalwareBazaar hashes, and an EICAR test file that detects end to end. It is **not
production-ready**: the dashboard has no login and telemetry auth is opt-in. See
[Security Notes](#security-notes).

This project implements **Project 4: Android Antivirus Engine — Real-Time Threat Detection &
Response Platform** from the CyShield RedOps 2026 internship brief.

## Status against the brief's MVP Scope

The brief defines five MVP items. Measured honestly:

| MVP requirement | Status |
|---|---|
| On-demand full-device scan, MD5/SHA-256, **10,000+** bundled signatures | **Done** — 13,329 |
| Admin dashboard: scan logs, threats, device status, single fleet | **Done** — server-rendered |
| Cloud signature sync, **daily incremental** via REST | **Done** — signed delta sync on a daily job; an unchanged sync costs 59 bytes instead of 2.5 MB |
| Basic quarantine: encrypted sandbox + notification + manual remediation | **Mostly** — vault is real; an *installed* app can't be auto-isolated (see below) |
| Real-time monitor of `/data/app/`, Downloads, storage, **with interception** | **Partial** — new installs are detected after the fact. Filesystem monitoring and interception are out of reach (see below) |

Roughly **85%** of the MVP. The one genuinely incomplete item is the real-time monitor, and the
reason is a deployment tier this project cannot buy — see below.

### Why interception is missing

The brief specifies "a **signed system-level application**". This is a normal user-installed APK.
That tier cannot intercept filesystem writes or block an install — it needs platform signing keys
from the device vendor, device-owner deployment, root, or vendor/ROM support. None were available,
so the project was scoped to what a user-space app can honestly do: **detect a new app after its
install completes** (`PACKAGE_ADDED`).

This is a deployment-tier constraint, not an Android impossibility — and it shapes the UI's
vocabulary. Installs are "vetted", threats are "detected", nothing is ever "blocked". Telling a
user malware was blocked while it sits installed and running would be the worst failure this
project could have.

## Features

- Full-device scan of every installed APK, plus folder (Storage Access Framework) and single-file
  scanning.
- MD5 and SHA-256 hashing in one pass per file.
- Signature matching against a **13,329-entry** threat database (real MalwareBazaar Android
  hashes + EICAR), bundled in the APK and cloud-syncable.
- **Signed signature bundles**: ECDSA P-256 over the exact bytes served, verified on-device before
  a bundle is trusted. Fails closed.
- **Incremental delta sync on a daily job**: only what changed since the device's version. An
  unchanged sync costs 59 bytes instead of 2.5 MB. Deltas are signed like full bundles.
- **HTTPS enforced**: release builds refuse cleartext outright; the debug build permits it only to
  a loopback dev backend.
- Post-install/update detection: package events schedule a durable background job that performs
  signature, manifest, DEX-string, entropy, native-library, and multi-condition heuristic checks.
- Unified explainable verdicts (`UNKNOWN`, `CLEAN`, `SUSPICIOUS`, `HIGH_RISK`, `MALICIOUS`) with
  persistent de-duplicated history, scores, rule hits, and human-readable reasons.
- Adaptive full-device analysis: every app gets hash + manifest checks; risky candidates receive a
  deep code pass, while unchanged results are cached to control battery cost.
- Encrypted quarantine using AES-GCM and Android Keystore.
- Detection telemetry with hashes and metadata only, never file contents.
- FastAPI backend for signatures, telemetry, device status, and dashboard.
- Clean Architecture on the backend (domain / application / infrastructure / presentation).
- React admin console (`dashboard/`): devices, detection log, severity breakdown, search and filters.
- SQLite local storage for prototype use.
- YAML + imported-feed signature sources with JSON bundle generation.

## Repository Structure

```text
android-app/   Android Kotlin app (com.sentinel.antivirus)
dashboard/     React admin console (D6)
backend/       FastAPI backend, SQLite storage, bundle signing
docs/          Architecture, threat model, setup, benchmarking, MVP status
signatures/    Signature sources, bundle generator, signing keygen, MalwareBazaar importer
```

## Architecture

The **backend** uses Clean Architecture with Ports and Adapters:

```text
presentation/API -> application services -> domain <- infrastructure
```

The **Android app** does not. It is organised by technical role, with no domain layer:

```text
MainActivity -> ui/screens -> data/ (engine, sources, network) -> Android APIs
                              core/ (prefs, view DSL)
                              service/ (foreground service, install receiver)
```

That is a reasonable shape at this size, but it is not Clean Architecture and this README used to
claim it was. See [docs/clean-architecture.md](docs/clean-architecture.md) for what that costs
(mainly testability) and the direction if it is ever revisited.

Related docs:

- [Understanding the Flow of the Project](docs/understanding-the-flow-of-the-project.md) — **start here** if you are new
- [Architecture & Threat Model](docs/architecture-and-threat-model.md) — D1 deliverable: trust boundaries, STRIDE, gaps
- [Architecture (short version)](docs/architecture.md)
- [Clean Architecture notes](docs/clean-architecture.md) — layering, and why the Android side isn't
- [Setup](docs/setup.md) — the short path: clone to a live detection in ten minutes
- [Deployment Guide](docs/deployment.md) — D8 deliverable: install, configure, update policies, hardening
- [Dashboard](dashboard/README.md) — D6 deliverable: the React console
- [Benchmarking (D7)](docs/benchmarking.md) — method written, **results table empty**
- [Demo Results](docs/demo-results.md)
- [MVP Status](docs/mvp-status.md)

## Backend Setup

From the repository root. **Step 1 is required** — the app rejects any bundle it cannot verify, so
sync fails until a signing keypair exists:

```powershell
python signatures/keygen.py     # once per clone; writes backend/signing_key.pem (gitignored)
                                # and android-app/.../assets/signing_key.pub
cd backend
python -m venv .venv
.venv/Scripts/activate
pip install -r requirements.txt
uvicorn main:app --reload --port 8000
```

Useful endpoints:

- `http://127.0.0.1:8000/health`
- `http://127.0.0.1:8000/signatures` — bundle; the detached signature is in the `X-Signature` header
- `http://127.0.0.1:8000/telemetry`
- `http://127.0.0.1:8000/devices`
- `http://127.0.0.1:8000/dashboard`

Optional telemetry API key:

```powershell
$env:AVENGINE_API_KEY="change-me"
uvicorn main:app --reload --port 8000
```

When set, Android clients must send the same value in the `X-API-Key` header.

## Android Setup

Open `android-app/` in Android Studio and Run, or build from the command line:

```powershell
cd android-app
./gradlew assembleDebug
./gradlew testDebugUnitTest
```

The emulator reaches the host backend at `http://10.0.2.2:8000` — this is already the app's
default, so no code change is needed.

For a **physical device**, set the URL in the app: **Settings** (shield icon, top-right of the
dashboard) → **Backend URL**. It is a runtime setting; there is no base URL constant to edit in
source.

Note that **`http://` to a LAN IP will not work** — cleartext is blocked to anything but loopback, and
Settings tells you so when you save it. Either serve TLS, or tunnel to loopback:

```powershell
adb reverse tcp:8000 tcp:8000     # then use http://localhost:8000
```

See [docs/deployment.md](docs/deployment.md#36-point-devices-at-the-backend) for both routes.

## Signature Bundles

The database has two sources, merged by `generate.py`:

- `signatures/signatures.yaml` — curated entries (EICAR + `dummy-*` demo hashes), hand-edited.
- `signatures/imported.json` — 13,325 real Android malware hashes from MalwareBazaar, written by
  `import_bazaar.py`. **Hashes and metadata only; no samples are downloaded.**

```powershell
python signatures/import_bazaar.py   # optional: refresh the bulk feed (~13k Android hashes)
python signatures/generate.py        # merge + write both bundles
```

`generate.py` writes:

- `backend/signatures.json`
- `android-app/app/src/main/assets/signatures.json`

Bump `version` in `signatures.yaml` after any change — the app uses it to decide whether a synced
bundle is newer. Curated entries win on a hash collision.

Note: imported **category and severity are inferred**, not authoritative. `import_bazaar.py` maps
the MalwareBazaar family string to a coarse category and falls back to `trojan`/`high` when it
cannot tell; roughly half the dump's rows are unnamed. The hash match is exact — the label next to
it is a guess.

## Safe Test Detection

EICAR is the industry-standard antivirus **test string** — safe, not malware, recognised by every
real engine for exactly this purpose. It is how you prove detection works without touching a real
sample.

Create a file containing exactly this, with **no trailing newline** (it changes the hash):

```text
X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*
```

Push it to a device and scan it:

```powershell
adb push eicar.txt /sdcard/Download/eicar.txt
```

In the app: **Scan → APK scanner → Choose a file to scan → eicar.txt**. It detects, and you can
quarantine it from that screen. The detection then appears on `/dashboard`.

Use the **APK scanner**, not the Storage scanner: the storage scan reports matches but has no
quarantine action. Windows Defender may block creating the file on your PC — create it inside the
emulator instead (`adb shell`), see [docs/demo-results.md](docs/demo-results.md).

## Known Gaps

The MVP scorecard is at the [top](#status-against-the-briefs-mvp-scope). What is missing, and why:

**Core MVP scope, still open:**

- **D7 measurements.** The method is written ([docs/benchmarking.md](docs/benchmarking.md)); the
  results table is empty, so the targets (sub-2% battery, sub-100MB idle) are **unverified**.
  Battery in particular needs a physical device — emulator battery stats are synthetic.

**Deliverable formats not met:** PostgreSQL/MongoDB (D3 — SQLite today) · NDK (D2 — no native code).

**Known accuracy issues:**

- Risk scoring reads the **manifest**, i.e. what an app *can* request — not what the user granted
  or enabled. "Accessibility service abuse" (+25) fires on an app merely *declaring* the service;
  `Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES` is never read. High-risk counts are probably
  overstated.
- Imported signature **category and severity are inferred**, not authoritative — see
  [Signature Bundles](#signature-bundles).

**No quarantine restore.** A vaulted file can be deleted but not put back, so a false positive is
unrecoverable.

Full mapping: [docs/mvp-status.md](docs/mvp-status.md). Threat model and STRIDE table:
[docs/architecture-and-threat-model.md](docs/architecture-and-threat-model.md).

## Security Notes

- **No malware samples are included or downloaded** — the database holds hashes only.
- Telemetry sends hashes and metadata only, not file contents. The device id is a random
  per-install UUID, not a hardware identifier.
- Quarantine files are encrypted locally with AES-GCM under an Android Keystore key that never
  leaves the device. `allowBackup="false"` keeps quarantine records off Android auto-backup.
- Signature bundles **and deltas** are signed (ECDSA P-256) and verified on-device, so a network
  attacker cannot push forged definitions — e.g. one marking real malware clean. A forged delta is
  as dangerous as a forged bundle, since dropping a single hash blinds the scanner to it, so both
  take the same path. Verification fails closed, and a rejected response is reported as "Sync
  blocked", distinct from "unreachable".
- Cleartext HTTP is **blocked by network security config**. Release builds permit none at all;
  debug builds permit it only to `10.0.2.2` / `localhost` / `127.0.0.1` so the emulator can reach
  a local dev backend. Set an `http://` URL for any other host and the app says so rather than
  failing later as "unreachable".
- **`backend/signing_key.pem` is the private signing key. It is gitignored — never commit it.**
  Rotating it (`keygen.py --force`) invalidates every already-installed APK.
- Telemetry auth is opt-in (`AVENGINE_API_KEY`); the dashboard has none.
- Do not expose the prototype backend publicly without authentication, HTTPS, rate limiting, and a
  production database.

## Verification

Backend tests (20):

```powershell
cd backend
.venv/Scripts/python.exe -m unittest discover -s tests
```

Android unit tests (58 — hashing, signature matching, risk scoring, link heuristics, bundle
verification, DEX parsing, heuristic fusion, and result policy):

```powershell
cd android-app
./gradlew testDebugUnitTest
```

Test results land in `app/build/test-results/testDebugUnitTest/`. Note that Gradle reports
`BUILD SUCCESSFUL` with everything `UP-TO-DATE` if nothing changed — add `--rerun-tasks` to force
a real run.

Not covered by tests: the scanners, quarantine, and `AppCatalog` all need a `Context`, and the
current design does not abstract Android APIs behind interfaces. See
[docs/clean-architecture.md](docs/clean-architecture.md).
