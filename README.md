![Android Antivirus Engine banner](docs/assets/readme-banner.png)

# Android Antivirus Engine

Android Antivirus Engine is a Kotlin + FastAPI prototype for an Android threat detection and
response platform. It implements a practical MVP slice of an antivirus system: on-demand scanning,
local/cloud signatures, encrypted quarantine, privacy-first telemetry, and a backend dashboard.

This project is based on **Project 4: Android Antivirus Engine - Real-Time Threat Detection &
Response Platform** from the internship project brief.

## Features

- Full-device scan of every installed APK, plus folder (Storage Access Framework) and single-file
  scanning.
- MD5 and SHA-256 hashing in one pass per file.
- Signature matching against a **13,329-entry** threat database (real MalwareBazaar Android
  hashes + EICAR), bundled in the APK and cloud-syncable.
- **Signed signature bundles**: ECDSA P-256 over the exact bytes served, verified on-device before
  a bundle is trusted. Fails closed.
- Post-install detection: each newly installed app is hashed and checked automatically.
- Behavior-based risk scoring over real permission/service data (ranks apps; never detects alone).
- Encrypted quarantine using AES-GCM and Android Keystore.
- Detection telemetry with hashes and metadata only, never file contents.
- FastAPI backend for signatures, telemetry, device status, and dashboard.
- Clean Architecture on the backend (domain / application / infrastructure / presentation).
- SQLite local storage for prototype use.
- YAML + imported-feed signature sources with JSON bundle generation.

## Repository Structure

```text
android-app/   Android Kotlin app
backend/       FastAPI backend, SQLite storage, HTML dashboard
docs/          Architecture, setup, and MVP status notes
signatures/    YAML signatures and bundle generator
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

- [Understanding the Flow of the Project](docs/understanding-the-flow-of-the-project.md)
- [Architecture & Threat Model](docs/architecture-and-threat-model.md)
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
dashboard) → **Backend URL** → your PC's LAN IP, e.g. `http://192.168.1.20:8000` → Save. It is a
runtime setting stored in SharedPreferences; there is no base URL constant to edit in source.

Then run the backend bound to your LAN:

```powershell
uvicorn main:app --host 0.0.0.0 --port 8000
```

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

The project uses the industry-standard EICAR antivirus test string. It is safe and is used only to
prove detection behavior.

Create a file containing exactly:

```text
X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*
```

No trailing newline. Then select that folder in the Android app and run a scan.

## MVP Status

Implemented:

- Full-device, folder, and single-file scanning.
- MD5 and SHA-256 matching against 13,329 signatures (the brief's MVP target is 10,000+).
- Post-install detection of newly installed apps.
- Signed cloud signature sync, verified on-device.
- Encrypted quarantine.
- Telemetry and device status dashboard.

Still prototype-level:

- Backend storage is SQLite, not PostgreSQL (D3 asks for PostgreSQL/MongoDB).
- Signature sync is a full-bundle refresh on a manual tap — the brief asks for **daily incremental**
  updates. Neither the delta nor the schedule exists yet.
- Transport is plain HTTP. Bundle signing stops forged definitions, but not eavesdropping, and not
  an attacker silently withholding updates.
- Dashboard is server-rendered HTML, not a React/Vue admin UI (D6).
- No NDK component (D2 specifies "Kotlin/Java + NDK").
- D7's performance report has a documented method ([docs/benchmarking.md](docs/benchmarking.md))
  but **no measurements** — the targets (sub-2% battery, sub-100MB idle) are unverified.

Important limitation:

The brief describes "a signed system-level application". This is a normal user-installed APK, so
real-time monitoring of `/data/app/` and file-system writes, and *blocking* an install, are out of
reach: they need platform signing keys, device-owner deployment, root, or vendor/ROM support. The
honest ceiling reached here is **detection after an install completes** (`PACKAGE_ADDED`), which
the UI is careful to call "detected" and never "blocked".

See [docs/mvp-status.md](docs/mvp-status.md) for the detailed MVP mapping.

## Security Notes

- **No malware samples are included or downloaded** — the database holds hashes only.
- Telemetry sends hashes and metadata only, not file contents. The device id is a random
  per-install UUID, not a hardware identifier.
- Quarantine files are encrypted locally with AES-GCM under an Android Keystore key that never
  leaves the device. `allowBackup="false"` keeps quarantine records off Android auto-backup.
- Signature bundles are signed (ECDSA P-256) and verified on-device, so a network attacker cannot
  push forged definitions — e.g. one marking real malware clean. Verification fails closed, and a
  rejected bundle is reported as "Sync blocked", distinct from "unreachable".
- **`backend/signing_key.pem` is the private signing key. It is gitignored — never commit it.**
  Rotating it (`keygen.py --force`) invalidates every already-installed APK.
- Telemetry auth is opt-in (`AVENGINE_API_KEY`); the dashboard has none.
- Do not expose the prototype backend publicly without authentication, HTTPS, rate limiting, and a
  production database.

## Verification

Backend tests (9):

```powershell
cd backend
.venv/Scripts/python.exe -m unittest discover -s tests
```

Android unit tests (24 — hashing, signature matching, risk scoring, link heuristics, bundle
verification):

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
