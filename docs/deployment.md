# Operational Deployment Guide

**Deliverable D8** — installation, configuration, and update policies.

This is the operations manual: how to install AVEngine, how to configure it, and how to keep its
threat definitions current once it is running. If you only want it working on your laptop for ten
minutes, [setup.md](setup.md) is the short path.

The test this document is written against: **a developer who has never seen the repository can clone
it, follow this file top to bottom, and end with a working system that detects a real file.** If a
step assumes knowledge that is not here, that is a bug in this document.

---

## Contents

1. [What you are deploying](#1-what-you-are-deploying)
2. [Requirements](#2-requirements)
3. [Installation](#3-installation)
4. [Configuration reference](#4-configuration-reference)
5. [Update policies](#5-update-policies)
6. [Verifying the deployment](#6-verifying-the-deployment)
7. [Production hardening](#7-production-hardening)
8. [Troubleshooting](#8-troubleshooting)

---

## 1. What you are deploying

Three pieces:

```
signatures/     Offline pipeline. Builds and signs the threat database.
                Runs on a maintainer's machine, never on a server.

backend/        FastAPI service. Distributes signatures, ingests detections,
                renders the operator dashboard.

android-app/    The scanner. Ships with a bundled database and the public key
                used to verify updates.
```

Data flows in exactly two directions across the trust boundary:

```
backend  ──GET /signatures (signed)──>  device      definitions out
device   ──POST /telemetry──────────>  backend      detections in
```

Nothing else crosses. No file contents ever leave the device.

---

## 2. Requirements

**Maintainer machine** (builds the database and the APK)

| Need | Version | For |
|---|---|---|
| Python | 3.10+ | signature pipeline, backend |
| Android Studio | Ladybug or newer | building the APK |
| Android SDK | Platform 34 + Build-Tools 34 | the brief targets API 28–34 |
| JDK | 17 | bundled with Android Studio |

**Server** (runs the backend)

| Need | Version | For |
|---|---|---|
| Python | 3.10+ | FastAPI |
| Disk | ~50 MB + telemetry | the signature bundle is ~2.5 MB; SQLite grows with detections |

**Devices**: Android 9 to 14 (API 28–34).

---

## 3. Installation

### 3.1 Clone

```bash
git clone https://github.com/muhamed97/android-antivirus-engine.git
cd android-antivirus-engine
```

### 3.2 Generate the signing keypair — do this first

**Nothing works until this is done.** The app rejects any signature bundle it cannot verify, so a
deployment without a keypair serves definitions that every device refuses.

```bash
python -m pip install cryptography pyyaml
python signatures/keygen.py
```

This writes two files:

| File | Secret? | Goes where |
|---|---|---|
| `backend/signing_key.pem` | **Yes — never commit** | the server only |
| `android-app/app/src/main/assets/signing_key.pub` | No | compiled into the APK |

`backend/signing_key.pem` is gitignored. Treat it the way you would an SSH private key: whoever holds
it can push definitions to every device you have deployed, including definitions that mark real
malware clean.

> **The keypair binds an APK to a backend.** Devices carry the public key inside the APK, so
> regenerating the key invalidates every build already installed. See
> [Rotating the signing key](#54-rotating-the-signing-key).

### 3.3 Build the threat database

The database has two sources, merged by `generate.py`:

```bash
# optional: refresh the bulk feed (~13,000 Android hashes from MalwareBazaar)
python -m pip install requests
python signatures/import_bazaar.py

# merge the curated + imported sources and write both bundles
python signatures/generate.py
python signatures/generate_heuristics.py
```

This writes four files, two of each, kept identical on purpose:

```
backend/signatures.json                            served to devices
android-app/app/src/main/assets/signatures.json    bundled in the APK
backend/heuristics.json                            served to devices
android-app/app/src/main/assets/heuristics.json    bundled in the APK
```

**Only hashes and metadata are downloaded — never malware samples.**

> Category and severity on imported entries are **inferred**, not authoritative: the importer maps
> the MalwareBazaar family string to a coarse category and falls back to `trojan`/`high` when it
> cannot tell. Roughly half the feed's rows are unnamed. The hash match is exact; the label beside it
> is a guess. This matters if you present those labels to users as fact.

### 3.4 Run the backend

```bash
cd backend
python -m venv .venv
.venv/Scripts/activate          # Windows
# source .venv/bin/activate     # macOS / Linux
pip install -r requirements.txt
uvicorn main:app --host 0.0.0.0 --port 8000
```

On first start the backend reads `signatures.json` into SQLite. Nothing else to prepare — the schema
is created and migrated automatically on startup.

`--host 0.0.0.0` binds all interfaces so devices on the network can reach it. Do not do this on an
untrusted network without reading [Production hardening](#7-production-hardening) — the dashboard has
no login.

### 3.5 Build the APK

```bash
cd android-app
./gradlew assembleDebug      # or gradlew.bat on Windows
```

Output: `app/build/outputs/apk/debug/app-debug.apk`.

**Build the APK after generating the keypair**, not before — the public key is compiled in from
`assets/`, so an APK built first will reject every bundle the server signs.

### 3.6 Point devices at the backend

| Deployment | Backend URL | Notes |
|---|---|---|
| Emulator | `http://10.0.2.2:8000` | already the default; nothing to change |
| Physical device | `https://your-host:8000` | **must be HTTPS** — see below |

On a device: **Settings** (shield icon, top right) → **Backend URL** → Save.

Cleartext HTTP is blocked by `res/xml/network_security_config.xml`. The **debug** build permits it to
loopback only (`10.0.2.2`, `localhost`, `127.0.0.1`) so the emulator can reach a dev backend. The
**release** build permits none at all. Set an `http://` URL for any other host and the app tells you
it is blocked rather than failing later as "backend unreachable".

For a physical device, either serve TLS:

```bash
uvicorn main:app --host 0.0.0.0 --port 8000 \
  --ssl-keyfile dev-key.pem --ssl-certfile dev-cert.pem
```

(the debug build trusts user-installed CAs, so a self-signed certificate works once added to the
device's credential store) — or tunnel to loopback:

```bash
adb reverse tcp:8000 tcp:8000     # then use http://localhost:8000
```

---

## 4. Configuration reference

Every setting is an environment variable on the backend. There is no config file.

| Variable | Default | Purpose |
|---|---|---|
| `AVENGINE_SIGNING_KEY` | `backend/signing_key.pem` | Private key used to sign bundles. Point this at a mounted secret in production. |
| `AVENGINE_DB_PATH` | `backend/avengine.db` | SQLite file. Put it on a volume that survives redeploys. |
| `AVENGINE_SIGNATURES` | `backend/signatures.json` | The bundle served to devices. |
| `AVENGINE_API_KEY` | *unset* | When set, `POST /telemetry` requires a matching `X-API-Key` header. **Unset means no authentication.** |

Example:

```bash
export AVENGINE_SIGNING_KEY=/run/secrets/avengine_signing_key
export AVENGINE_DB_PATH=/var/lib/avengine/avengine.db
export AVENGINE_SIGNATURES=/var/lib/avengine/signatures.json
export AVENGINE_API_KEY="$(openssl rand -hex 32)"
uvicorn main:app --host 0.0.0.0 --port 8000
```

When `AVENGINE_API_KEY` is set, devices must send the same value. The app has no field for it yet, so
enabling it currently means devices cannot report telemetry — that gap is tracked in
[architecture-and-threat-model.md](architecture-and-threat-model.md).

**On-device settings** (per device, in the app's Settings screen):

| Setting | Default | Purpose |
|---|---|---|
| Backend URL | `http://10.0.2.2:8000` | Where to sync and report |
| High-risk threshold | 70 | Score at or above which an app is flagged |
| Device ID | random UUID | Generated once; not a hardware identifier |

---

## 5. Update policies

This is the part that keeps a deployed fleet protected. A scanner with stale definitions is a
scanner that has stopped working, quietly.

### 5.1 How an update reaches a device

```
maintainer edits signatures.yaml, bumps `version`
        │
        ├─ python signatures/generate.py       writes both bundles
        │
        └─ restart the backend                 loads the new version into SQLite
                 │
                 ├─ device asks: GET /signatures?since=<its version>
                 │
                 ├─ backend replies with a *delta* — only what changed —
                 │  signed over the exact bytes it sends
                 │
                 ├─ device verifies the signature, then merges
                 │
                 └─ device re-checks already-installed apps against the new
                    definitions and notifies if any are now known threats
```

Two things trigger a sync:

| Trigger | When |
|---|---|
| `SignatureSyncJob` | every 24 hours, unmetered network only, survives reboot |
| Manual | tapping the database card on the dashboard |

An unchanged sync costs **59 bytes**. A device that has never synced gets the full ~2.5 MB bundle
once, then deltas forever after.

### 5.2 Publishing a signature update

```bash
# 1. edit the curated definitions
vim signatures/signatures.yaml

# 2. BUMP THE VERSION -- devices use it to decide whether to update
#    version: 3  ->  version: 4

# 3. regenerate both bundles
python signatures/generate.py

# 4. restart the backend
```

**Bumping the version is not optional.** The backend only reloads `signatures.json` when its version
differs from what is already in the database, and devices only apply a bundle newer than the one they
hold. Ship a changed database under the old version and nothing anywhere will pick it up — and
nothing will warn you.

### 5.3 Publishing a heuristic rule update

```bash
vim signatures/heuristics.yaml       # bump `version` here too
python signatures/generate_heuristics.py
```

The generator refuses to build a rule with no conditions (it would fire on every app) or one scoring
high enough to convict an app on its own. If it rejects your rule, the rule is wrong — not the
generator.

Rules ship inside the APK today, so a rule change needs a new build. The signature path is the one
that updates over the air.

### 5.4 Rotating the signing key

```bash
python signatures/keygen.py --force
```

> **This invalidates every APK already installed.** Each device carries exactly one public key,
> compiled in. Rotate the key and every deployed device rejects every bundle you sign afterwards,
> permanently, until it is updated to a new APK. There is no key-id negotiation and no overlap window.

**Only rotate if the private key is compromised.** If it is:

1. Rotate: `python signatures/keygen.py --force`
2. Rebuild the APK — it now carries the new public key
3. Redistribute the APK to **every** device
4. Restart the backend so it signs with the new key

Until step 3 finishes on a given device, that device is stuck on the definitions it already had. It
keeps scanning — it just stops updating. That is the intended failure: a device with old definitions
is degraded, whereas a device that accepts unsigned bundles is compromised.

### 5.5 Refreshing the bulk feed

```bash
python signatures/import_bazaar.py    # re-download the MalwareBazaar dump
python signatures/generate.py         # merge -- curated entries win collisions
# bump version in signatures.yaml, restart backend
```

The importer downloads ~216 MB, extracts the Android rows, and deletes the archive. Use
`--keep-download` to reuse it. Curated entries always win a hash collision, so a hand-written name or
severity is never overwritten by an imported guess.

---

## 6. Verifying the deployment

Run these in order. Each one proves the step before it worked.

**Backend is up**

```bash
curl http://127.0.0.1:8000/health
# {"status":"ok"}
```

**Bundles are being signed** — if `X-Signature` is missing, step 3.2 was skipped and every device
will reject the bundle:

```bash
curl -sD - -o /dev/null http://127.0.0.1:8000/signatures | grep -i x-signature
# x-signature: MEUCIQ...
# x-signature-key-id: c4d1185f...
```

**Delta sync works** — a device already on the current version should get bytes, not megabytes:

```bash
curl -s "http://127.0.0.1:8000/signatures?since=3" | head -c 120
# {"version": 3, "mode": "delta", "added": [], "removed": []}
```

**End-to-end detection.** EICAR is the industry-standard antivirus *test string* — safe, not malware,
recognised by every real engine for exactly this purpose:

```bash
printf '%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > eicar.txt
adb push eicar.txt /sdcard/Download/eicar.txt
```

In the app: **Scan → APK scanner → Choose a file to scan → eicar.txt**. It should report
**EICAR-Test-File (test / info)**. Tap **Quarantine this file**, then reload `/dashboard` — the
detection appears against your device ID.

Windows Defender may block creating the file on the host. Create it inside the emulator with
`adb shell` instead.

**Tests**

```bash
cd backend && .venv/Scripts/python.exe -m unittest discover -s tests    # 19 tests
cd android-app && ./gradlew testDebugUnitTest                            # 55 tests
```

Gradle reports `BUILD SUCCESSFUL` with everything `UP-TO-DATE` when nothing changed — add
`--rerun-tasks` to force a real run, and read `app/build/test-results/` for actual counts.

---

## 7. Production hardening

**This backend is not production-ready as shipped.** It is safe on a laptop or a trusted LAN. Before
exposing it anywhere else:

| Gap | Impact | Fix |
|---|---|---|
| Dashboard has no login | `/dashboard`, `/telemetry`, `/devices` expose the full detection log and device inventory to anyone who can reach the port | Put it behind a reverse proxy with authentication |
| Telemetry auth is opt-in | Unset `AVENGINE_API_KEY` means any client can submit detections as any device | Set it, and put the key on devices |
| No TLS | The backend serves plain HTTP by default | Terminate TLS at a reverse proxy, or pass `--ssl-keyfile`/`--ssl-certfile` |
| No rate limiting | A flood of `POST /telemetry` fills the disk | Rate-limit at the proxy |
| SQLite | Single-writer; fine for a demo, not for a fleet | Deliverable D3 asks for PostgreSQL |
| No audit log | No record of who changed signatures or read the dashboard | — |

Minimum viable exposure, if you must:

```
internet ──> reverse proxy (TLS + auth + rate limit) ──> uvicorn on localhost
```

Never expose uvicorn directly.

**Backups.** Two things matter, for different reasons:

| What | Why |
|---|---|
| `backend/signing_key.pem` | Losing it means every deployed device must get a new APK before it can ever update again |
| `AVENGINE_DB_PATH` | Your telemetry history. Contains device IDs, package names and file names — treat it as personal data |

The signature bundles are regenerable from `signatures.yaml` and do not need backing up.

---

## 8. Troubleshooting

**"Sync blocked — signature update failed verification and was discarded"**

The device received a bundle it could not verify. In order of likelihood:

1. The backend has no signing key — check its logs for `no signing key at ...`, then run
   `python signatures/keygen.py` and restart.
2. The APK was built before the keypair was generated, so it carries no public key, or the wrong one.
   Rebuild.
3. The key was rotated and this device still has the old APK.
4. Something is genuinely tampering with the connection.

This message is deliberately **not** "backend unreachable" — a failed signature check may mean an
attack, and reporting it as a network blip would hide that.

**Sync says "backend unreachable" on a physical device**

Almost always cleartext being blocked. `http://` to anything other than loopback is refused by
policy. Use HTTPS or an `adb reverse` tunnel — see [3.6](#36-point-devices-at-the-backend).

**The backend logs `no signing key at ...`**

Step 3.2 was skipped. The backend serves unsigned bundles and every device rejects them.

**A signature change had no effect**

The `version` in `signatures.yaml` was not bumped. See [5.2](#52-publishing-a-signature-update).

**Gradle says `BUILD SUCCESSFUL` but nothing changed**

Everything was `UP-TO-DATE`. Add `--rerun-tasks`.

**`pdftoppm is not installed` / PDF tooling**

Unrelated to deployment — see the notes in [setup.md](setup.md).

---

## What this document does not cover

Honest scope, so nobody looks for something that is not here:

- **PostgreSQL** (D3) — the backend is SQLite. The storage adapter is isolated behind a port, so the
  swap is contained, but it has not been done.
- **Docker** — no Dockerfile is shipped yet. The configuration above is written so one is
  straightforward: every path is an environment variable, and nothing is hardcoded to the repo layout.
- **Fleet-scale operations** — policy push, remote wipe and RBAC are stretch goals, not built.
