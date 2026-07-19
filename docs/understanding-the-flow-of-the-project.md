# Understanding the Flow of the Project

Read this first if you are new to AVEngine. It explains what the project is, how a file gets from
"sitting on a phone" to "shown as a detection on a dashboard", and where the real limits are.

> **Rewritten 2026-07-15.** The previous version described the `com.avengine.antivirus` module
> (`ScanFolderUseCase`, `AndroidFileScanner`, `ApiClient`, …) that commit `4abdb04` deleted. Those
> classes do not exist. Everything below names real files. If this doc and the code ever disagree,
> the code is right and this file is a bug.

---

## 1. What This Project Is

AVEngine implements **Project 4: Android Antivirus Engine** from the CyShield RedOps 2026
internship brief. It is two products sharing one security domain:

- **`android-app/`** — a Kotlin app that finds threats on a phone and isolates them.
- **`backend/`** — a FastAPI service that distributes signatures, ingests detections, and shows an
  operator dashboard.
- **`signatures/`** — the offline pipeline that builds and signs the threat database.

**What it actually does:** reads your real installed apps, hashes their APKs (MD5 + SHA-256),
matches those hashes against 13,329 known-malware signatures, scores apps for risky behavior, and
encrypts detections into a local vault. An EICAR test file detects end-to-end.

**What it is not:** it is not a real-time filesystem monitor, and it cannot block anything. See
Section 11 — that limit is the single most important thing to understand about this project.

---

## 2. Repository Structure

```text
android-app/   Android Kotlin app
backend/       FastAPI backend, SQLite storage, HTML dashboard
signatures/    signature sources, bundle generator, signing keygen
docs/          architecture, threat model, setup, status
```

---

## 3. Main Components

### Android app (`com.sentinel.antivirus`)

| Package | What lives there |
|---|---|
| `MainActivity.kt` | Screen stack, bottom nav, implements the `Nav` interface screens call |
| `core/` | `Prefs` (SharedPreferences), `Ui` (programmatic view DSL), `LinkScanner` |
| `data/` | The engine: models, hashing, matching, scanning, quarantine, networking |
| `service/` | Foreground protection service, install receiver, floating shield |
| `ui/` | `Navigator` (Screen graph), `RingView`, one builder function per screen |

The app is organised by technical role. **There is no domain layer and no use-case objects** —
screens call `data/` singletons directly. See `clean-architecture.md`.

### The engine (`data/`)

- **`AppCatalog`** — enumerates installed apps via `PackageManager` (permissions, services,
  installer source, APK path). Falls back to `SampleData` if enumeration fails, and **strips every
  demo signature match when it does**, so sample data can never look like a real threat.
- **`Hashing`** — MD5 + SHA-256 in a single 64 KB-buffered read pass.
- **`SignatureDb`** — loads the bundle and builds SHA-256/MD5 hash maps. `match()` checks SHA-256
  first (stronger), MD5 as a fallback. ~2.5 MB of JSON, so it parses off the main thread, once per
  process.
- **`RiskEngine`** — weighted behavior scoring (base 3, capped 100) from `SampleData.WEIGHTS`.
  **Ranks apps; never produces a detection on its own.**
- **`DeviceScanner` / `StorageScanner` / `ApkScanner`** — the three scan entry points.
- **`Quarantine`** — AES-GCM vault under an Android Keystore key.
- **`Backend` / `BundleVerifier`** — HTTP client (`HttpURLConnection`, no Retrofit) and bundle
  signature verification.
- **`ProtectionLog`** — persistent feed of what protection has seen.

### Backend (`backend/app/`)

Real Clean Architecture, layered:

```text
presentation/   FastAPI routes, Pydantic schemas, auth check, Jinja2  -> api.py, schemas.py
application/    Use cases + repository Protocols                      -> services.py, ports.py
domain/         Pure dataclasses, no framework/DB/HTTP imports        -> models.py
infrastructure/ SQLite adapter + bundle signing                       -> sqlite_repositories.py, signing.py
main.py         ASGI entrypoint only: app = create_app()
```

Six routes: `GET /health`, `GET /signatures`, `POST /telemetry`, `GET /telemetry`, `GET /devices`,
`GET /dashboard`.

---

## 4. High-Level Flow

```text
signatures.yaml + imported.json --generate.py--> signatures.json (x2)
                                                        |
                                            +-----------+-----------+
                                            v                       v
                                   backend/signatures.json    app assets/ (bundled)
                                            |
                                  GET /signatures + X-Signature
                                            v
                                    BundleVerifier (ECDSA)
                                            v
                                       SignatureDb
                                            v
              AppCatalog --> Scanner --> Hashing --> match --> Quarantine
                                            |
                                    POST /telemetry
                                            v
                                    SQLite --> /dashboard
```

---

## 5. Detailed End-to-End Flow

### Step 1: Signature preparation (offline, manual)

`import_bazaar.py` downloads the MalwareBazaar CSV dump, keeps apk/dex/jar rows, and writes
`imported.json` (13,325 hashes). **Only hashes and metadata — never samples.**

`generate.py` merges `signatures.yaml` (curated) with `imported.json`, dedupes by SHA-256 (the
backend's `signatures` table uses it as PRIMARY KEY), and writes the identical bundle to
`backend/signatures.json` and `android-app/.../assets/signatures.json`.

> Category/severity for imported rows are **inferred** from the family string, defaulting to
> `trojan`/`high`. ~48% of rows are unnamed. The hash match is exact; the label is a guess.

### Step 2: Key generation (once per clone)

`keygen.py` creates an ECDSA **P-256** keypair: private → `backend/signing_key.pem` (gitignored),
public → `assets/signing_key.pub` (compiled into the APK).

P-256, not Ed25519: the platform JCA only gained Ed25519 at API 33, and `minSdk` is 28.

### Step 3: Backend starts

`SQLiteStore.initialize()` creates tables and loads `signatures.json` into the `signatures` table
— but only if `bundle_meta.version` differs from the file's version.

### Step 4: App loads signatures

`SignatureDb.load()` parses the bundled asset, then lets a previously synced bundle in `filesDir`
override it if its version is `>=`. Runs on a background thread from `MainActivity.onCreate`.

### Step 5: A scan starts

Four ways in, all producing the same explainable verdict:

| Screen | Class | What it scans |
|---|---|---|
| Scan | `DeviceScanner` | every installed app's APK |
| Storage | `StorageScanner` | a user-granted folder tree (SAF), ≤500 files, iterative walk |
| APK | `ApkScanner` | one picked file, plus APK metadata if valid |
| Install/update | `PackageScanJobService` | one newly installed or replaced package, always deep |

`DeviceScanner` calls `ScanOrchestrator`: known hashes stop as `MALICIOUS`; unchanged APK/rule
pairs use the cache; manifest-risk candidates receive DEX/static inspection. Package events force
the deep pass because only one new artifact is involved.

### Step 6: Matching and evidence fusion

`SignatureDb.match()` looks up SHA-256, then MD5, in pre-built hash maps. A hit returns a
`SigMatch` (name, category, severity, which hash matched).

Without a signature hit, `RuleEngine` evaluates manifest permissions, exported services, installer
source, DEX strings, entropy, and native-library count. `VerdictEngine` combines the rule hits into
`CLEAN`, `SUSPICIOUS`, or `HIGH_RISK`; only a known hash can produce `MALICIOUS`.

### Step 7: Quarantine

`Quarantine.quarantine()` encrypts a copy into `filesDir/quarantine/*.qtn` with AES-GCM, IV
prefixed so the blob is self-describing. **Then** it tries to remove the original and records the
outcome in `QuarantineRecord.originalRemoved` — a `GetContent` URI is read-only, so removal
usually fails and the UI says "original file still on device" rather than implying it is gone.

Offered by the **APK scanner** screen only. The Storage screen reports matches but has no
quarantine action.

### Step 8: Telemetry

`Backend.reportAnalysis()` POSTs hashes + metadata (never content) with an anonymous per-install
UUID. It explicitly labels the engine as `signature` or `heuristic` and includes score + reasons.
Failures are swallowed — no retry, no queue — so scans keep working offline.

### Step 9: Backend stores it

`DetectionIn` validates (length caps, hash regex, enum verdicts), `_require_api_key` gates it
(opt-in), `SQLiteStore.add()` persists.

### Step 10: Dashboard

`GET /dashboard` renders device status + detection log via Jinja2. **No authentication.**

---

## 6. Signature Sync and Why It Is Signed

Sync happens two ways: tapping the dashboard's database card, or `SignatureSyncJob` — a platform
`JobScheduler` job that runs every 24h on an unmetered network and survives a reboot.

Both call `GET /signatures?since=<the version we hold>`, so the backend can send **only what
changed**: new or relabelled signatures, plus tombstones for removals. A sync where nothing changed
costs 59 bytes rather than 2.5 MB. When the backend cannot compute a delta — an unknown version —
it returns the full bundle and says so, because under-sending would leave a device silently missing
signatures.

The app merges the delta and writes the **merged full bundle** back to disk. Storing deltas instead
would mean replaying every one on each cold start, and one lost file would corrupt the database.

Without verification, the app would believe whatever the network handed it. Anyone able to
intercept the connection — public Wi-Fi, hostile DNS, a proxy — could push definitions marking
real malware clean. **An antivirus that can be lied to is worse than none, because the user trusts
it.**

So the backend signs the **exact bytes it serves** and returns the signature in the `X-Signature`
header. Signing the wire bytes (rather than a re-serialization) means the two sides can never
disagree about JSON formatting. The app verifies those exact received bytes before parsing, and
**fails closed**: no signature, no key, bad key, or mismatch all reject the bundle.

A rejected bundle reports **"Sync blocked"**, deliberately distinct from "backend unreachable" —
reporting tampering as a network blip would hide an attack.

The delta is signed by the same mechanism. A forged delta is as dangerous as a forged bundle —
dropping a single hash is enough to blind the scanner to it.

Cleartext is blocked by policy (`res/xml/network_security_config.xml`): the release build permits
none, the debug build permits it only to loopback so the emulator can reach a dev backend.

---

## 7. Security Model

**What we protect:** quarantined samples (encrypted, on-device), signature bundle integrity,
detection telemetry / device inventory, the signing private key, the Keystore quarantine key.

**Current protections:** ECDSA-signed bundles verified on-device (fails closed); AES-GCM +
Keystore quarantine; `allowBackup="false"`; strict Pydantic validation; constant-time API-key
comparison; security response headers; hash-and-metadata-only telemetry with a random per-install
device id; gitignored secrets.

**Main risks:** cleartext HTTP; opt-in telemetry auth; unauthenticated dashboard; no rate limiting,
replay protection, or audit logging; no quarantine restore path; key rotation invalidates every
deployed APK.

Full detail: `architecture-and-threat-model.md`.

---

## 8. What Is MVP and What Is Not

**Working:** full-device / folder / file scanning · MD5+SHA-256 matching against 13,329 signatures
· post-install detection · signed incremental sync on a daily job · HTTPS enforced · encrypted
quarantine · telemetry + dashboard.

**Core MVP still open:** D7 performance measurements — method written, table empty. Memory, CPU and
throughput can be captured on an emulator; battery needs a physical device, because emulator
battery stats are synthetic.

**Format gaps:** PostgreSQL (D3) · React/Vue dashboard (D6) · NDK (D2).

**Stretch (unstarted, as expected):** behavioral/dynamic analysis · TFLite zero-day model · VPN
network protection · fleet management · anti-tamper · XDR feeds · AV-TEST readiness.

---

## 9. Risk Scoring

`RiskEngine.scoreOf()` starts at 3 and adds each matching weight from `SampleData.WEIGHTS`, capped
at 100:

| Indicator | Points |
|---|---|
| Signature database match | +30 |
| Accessibility service abuse | +25 |
| Screen overlay abuse | +15 |
| Package installer abuse | +15 |
| Excessive dangerous permissions (≥4) | +12 |
| Unknown / sideloaded installer | +12 |
| Notification listener abuse | +10 |
| Suspicious exported components | +8 |

Above `Prefs.riskThreshold` (default 70, adjustable in Settings) an app is "High risk".

> **Known accuracy issue.** These come from the app's **manifest** — what it *can* request — not
> from what the user granted or enabled. "Accessibility service abuse" (+25) fires on an app
> merely *declaring* the service; `Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES` is never read.
> Many normal apps declare it and are never enabled, so high-risk counts are probably overstated.
> The UI says "Declares an accessibility service" and does not claim it is enabled.

---

## 10. Demo Flow With EICAR

EICAR is the industry-standard antivirus **test string** — safe, not malware, recognised by every
real engine for exactly this purpose.

```powershell
adb shell "mkdir -p /sdcard/Download; printf '%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}`$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!`$H+H*' > /sdcard/Download/eicar.txt"
adb shell "wc -c /sdcard/Download/eicar.txt"   # should be ~68 bytes, no trailing newline
```

Then: **Scan → APK scanner → Choose a file to scan → eicar.txt**. It detects, and you can
quarantine it from that screen. The detection appears on `/dashboard`.

Windows Defender may block creating EICAR on the host — create it inside the emulator instead.

---

## 11. Important Android Limitation

**Read this before promising anyone real-time protection.**

The brief asks for monitoring of `/data/app/`, Downloads and external storage via inotify/fanotify,
"with immediate interception". This app does **not** do that, and cannot.

It is not an Android impossibility — the brief's own Description specifies "a **signed
system-level application** with a lightweight scanning daemon, a real-time file system monitor".
That deployment tier is where filesystem interception becomes reachable. What is out of reach is
*getting there*: it needs platform signing keys from the device vendor, a device-owner/enterprise
deployment, root, or vendor/ROM cooperation. None were available, so the project was scoped to a
normal user-installed APK.

The honest ceiling at that tier:

- `PACKAGE_ADDED` / `PACKAGE_REPLACED` tell us about an app **after** installation. We schedule a
  durable deep static scan and alert from its explainable verdict. We never prevent installation.
- We cannot touch another app's APK in `/data/app/`, so we cannot auto-quarantine an installed app
  — remediation is an `ACTION_DELETE` intent the user confirms.
- A file picked via `GetContent` is read-only, so quarantine vaults an encrypted **copy**.

**This shapes the vocabulary, and it is not optional.** Installs are "vetted"; threats are
"detected"; nothing is ever "blocked". If you find UI text claiming otherwise, that is a bug —
telling a user malware was blocked when it is installed and running is the worst failure this
project can have.

---

## 12. How New Team Members Should Work

### If you work on Android

- Build and test from `android-app/`: `./gradlew assembleDebug`, `./gradlew testDebugUnitTest`.
  Gradle reports `BUILD SUCCESSFUL` with everything `UP-TO-DATE` when nothing changed — add
  `--rerun-tasks` to force a real run, and read `app/build/test-results/` for real counts.
- Keep Android APIs out of anything you want tested. The engine is only testable where it avoids
  them — that is why `BundleVerifier`'s crypto is split into a pure-JVM `Ecdsa` object.
- Never claim in the UI what the platform did not do (Section 11).
- Never render invented data as device history. If there is nothing, show nothing.

### If you work on the backend

- Respect the layering: `domain/` imports nothing framework-y; `application/` defines Protocols;
  `infrastructure/` implements them; `presentation/` is FastAPI only.
- Tests: `cd backend && .venv/Scripts/python.exe -m unittest discover -s tests`.

### If you work on signatures

- Edit `signatures.yaml`, **bump `version`**, run `generate.py`. Both bundle copies must stay in
  sync — nothing but that manual step keeps them aligned.
- Never commit `backend/signing_key.pem`. Rotating it invalidates every deployed APK.

### If you change the signing format

`BundleVerifierTest` pins a real backend-produced signature. If Python and Java ever drift on DER
encoding, sync would break **only on a real device** — that test is what catches it on your
machine instead. Regenerate the fixture after `keygen.py --force`.
