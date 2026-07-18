# Sentinel / Android Antivirus Engine — Full Project Guide

A single document that explains **what the project is, how it is put together, and how
data flows through it** — from tapping an icon to a malware verdict. Read it top to
bottom the first time; use the diagrams as a map afterwards.

---

## 1. What this project is

A behavior‑based **Android antivirus** built for *Project 4: Android Antivirus Engine –
Real‑Time Threat Detection & Response Platform*. It does four things a real antivirus
does, without root and using only public Android APIs:

1. **Enumerates** every installed app and analyses its permissions, services and installer.
2. **Detects** malware by (a) matching file hashes against a signature database and
   (b) inspecting an app's code with heuristic rules.
3. **Responds** — notifies, lets the user uninstall, and encrypts suspicious files into a quarantine vault.
4. **Stays current** — pulls signed signature updates from a cloud backend and reports anonymous detection telemetry.

A guiding principle runs through the code: **never claim safety you didn't verify.** A
scan that couldn't read a file reports `UNKNOWN`, never `CLEAN`.

---

## 2. The system at a glance

The repository is **four cooperating parts**:

```mermaid
flowchart LR
    subgraph Phone["📱 Android app (android-app/)"]
        A[Sentinel APK]
    end
    subgraph Cloud["☁️ Backend (backend/)"]
        B[FastAPI server]
        DB[(SQLite: signatures + telemetry)]
    end
    subgraph Pipe["🧬 Signature pipeline (signatures/)"]
        S[generate.py / import_bazaar.py]
    end
    subgraph Admin["🖥️ Admin console (dashboard/)"]
        D[React + Vite UI]
    end

    S -->|builds signatures.json + signs bundle| B
    A -->|GET /signatures?since=v| B
    A -->|POST /telemetry| B
    B --- DB
    D -->|reads detections / stats| B
```

| Part | Folder | Tech | Role |
|---|---|---|---|
| Android app | `android-app/` | Kotlin, Android SDK | The antivirus itself |
| Backend | `backend/` | Python, FastAPI, SQLite | Serves signed signature updates, ingests telemetry |
| Signature pipeline | `signatures/` | Python scripts | Builds & signs the malware‑hash database |
| Admin dashboard | `dashboard/` | React + Vite + TypeScript | Web console over the backend data |

The rest of this guide focuses mostly on the **Android app**, then summarises the others.

---

## 3. Repository map

```
android-antivirus-engine/
├─ android-app/                 # the Android application (open THIS in Android Studio)
│  ├─ app/src/main/
│  │  ├─ AndroidManifest.xml
│  │  ├─ assets/                # signatures.json (~13k hashes), heuristics.json, signing_key.pub
│  │  ├─ res/xml/network_security_config.xml
│  │  └─ java/com/sentinel/antivirus/
│  │     ├─ MainActivity.kt     # the host: navigation + all app actions
│  │     ├─ core/               # Ui DSL, Prefs, Hashing, LinkScanner
│  │     ├─ data/               # the engine (models + analyzers + scanners)
│  │     │  └─ deep/            # code-level heuristic scanner
│  │     ├─ service/            # background: protection, install monitor, sync, shield
│  │     └─ ui/                 # screens + navigation
│  └─ build.gradle.kts
├─ backend/                     # FastAPI signature + telemetry server
├─ signatures/                  # scripts that build & sign signatures.json
├─ dashboard/                   # React admin console
└─ docs/                        # this guide + architecture / setup / deployment docs
```

---

## 4. Android app — technology choices

| Concern | Choice | Why |
|---|---|---|
| Language | **Kotlin** | — |
| SDK | compileSdk 34 · **minSdk 28** · targetSdk 34 | brief's supported range |
| Build | Gradle 8.9 · AGP 8.7.2 · Kotlin 1.9.24 · Java 17 | — |
| UI | **Programmatic Views** via a small `Ui` DSL — *no XML layouts, no Jetpack Compose* | one code path, tiny APK, full control |
| Navigation | **Single `Activity` + a screen stack** (no Fragments) | simple, explicit |
| Async | **Plain `Thread` + `runOnUiThread`** | dependency‑light; no coroutines/RxJava |
| Networking | **`HttpURLConnection` + `org.json`** | no Retrofit/OkHttp/Moshi to pull in |
| Storage | **`SharedPreferences` + JSON files** | no Room; the datasets are read‑mostly |
| Dependencies | core‑ktx, appcompat, material, constraintlayout, activity‑ktx, documentfile | deliberately minimal |

> The app is intentionally lean: the whole thing is hand‑built Views and a handful of
> `object` singletons, so the data flow is easy to follow with no framework magic.

---

## 5. Android app — layered architecture

It follows a Clean‑Architecture *spirit* (UI → domain/engine → data) even though it does
not use MVVM/ViewModels. Layers:

```mermaid
flowchart TD
    subgraph UI["ui/  — presentation"]
        SCREENS["screens/*  (dashboardScreen, appsScreen, detailScreen, scanScreen, ...)"]
        NAV["Navigator  (Screen sealed class + Nav interface)"]
    end
    subgraph HOST["MainActivity  — controller / composition root"]
        ACT["implements Nav · owns the screen stack · wires everything"]
    end
    subgraph CORE["core/  — cross-cutting"]
        UIC["Ui (view DSL)"]; PREFS["Prefs"]; HASH["Hashing"]; LINK["LinkScanner"]
    end
    subgraph DATA["data/  — the engine + repositories"]
        CAT["AppCatalog"]; RISK["RiskEngine"]; SVC["ServiceAnalyzer"]
        SIG["SignatureDb"]; DEV["DeviceScanner"]; APK["ApkScanner"]; STO["StorageScanner"]; INST["InstallScanner"]
        DEEP["deep/  ApkInspector · RuleEngine · VerdictEngine · ScanOrchestrator"]
        BE["Backend"]; QUAR["Quarantine"]; LOG["ProtectionLog"]
    end
    subgraph SVCLAYER["service/  — background"]
        PS["ProtectionService"]; PIR["PackageInstallReceiver"]; TN["ThreatNotifier"]
        SYNC["SignatureSyncJob"]; BOOT["BootReceiver"]; SHIELD["FloatingShieldService"]
    end

    SCREENS --> NAV
    NAV --> ACT
    SCREENS -.read.-> DATA
    ACT --> DATA
    ACT --> SVCLAYER
    SVCLAYER --> DATA
    DATA --> DEEP
    DATA --> CORE
```

**How a screen is drawn (no Fragments, no XML):**
`MainActivity` keeps `stack: ArrayDeque<Screen>`. `render()` calls
`buildScreen(ui, nav, stack.last())`, which returns a `View` built entirely in code, and
swaps it into a `FrameLayout`. Bottom‑nav taps `reset()` the stack; drill‑downs `go()`,
back arrows `back()`. Screens are **pure builders** that read from the `data/` engine and
call back through the `Nav` interface for actions — the screen never touches
PackageManager or the network directly.

---

## 6. The core data model (`data/Models.kt`)

```mermaid
classDiagram
    class AppInfo {
      +id, name, pkg, ver
      +installed, updated, installer
      +system, target, min, size
      +perms: List~String~
      +services: List~ServiceInfo~
      +srcDir: String?   // path to base.apk
      +sig: SigMatch?    // set by a scan
      +sha256: String?
      +scanState: ScanState
      +score: Int        // set by RiskEngine
    }
    class ServiceInfo { name, type, exported, perms, flag }
    class Signature { md5, sha256, name, category, severity }
    class SigMatch { name, category, severity, matchedHashType }
    class ScanState { NOT_SCANNED · CLEAN · MATCHED · FAILED }
    AppInfo --> "*" ServiceInfo
    AppInfo --> "0..1" SigMatch
```

`ScanState` exists so the app can tell **"hashed and clean"** apart from **"never
scanned"** and **"scan failed"** — collapsing those is how an antivirus ends up lying.

---

## 7. The detection engines

There are **four analyzers**, fused into one answer by the verdict engine.

### 7.1 Signature database — `SignatureDb`
Hash‑based, exact detection of *known* malware.
- Loads (newest wins): `filesDir/signatures.json` (last synced) → bundled
  `assets/signatures.json` (~13k real Android‑malware hashes) → compiled‑in fallback.
- Builds `md5→Signature` and `sha256→Signature` maps for O(1) matching.
- `match(md5, sha256)` returns a `SigMatch` or null. **A hash match is a fact** and
  overrides every heuristic.

### 7.2 Behavior / risk engine — `RiskEngine` + `SampleData.WEIGHTS`
Heuristic 0–100 score from weighted indicators about *how an app might behave*:

| Indicator | Points |
|---|---|
| Accessibility service abuse | +25 |
| Screen‑overlay abuse | +15 |
| Package‑installer abuse | +15 |
| Notification‑listener abuse | +10 |
| Excessive dangerous permissions (≥4) | +12 |
| Unknown / sideloaded installer | +12 |
| Suspicious exported components | +8 |
| **Unusual foreground‑service usage** (Service Analyzer) | +15 |
| **Signature database match** | → score 100 outright |

`scoreOf()` starts at 3 and sums the fired weights (a signature match short‑circuits to
100). `riskColor()/riskLabel()` map the score to green/amber/red and
Low/Needs‑review/High‑risk against a user‑configurable **threshold** (default 70).

### 7.3 Service analyzer — `ServiceAnalyzer`
Feature #4. Classifies each declared foreground/exported service and flags **mismatches
between what a service does and what the app is for** (e.g. a *flashlight* running a
`camera` service → high). Produces per‑service verdicts + reasons, and feeds the "unusual
foreground‑service usage" weight above.

### 7.4 Deep code scanner — `data/deep/`
When hashes and permissions can't decide, the APK's code is opened up.

```mermaid
flowchart LR
    APKfile[APK on disk] --> INS[ApkInspector]
    INS -->|DEX printable strings,<br/>native-lib list,<br/>max byte entropy| EV[ScanEvidence]
    PERMS[permissions · installer ·<br/>exported components] --> EV
    RULES[(heuristics.json → RuleDb)] --> RE[RuleEngine]
    EV --> RE
    RE -->|RuleHits + scores| VE[VerdictEngine]
    SIGM[SigMatch?] --> VE
    VE --> V[ScanVerdict]
```

- **`ApkInspector`** opens the APK zip, reads DEX, extracts printable strings, lists native
  libraries, and computes max per‑entry **entropy** (near 8.0 ⇒ likely packed/encrypted payload).
- **`RuleEngine`** evaluates `ScanEvidence` (permissions, strings, entropy, exported
  components, unknown installer) against the rules in `assets/heuristics.json` → `RuleHit`s.
- **`VerdictEngine.decide()`** fuses everything into a single `ScanVerdict`
  (`MALICIOUS` / `HIGH_RISK` / `SUSPICIOUS` / `CLEAN` / `UNKNOWN`). Ordering rule: a
  **signature match outranks all heuristics**; a scan that didn't complete is `UNKNOWN`, not `CLEAN`.
- **`ScanOrchestrator`** decides *how much work each app deserves*: fast pass (hash +
  manifest) for everything, and it only **opens the APK when the manifest looks risky**
  (score ≥ 15) — with a `ScanCache` keyed by `pkg + sha256 + ruleVersion` so unchanged apps
  aren't re‑scanned.

---

## 8. Key data flows

### 8.1 App startup (`MainActivity.onCreate`)
```mermaid
sequenceDiagram
    participant U as User taps icon
    participant MA as MainActivity
    participant CAT as AppCatalog
    participant SIG as SignatureDb
    U->>MA: launch
    MA->>MA: Prefs / Quarantine / ProtectionLog .init()
    MA->>CAT: load()  → enumerate installed apps via PackageManager
    Note over CAT: builds AppInfo list (perms, services, installer, SDKs, APK path)
    MA->>SIG: loadSignaturesAsync() on a background Thread (~3 MB JSON)
    MA->>MA: SignatureSyncJob.schedule() (daily)
    MA->>MA: if protectionOn → ProtectionService.start()
    MA->>MA: render(Dashboard)
    SIG-->>MA: parsed → render() again (real DB version/count)
```

### 8.2 Full device scan (Scan tab → "Start scan")
```mermaid
sequenceDiagram
    participant SC as ScanScreen
    participant DV as DeviceScanner
    participant SIG as SignatureDb
    participant BE as Backend
    SC->>DV: run(onProgress) on background Thread
    loop each installed app
        DV->>DV: Hashing.hash(base.apk) → md5, sha256
        DV->>SIG: match(md5, sha256)
        alt match
            DV->>DV: app.sig = match · scanState = MATCHED
            DV->>BE: reportDetection(...) (fire-and-forget)
        else no match
            DV->>DV: scanState = CLEAN
        else unreadable
            DV->>DV: scanState = FAILED   %% never CLEAN
        end
    end
    DV-->>SC: ScanSummary(hashed, matches, failed)
```

### 8.3 Real‑time install monitor (feature #7)
```mermaid
sequenceDiagram
    participant OS as Android
    participant PS as ProtectionService (foreground)
    participant PIR as PackageInstallReceiver
    participant IS as InstallScanner
    participant TN as ThreatNotifier
    PS->>OS: registerReceiver(PACKAGE_ADDED, scheme=package) at runtime
    OS-->>PIR: onReceive(pkg installed)
    PIR->>PIR: goAsync() + background Thread
    PIR->>IS: assess(pkg, apkPath, signatureMatch)
    Note over IS: signature → else deep scan + installer/exported evidence → VerdictEngine
    IS-->>PIR: ScanVerdict
    PIR->>ProtectionLog: record event (feeds Dashboard "Recent activity")
    PIR->>TN: notifyInstallResult(name, verdict)
    Note over TN: malicious/high-risk → alert · clean → quiet "no threats"
```
> `PACKAGE_ADDED` fires **after** install completes and a user‑space app cannot block it,
> so this **detects & alerts**, it does not prevent (only a Device Admin/MDM could).

### 8.4 On‑demand APK file scan (Scan → APK scanner → pick a file)
```mermaid
sequenceDiagram
    participant AS as ApkScreen
    participant MA as MainActivity
    participant SC as ApkScanner
    AS->>MA: pickApkForScan() → GetContent
    MA->>SC: scan(uri) on background Thread
    SC->>SC: copy to cache · hash · SignatureDb.match · getPackageArchiveInfo
    SC->>SC: RuleDb.load · ApkInspector.inspect · RuleEngine · VerdictEngine.decide
    SC-->>MA: ApkScanResult (match, verdict, hits, entropy, ...)
    MA->>AS: ApkScanState.result = result · render()
    opt match found
        MA->>Backend: reportDetection(...)
    end
```
This is the one path that **always goes deep** — the user picked a single file and is
asking "should I install this?", which a hash alone can't answer.

### 8.5 Storage / folder scan
`Storage scanner → pick a folder (SAF `OpenDocumentTree`) → StorageScanner.scan(tree)`
walks it via `DocumentFile`, hashes every APK/DEX/JAR/archive, matches each against
`SignatureDb`, and lists results with per‑file verdicts.

### 8.6 Link scan (Floating shield)
The draggable overlay bubble (`FloatingShieldService`) opens a panel; a pasted URL is run
through `core/LinkScanner`, an **offline heuristic** URL checker (no‑HTTPS, raw‑IP host,
shorteners, risky TLDs, phishing keywords, `.apk` download, `@`‑obfuscation, punycode, …)
that returns a weighted verdict + the signals that fired.

### 8.7 Signature sync
```mermaid
sequenceDiagram
    participant MA as MainActivity / SignatureSyncJob
    participant BE as Backend client
    participant BV as BundleVerifier
    participant SIG as SignatureDb
    participant DV as DeviceScanner
    MA->>BE: fetchSignatures(since = current version)
    BE-->>MA: bytes + X-Signature header
    MA->>BV: verify(bytes, signature, signing_key.pub)  %% RSA
    alt verification fails
        MA->>MA: SyncResult.Rejected  %% possible tampering — say so, don't hide it
    else ok
        MA->>SIG: applyUpdate(delta or full) → merge + persist to filesDir
        MA->>DV: rematchWithCurrentSignatures()  %% re-check hashes we already hold
        DV-->>MA: newly-flagged installed apps → ThreatNotifier.notifyNewDetections
    end
```
Updates are **incremental** (`?since=v`) and **signed** — a forged delta that drops one
hash is as dangerous as a forged bundle, so it's verified before parsing.

### 8.8 Response / remediation
- **Uninstall** → `Intent.ACTION_DELETE` (system uninstaller).
- **Ignore** → `Prefs.setIgnored` (won't be flagged again).
- **Quarantine** → `Quarantine.quarantine()` encrypts the file with **AES‑GCM** (key in the
  Android Keystore) into a private vault; the `Quarantine` screen lists/deletes entries.

---

## 9. Background services & receivers (`service/`)

| Component | Type | Job |
|---|---|---|
| `ProtectionService` | Foreground service | Shows the persistent "Protection active" notification; **registers the install receiver at runtime**. |
| `PackageInstallReceiver` | Runtime `BroadcastReceiver` | Scans every newly installed app → verdict + notify (§8.3). |
| `ThreatNotifier` | Helper | Posts threat alerts (high‑priority channel) and per‑install results (quiet channel). |
| `SignatureSyncJob` | `JobScheduler` job | Pulls fresh signatures ~daily (§8.7). |
| `BootReceiver` | Manifest receiver | Restarts protection after reboot if it was on. |
| `FloatingShieldService` | Foreground + overlay | The draggable shield bubble → link scanner (§8.6). |

---

## 10. Backend (`backend/`) — FastAPI

A small Python service the app talks to over HTTP (`HttpURLConnection`):

| Endpoint | Purpose |
|---|---|
| `GET /signatures?since=v` | Returns a **signed** signature update — full bundle or a `{added, removed}` delta — as `{version, ...}` with an `X-Signature` header (RSA over the exact bytes). |
| `POST /telemetry` | Ingests a `DetectionIn` (device id, hashes, matched signature, verdict). Hashes/metadata only — **never file contents**. |

Backed by **SQLite** (`db.py`); the malware set is served from `signatures.json`; tests
live in `backend/tests/` (delta logic, signing, services).

---

## 11. Signature pipeline (`signatures/`)

Turns raw malware‑hash sources into the signed bundle the app and backend use:

- `import_bazaar.py` — imports hashes (e.g. from MalwareBazaar) → `imported.json`.
- `signatures.yaml` — curated/test entries (incl. EICAR).
- `generate.py` — merges them into `signatures.json` (+ the app's bundled asset).
- `keygen.py` — RSA keypair; the **private** key signs bundles, the **public** key ships in
  the app (`assets/signing_key.pub`) for `BundleVerifier`.
- `heuristics.yaml` → `generate_heuristics.py` → `heuristics.json` (the deep‑scan rules).

---

## 12. Admin dashboard (`dashboard/`)

A **React + Vite + TypeScript** web console that reads the backend's detection/telemetry
data — an operator's view of what devices are reporting. Separate from the Android app;
run with `npm install && npm run dev`.

---

## 13. Screen & navigation map

Bottom nav: **Home · Apps · Scan · Protect**. `Screen` (sealed class) values:

| Screen | What it shows |
|---|---|
| `Dashboard` | Health hero, live stat tiles, top permissions, signature‑DB status, recent activity |
| `Apps(filter)` | Installed‑app list, filterable (high‑risk / accessibility / dangerous perms / signature match) |
| `Detail(appId, tab)` | One app: Overview · Permissions · Services · Signature · Behavior |
| `Permissions` | Permission analyzer (counts across all apps) |
| `Accessibility` | Apps holding an accessibility service |
| `Foreground` | **Service analyzer** (per‑service verdicts) |
| `Scan` / `Apk` / `Storage` | Full scan · pick‑a‑file scan · folder scan |
| `Protection` | Real‑time toggle, passcode lock, floating‑shield toggle, live monitor |
| `Quarantine` | Encrypted vault of isolated files |
| `Settings` | Backend URL, risk threshold, vault, device id (see §14) |
| `Lock(mode)` | 4‑digit passcode gate (create / verify to disable protection) |

---

## 14. The Settings page (`settingsScreen`)

Reached from the Dashboard header (shield button). Three sections:

**① Cloud backend**
- **Backend URL** text field (stored in `Prefs.backendUrl`) — where the app fetches signature
  updates and posts telemetry. Use your PC's LAN IP for a physical device, `10.0.2.2` for the emulator.
- **Save & use** — persists the URL and warns if it's `http://` to a non‑dev host
  (blocked by `network_security_config.xml`; use `https://`).
- A status line: **last sync time · DB version · source** (`bundled` vs `synced`).

**② Detection**
- **High‑risk threshold** stepper (± 5) — the score at/above which an app is flagged
  high‑risk. Writes `Prefs.riskThreshold` **and** updates `RiskEngine.threshold` live, so
  the whole app re‑colours immediately.

**③ Device**
- **Quarantine vault** row — shows the isolated‑file count; taps into the `Quarantine` screen.
- **Device ID (anonymous)** — a random id (`Prefs.deviceId`) sent with telemetry so the
  backend can group reports **without identifying the user**.

In short: Settings is where you **point the app at its backend, tune detection
sensitivity, and reach the vault / your anonymous id** — configuration, not scanning.

---

## 15. Build & run

1. Open **`android-app/`** in Android Studio (not the repo root — there's no Gradle project there).
2. Let Gradle sync (Gradle JDK = the bundled **jbr‑21**).
3. Run on a device/emulator **API 28+**.
4. (Optional) start the backend (`backend/`), then set its URL in **Settings** and tap the
   signature status to **sync**.

Command‑line build: from `android-app/`, `./gradlew :app:assembleDebug` → APK at
`app/build/outputs/apk/debug/app-debug.apk`.

---

## 16. Design principles worth knowing

- **Honesty over reassurance.** `UNKNOWN ≠ CLEAN`. Failed reads, un‑analysed code and
  unreachable backends are all said plainly, never smoothed into a green tick.
- **Facts outrank guesses.** A signature hash match (identity) always beats a behaviour
  score (guess).
- **Detect, don't pretend to block.** Post‑install detection is labelled as such — the
  platform doesn't let a normal app stop installs.
- **Verify the supply chain.** Signature bundles are RSA‑signed; a bundle that fails
  verification is *rejected*, not treated as a network error.
- **Privacy‑first telemetry.** Only hashes + metadata leave the device, tagged with an
  anonymous id — never file contents.
- **Lean by choice.** No Compose/Hilt/Room/Retrofit — the whole app is Views + singletons +
  `HttpURLConnection`, so you can read any path end‑to‑end.
```
