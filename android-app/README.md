# Sentinel — Behavior-Based Android Antivirus

The Android half of AVEngine (Project 4). A native Kotlin app that enumerates installed apps,
hashes them, matches them against a ~13k-entry signature database, scores them for risky behavior,
and isolates detections in an encrypted vault.

Detection is **real**: it reads your actual installed apps via `PackageManager`, hashes real APKs
with MD5 + SHA-256, and matches against real MalwareBazaar hashes. An EICAR test file detects
end-to-end. Sample data exists only as a fallback for previews and for devices where enumeration
fails — and in that case every demo signature match is stripped, so sample data can never appear
as a real threat.

See the repo root [README](../README.md) for the backend and signature pipeline.

## Requirements

- Android Studio (Ladybug / Koala or newer)
- JDK 17 (bundled with Android Studio)
- Android SDK Platform 34 + Build-Tools 34
- Min SDK 28, Target SDK 34 (the brief's API 28-34 range)

## How to run

1. **Generate the signing keypair first** (from the repo root) — the app rejects any signature
   bundle it cannot verify, so cloud sync fails without it:
   ```
   python signatures/keygen.py
   ```
   This writes `app/src/main/assets/signing_key.pub`, which is compiled into the APK.
2. **Open** this folder in Android Studio (`File ▸ Open`), let Gradle sync (8.9 / AGP 8.7.2 /
   Kotlin 1.9.24), pick a device or emulator (API 28-34), and press **Run ▶**.
   - `local.properties` points `sdk.dir` at the local SDK. If yours lives elsewhere, edit that line.
3. Point the app at your backend: the emulator default `http://10.0.2.2:8000` already reaches the
   host. For a physical device, use **Settings → Backend URL**.

Command line:

```
./gradlew assembleDebug
./gradlew testDebugUnitTest
```

## Project structure

```
app/src/main/java/com/sentinel/antivirus/
├─ MainActivity.kt          # screen stack, bottom nav, implements Nav
├─ core/
│  ├─ Prefs.kt              # SharedPreferences: passcode hash, backend URL, device id, threshold
│  ├─ Ui.kt                 # the design system (colors, fonts, spacing, view builders)
│  └─ LinkScanner.kt        # offline URL risk heuristics
├─ data/
│  ├─ Models.kt             # AppInfo / Signature / SigMatch / ServiceInfo / Weight
│  ├─ SampleData.kt         # fallback dataset, permission taxonomy, weighted indicators
│  ├─ AppCatalog.kt         # PackageManager enumeration -> AppInfo
│  ├─ Hashing.kt            # MD5 + SHA-256 in one pass
│  ├─ SignatureDb.kt        # bundle loading + hash-map matching
│  ├─ BundleVerifier.kt     # ECDSA P-256 verification of synced bundles
│  ├─ Backend.kt            # HttpURLConnection client: GET /signatures, POST /telemetry
│  ├─ DeviceScanner.kt      # full-device scan (every installed APK)
│  ├─ ApkScanner.kt         # single picked file + APK metadata
│  ├─ StorageScanner.kt     # SAF folder-tree walk
│  ├─ Quarantine.kt         # AES-GCM vault (Android Keystore)
│  ├─ ProtectionLog.kt      # persistent protection event feed
│  └─ RiskEngine.kt         # weighted risk scoring + analyzers
├─ service/
│  ├─ ProtectionService.kt       # foreground service; registers the install receiver
│  ├─ PackageInstallReceiver.kt  # hashes each newly installed app
│  └─ FloatingShieldService.kt   # draggable overlay bubble + link scanner
└─ ui/
   ├─ Navigator.kt          # Screen graph + Nav interface
   ├─ RingView.kt           # custom circular progress ring
   └─ screens/              # one builder per screen
```

This is **not** Clean Architecture — there is no domain layer, and `data/` singletons call Android
APIs directly. See [../docs/clean-architecture.md](../docs/clean-architecture.md).

### Screens

Dashboard · Installed apps (filterable) · App analysis (Overview / Permissions / Services /
Signature / Behavior tabs) · Permission analyzer · Accessibility abuse · Foreground services ·
Scan · APK scanner · Storage scanner · Real-time protection · Quarantine · Settings · Passcode lock.

## Active protection features

### 1. Post-install detection
`service/ProtectionService.kt` runs as a foreground service with a persistent notification and
registers `PackageInstallReceiver` at runtime (`PACKAGE_ADDED` is not delivered to
manifest-declared receivers on modern Android). Each newly installed app is hashed and matched;
a hit raises a notification and reports telemetry.

**This is detection, not prevention.** `PACKAGE_ADDED` fires *after* the install completes, so the
app is already on the device. A user-space app cannot block an install — that needs the signed
system-level deployment the brief describes. The UI says "vetted" and "detected", never "blocked".

### 2. Passcode lock to disable protection
Turning protection **off** routes through `ui/screens/LockScreen.kt`, a 4-digit keypad. The
passcode is stored only as a salted SHA-256 hash (`core/Prefs.kt`). This is a UI speed-bump, not a
cryptographic control — a 4-digit space is trivially brute-forced if the prefs file is obtained.

### 3. Floating shield (link scanner bubble)
`service/FloatingShieldService.kt` draws a draggable bubble over other apps
(`SYSTEM_ALERT_WINDOW`). Tap it to scan a URL: `core/LinkScanner.kt` runs offline heuristics (no
HTTPS, raw-IP host, shorteners, risky TLDs, phishing keywords, direct `.apk` download, embedded
credentials, punycode, …) and returns a weighted verdict. No network call.

### Permissions used

| Permission | Why |
|---|---|
| `INTERNET` | signature sync + telemetry |
| `QUERY_ALL_PACKAGES` | enumerate every installed app to analyze it; needs a Play policy declaration to publish |
| `FOREGROUND_SERVICE` + `FOREGROUND_SERVICE_SPECIAL_USE` | run protection / shield as foreground services |
| `POST_NOTIFICATIONS` | threat + protection notifications (Android 13+) |
| `SYSTEM_ALERT_WINDOW` | draw the floating shield bubble over other apps |

## Known gaps

- **Risk scoring is manifest-based.** "Accessibility service abuse" (+25) triggers on an app
  *declaring* the service, not on the user having enabled it —
  `Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES` is never read. This likely inflates high-risk
  counts. The UI says "Declares an accessibility service" rather than claiming it is enabled.
- `AppCatalog.load()` runs on the main thread in `onCreate` and will jank startup on a device with
  many apps.
- Quarantine has no restore path — a false positive can be deleted but not recovered.
- Transport is cleartext HTTP (`usesCleartextTraffic="true"`).
- Tests cover only the Android-free parts of the engine; the scanners, quarantine and `AppCatalog`
  need a `Context` and are untested.
