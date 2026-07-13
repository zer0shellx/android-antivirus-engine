# Sentinel — Behavior-Based Android Antivirus (UI)

A native Android app (Kotlin) that reproduces the **Sentinel** antivirus interface
from the reference design **1:1** — dark security dashboard, installed-apps analyzer,
permission analyzer, accessibility & foreground-service abuse detection, VirusTotal
view, APK scanner, storage scanner and real-time protection.

The screens are driven by the same behavior-based **risk-scoring engine** as the
prototype (weighted indicators over a base score of 3, capped at 100), running on a
static sample dataset.

## Requirements

- Android Studio (Ladybug / Koala or newer)
- JDK 17 (bundled with Android Studio)
- Android SDK Platform 35 + Build-Tools 35 (installed via the SDK Manager)
- Min SDK 24, Target SDK 35

## How to run

1. **Open** the project folder in Android Studio (`File ▸ Open` → select this folder).
2. Let Gradle sync. It uses the Gradle **8.9** wrapper and downloads dependencies
   automatically (AGP 8.7.2, Kotlin 1.9.24).
   - `local.properties` already points `sdk.dir` at the local SDK. If your SDK lives
     elsewhere, edit that one line.
3. Pick an emulator or device (API 24+) and press **Run ▶**.

No API keys or extra setup are needed — the UI runs entirely on sample data.

## Project structure

```
app/src/main/java/com/sentinel/antivirus/
├─ MainActivity.kt            # hosts the screen stack + custom bottom navigation
├─ core/Ui.kt                 # the design system (colors, fonts, spacing, view builders)
├─ data/
│  ├─ Models.kt               # AppInfo / ServiceInfo / Vt / Weight
│  ├─ SampleData.kt           # 9 sample apps, permission taxonomy, weighted indicators
│  └─ RiskEngine.kt           # scoring, risk colors, analyzers, pseudo-hash
└─ ui/
   ├─ RingView.kt             # custom circular progress ring
   ├─ Navigator.kt            # Screen graph + Nav interface
   └─ screens/                # one builder per screen (Dashboard, Apps, Detail, …)
```

### Screens

Dashboard · Installed apps (with filters) · App analysis (Overview / Permissions /
Services / VirusTotal / Behavior tabs) · Permission analyzer · Accessibility abuse ·
Foreground services · Scan (with live animated scan) · APK scanner · Storage scanner ·
Real-time protection (toggle + live monitor).

## Design fidelity

- **Colors**: exact hex values from the reference (`#0B1220` background, `#101A2E`
  cards, cyan/green/amber/red/purple accents).
- **Fonts**: Space Grotesk (headings/numbers) and JetBrains Mono (packages/hashes)
  are bundled in `res/font`; body text uses Roboto.
- **Layout**: reference `px` values map directly to `dp`/`sp`, preserving proportions.

## Active protection features

Beyond the UI, three working system-level features are wired into the **Protect** tab:

### 1. Foreground service + notification
`service/ProtectionService.kt` runs the real-time protection as a **foreground
service** and shows the persistent **"Protection active"** notification (shield
icon, green accent, "Open dashboard" action). It starts when protection is on and
resumes on app launch. On Android 13+ the app requests the `POST_NOTIFICATIONS`
permission.

### 2. Passcode lock to disable protection
Turning the protection toggle **off** routes through `ui/screens/LockScreen.kt` — a
4-digit passcode keypad. First time it asks you to **create** a passcode; after that
it **verifies** it before the service can be stopped. The passcode is stored only as
a salted SHA-256 hash (`core/Prefs.kt`). You can also set/change it from the
**Passcode lock** row under *Security controls*.

### 3. Floating shield (link scanner bubble)
`service/FloatingShieldService.kt` draws a **draggable shield bubble over other
apps** (`SYSTEM_ALERT_WINDOW`). Tap it to open the **link scanner** — paste any URL
and `core/LinkScanner.kt` runs offline heuristics (no HTTPS, raw-IP host, shorteners,
risky TLDs, phishing keywords, direct `.apk` download, embedded credentials,
punycode, …) and returns a weighted verdict. Enable it from the **Floating shield
scanner** row; the app opens the "Draw over other apps" settings screen the first time.

### Permissions used

| Permission | Why |
|---|---|
| `FOREGROUND_SERVICE` + `FOREGROUND_SERVICE_SPECIAL_USE` | run protection / scanner as foreground services |
| `POST_NOTIFICATIONS` | show the protection notification (Android 13+) |
| `SYSTEM_ALERT_WINDOW` | draw the floating shield bubble over other apps |

## Notes / next steps

This deliverable is the **interface** plus the scoring engine on sample data. The
`data` layer is intentionally isolated so it can be swapped for real sources
(PackageManager, Room, Retrofit + VirusTotal) as described in the project spec,
without touching the UI.
