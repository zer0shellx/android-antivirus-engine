# Understanding the Flow of the Project

## 1. What This Project Is

Android Antivirus Engine is a prototype Android threat detection and response platform.

The goal is to show the core flow of an antivirus product:

```text
Signature database
-> Android scanner
-> hash-based detection
-> quarantine
-> telemetry
-> backend dashboard
```

This repository is based on Project 4 from the internship project brief:

```text
Android Antivirus Engine - Real-Time Threat Detection & Response Platform
```

The current project is an MVP/prototype, not a commercial antivirus product yet. It is designed to
prove the end-to-end architecture and scanning workflow in a safe way using the EICAR antivirus
test string.

## 2. Repository Structure

```text
android-app/
  Android Kotlin application.
  Handles folder selection, scanning, matching, quarantine, and telemetry reporting.

backend/
  FastAPI backend.
  Serves signatures, receives telemetry, stores detections, and renders the dashboard.

docs/
  Architecture, setup, demo results, threat model, and project explanation files.

signatures/
  Signature source of truth and generator script.
```

## 3. Main Components

### Android App

The Android app is the scanner that runs on the device or emulator.

Responsibilities:

- Load bundled signatures from app assets.
- Sync updated signatures from the backend.
- Let the user select a folder to scan.
- Read files from the selected folder.
- Calculate file hashes.
- Match hashes against known threat signatures.
- Quarantine matched files.
- Send detection metadata to the backend.

### Scanner Engine

The scanner reads files and calculates hashes.

Current detection method:

- MD5 hash matching.
- SHA-256 hash matching.

The scanner does not upload file contents. It only uses local file hashes for detection.

### Signature Repository

The signature repository stores known threat signatures.

There are two sources:

- Bundled local signatures inside the Android app.
- Cloud-synced signatures from the backend.

The signature source of truth is:

```text
signatures/signatures.yaml
```

The generator creates:

```text
backend/signatures.json
android-app/app/src/main/assets/signatures.json
```

### Quarantine Manager

The quarantine manager handles detected files.

Current behavior:

1. Copy the detected file into app-private quarantine storage.
2. Encrypt the quarantined copy.
3. Delete the original only after the copy succeeds.
4. Notify the user.

This prevents the scanner from deleting a file before it has safely isolated a copy.

### Backend API

The backend is a FastAPI application.

Main responsibilities:

- Serve the current signature bundle.
- Receive detection telemetry.
- Store detections in SQLite.
- Show detections in a web dashboard.
- Show device status based on telemetry.

Important endpoints:

```text
GET  /health
GET  /signatures
POST /telemetry
GET  /telemetry
GET  /devices
GET  /dashboard
```

### Dashboard

The dashboard is a simple server-rendered HTML page.

It shows:

- Recent detections.
- Device ID.
- Signature name.
- File name.
- Verdict.
- Matched hash type.
- MD5 and SHA-256 values.
- Report time.

## 4. High-Level Flow

```mermaid
flowchart TD
    A["signatures/signatures.yaml"] --> B["generate.py"]
    B --> C["backend/signatures.json"]
    B --> D["Android assets/signatures.json"]

    C --> E["Backend API: GET /signatures"]
    E --> F["Android Signature Repository"]
    D --> F

    G["User selects folder"] --> H["Android Scanner Engine"]
    F --> I["Signature Matcher"]
    H --> I

    I -->|No match| J["Scan complete: no threats"]
    I -->|Match found| K["Quarantine Manager"]
    K --> L["Encrypted app-private quarantine"]
    K --> M["Telemetry Reporter"]
    M --> N["Backend API: POST /telemetry"]
    N --> O["SQLite telemetry storage"]
    O --> P["Dashboard"]
```

## 5. Detailed End-to-End Flow

### Step 1: Signature Preparation

Signatures are written in YAML:

```text
signatures/signatures.yaml
```

Each signature contains:

- MD5 hash.
- SHA-256 hash.
- Threat name.
- Category.
- Severity.

Example:

```yaml
name: EICAR-Test-File
category: test
severity: info
```

After editing signatures, run:

```powershell
cd signatures
python generate.py
```

This generates JSON bundles for both the backend and Android app.

### Step 2: Backend Starts

The backend starts on port `8123`:

```powershell
cd backend
uvicorn main:app --reload --port 8123
```

When the backend starts:

1. SQLite database is initialized.
2. Signature bundle is loaded.
3. API endpoints become available.
4. Dashboard becomes available at:

```text
http://127.0.0.1:8123/dashboard
```

### Step 3: Android App Loads Signatures

When the Android app opens, it loads bundled signatures from:

```text
android-app/app/src/main/assets/signatures.json
```

If the user taps sync, the app calls:

```text
GET /signatures
```

The backend returns the latest signature bundle.

### Step 4: User Selects Folder

The user chooses a folder through Android Storage Access Framework.

This avoids broad storage permissions and keeps the prototype safer.

Example folder:

```text
Downloads
```

### Step 5: Scanner Reads Files

The scanner reads files in the selected folder.

For each file:

1. Open file stream.
2. Calculate MD5.
3. Calculate SHA-256.
4. Return file name and hashes to the matcher.

### Step 6: Signature Matching

The matcher compares file hashes against known signatures.

Matching priority:

1. SHA-256.
2. MD5.

If no hash matches, the file is treated as clean for this prototype.

If a hash matches, a `ScanMatch` is created.

### Step 7: Quarantine

When a threat is detected:

1. The file is copied into app-private storage.
2. The quarantine copy is encrypted.
3. The original file is deleted only if the copy succeeds.
4. The user gets a notification.

Possible outcomes:

```text
quarantined = copied and original deleted
flagged     = detected but not fully quarantined
ignored     = explicitly ignored
```

### Step 8: Telemetry Report

After detection, the Android app reports metadata to the backend.

Telemetry includes:

- Device ID.
- MD5.
- SHA-256.
- File name.
- Matched hash type.
- Signature name.
- Category.
- Severity.
- Verdict.

Telemetry does not include:

- File contents.
- Full file upload.
- Malware samples.

### Step 9: Backend Stores Detection

The backend validates the telemetry request and stores it in SQLite.

The detection can then be viewed through:

```text
GET /telemetry
GET /dashboard
```

### Step 10: Dashboard Shows Result

The dashboard shows the detection to the tester or mentor.

This proves the full flow:

```text
Android app
-> detects threat
-> quarantines file
-> reports telemetry
-> backend stores result
-> dashboard displays detection
```

## 6. Clean Architecture Explanation

The project follows Clean Architecture with Ports and Adapters.

The important idea:

```text
Business logic should not depend directly on Android, FastAPI, SQLite, or Retrofit.
```

Instead:

- Domain models describe the core antivirus concepts.
- Use cases describe what the app does.
- Ports describe what external services must provide.
- Adapters implement those ports using Android, Retrofit, SQLite, or FastAPI.

## 7. Android Architecture

```text
ui/
  MainActivity
  Handles buttons, folder picker, and screen updates.

domain/model/
  Signature
  SignatureBundle
  ScannedFile
  ScanMatch
  QuarantineResult

domain/ports/
  FileScanner
  SignatureRepository
  QuarantineRepository
  TelemetryReporter

domain/usecase/
  ScanFolderUseCase
  HandleThreatUseCase
  SyncSignaturesUseCase

data/network/
  Retrofit API client and DTOs.

data/repository/
  Signature cache and backend telemetry reporter.

platform/
  Android-specific scanner, quarantine, and notification code.
```

Android dependency direction:

```text
UI -> Use Cases -> Domain Ports <- Data and Platform Adapters
```

This keeps the scanner logic easier to test and prevents Android APIs from leaking into the core
domain model.

## 8. Backend Architecture

```text
main.py
  ASGI entry point.

app/domain/
  Pure models such as Signature and Detection.

app/application/
  Services and repository interfaces.

app/infrastructure/
  SQLite implementation.

app/presentation/
  FastAPI routes, schemas, validation, and HTTP concerns.

templates/
  HTML dashboard.
```

Backend dependency direction:

```text
Presentation/API -> Application Services -> Domain <- Infrastructure
```

This makes it easier to replace SQLite with PostgreSQL later without rewriting the API or domain
logic.

## 9. Security Model

### What We Protect

- Signature database integrity.
- User files during quarantine.
- Detection telemetry.
- Backend dashboard data.
- Device identity and privacy.

### Current Protections

- No real malware samples are included.
- EICAR is used as a safe test file.
- File contents are not uploaded.
- Quarantine happens inside app-private storage.
- Quarantine copy is encrypted.
- Backend validates telemetry fields.
- Optional API key can protect telemetry.
- Backend dashboard is intended for local/demo use.

### Main Risks

| Risk | Why It Matters | Current / Future Mitigation |
|---|---|---|
| Signature tampering | Bad signatures can hide malware or create false positives | Versioning now, signed bundles later |
| Fake telemetry | Attackers could pollute dashboard data | Validation now, auth/rate limiting later |
| Unsafe quarantine | Bad quarantine can lose files or leave threats active | Copy before delete, encrypted storage |
| Privacy leakage | File paths and metadata may expose user information | No file uploads, minimize telemetry |
| Dashboard exposure | Detection data should not be public | Keep local now, add auth before deployment |
| Backend downtime | App may not sync latest signatures | Keep bundled/cached signatures |

## 10. Demo Flow With EICAR

EICAR is a safe antivirus test string. It is not real malware.

Create the EICAR file inside the emulator:

```powershell
.\adb.exe shell "mkdir -p /sdcard/Download; printf '%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}`$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!`$H+H*' > /sdcard/Download/eicar.txt"
```

Then:

1. Start the backend.
2. Open the Android app.
3. Sync signatures.
4. Choose the Downloads folder.
5. Run scan.
6. Confirm `EICAR-Test-File` is detected.
7. Open dashboard:

```text
http://127.0.0.1:8123/dashboard
```

Expected result:

```text
1 threat found
EICAR-Test-File detected
file quarantined
detection visible in dashboard
```

## 11. What Is MVP and What Is Not

### Implemented MVP Slice

- Android scanner prototype.
- Folder-based scanning.
- MD5 and SHA-256 signature matching.
- Signature sync from backend.
- Quarantine flow.
- Telemetry pipeline.
- Dashboard.
- Architecture and threat model documentation.
- APK Static Analysis.
- Manifest Permission Analysis.
- Component / Attack Surface Analysis.
- Heuristic Risk Scoring.

### Not Fully Implemented Yet

- 10,000+ production signatures.
- Real-time system-wide file monitoring.
- PostgreSQL production backend.
- Delta signature updates.
- React/Vue admin dashboard.
- TensorFlow Lite zero-day detection.
- VPN/network protection.
- Enterprise fleet management.

### Planned Static Analysis Features

- Static String Extraction from `classes.dex` and assets.
- Static API Pattern Detection.
- Rule-Based Multi-condition Heuristic Detection.
- Package Event Monitoring.
- DEX analysis.
- YARA-like rules.
- ML-based malware classification.

## 12. Local APK Static Analysis Pipeline

AVEngine now supports local APK static analysis as a separate feature from hash-based threat
scanning.

Important behavior:

- APKs are analyzed locally on the Android device.
- APK files are not installed.
- APK files are not executed.
- APK contents are not uploaded.
- APK analysis does not create `ScanMatch`.
- APK analysis does not trigger quarantine.
- APK analysis does not send backend telemetry.

The app reads APK metadata and permissions using Android `PackageManager` after copying the APK
content URI to a temporary cache file.

The APK analysis feature includes:

- APK Static Analysis.
- Manifest Permission Analysis.
- Component / Attack Surface Analysis.
- Heuristic Risk Scoring.
- Verdict Classification.
- Scan Report Generation.

### APK Analysis Flow

```text
User selects folder
-> taps Analyze APKs
-> scanner finds .apk files
-> analyzer copies each APK to cache
-> PackageManager parses AndroidManifest metadata
-> permissions are scored
-> exported components are listed
-> local report is shown in the app
-> temp APK copy is deleted
```

### Risk Scoring

Permission-based heuristic scoring can only produce:

- `CLEAN`
- `SUSPICIOUS`
- `HIGH_RISK`

It must never produce:

- `MALICIOUS`

`MALICIOUS` is reserved only for known MD5/SHA-256 hash or signature matches.

Current scoring rules:

| Signal | Score | Reason |
|---|---:|---|
| `READ_SMS` or `SEND_SMS` | 25 | Uses SMS permissions |
| `RECEIVE_BOOT_COMPLETED` | 25 | Starts on boot |
| `SYSTEM_ALERT_WINDOW` | 20 | Uses overlay permission |
| `REQUEST_INSTALL_PACKAGES` | 20 | Can install other apps |
| `BIND_ACCESSIBILITY_SERVICE` | 35 | Uses accessibility service |
| `READ_CONTACTS` | 15 | Reads contacts |
| `READ_CALL_LOG` | 20 | Reads call logs |

Score is capped at `100`.

Verdict mapping:

```text
0-39   = CLEAN
40-79  = SUSPICIOUS
80-100 = HIGH_RISK
```

## 13. Important Android Limitation

The PDF asks for real-time monitoring of locations such as:

```text
/data/app/
Downloads
external storage
```

On modern Android, a normal user-installed app cannot fully intercept every system file write or
monitor protected app directories.

True real-time protection requires one of these deployment models:

- Signed system app.
- Device-owner enterprise deployment.
- Rooted/lab research device.
- Vendor/ROM-level privileged permissions.

For this repo, the honest MVP path is:

1. Build a strong user-space scanner.
2. Support user-approved folders.
3. Add scheduled/background scans later.
4. Document that true real-time interception requires privileged deployment.

## 14. How New Team Members Should Work

### If You Work on Android

Start with:

```text
android-app/app/src/main/java/com/avengine/antivirus/
```

Understand these first:

1. `ui/MainActivity.kt`
2. `domain/usecase/ScanFolderUseCase.kt`
3. `domain/usecase/HandleThreatUseCase.kt`
4. `platform/AndroidFileScanner.kt`
5. `platform/AndroidQuarantineRepository.kt`
6. `domain/usecase/AnalyzeApkUseCase.kt`
7. `domain/usecase/PermissionRiskScorer.kt`
8. `platform/AndroidApkAnalyzer.kt`
9. `data/repository/BackendTelemetryReporter.kt`

### If You Work on Backend

Start with:

```text
backend/main.py
backend/app/presentation/api.py
backend/app/application/services.py
backend/app/infrastructure/sqlite_repositories.py
```

Understand:

1. How `/signatures` returns signature bundles.
2. How `/telemetry` receives detection reports.
3. How SQLite stores detections.
4. How `/dashboard` renders telemetry.

### If You Work on Signatures

Start with:

```text
signatures/signatures.yaml
signatures/generate.py
```

Workflow:

1. Edit YAML.
2. Increase bundle version.
3. Run generator.
4. Verify both JSON outputs changed.
5. Test Android sync.

## 15. Recommended Next Features

The next feature track after local APK metadata and permission scoring is:

```text
Deeper APK Static Analysis + Rule-Based Risk Detection
```

Why:

Hash matching detects known malicious files. APK static analysis adds local inspection of unknown
APK files without installing, executing, or uploading them.

Example suspicious signals:

- `READ_SMS`
- `SEND_SMS`
- `SYSTEM_ALERT_WINDOW`
- `REQUEST_INSTALL_PACKAGES`
- `RECEIVE_BOOT_COMPLETED`

Example output:

```json
{
  "verdict": "suspicious",
  "risk_score": 70,
  "reasons": [
    "Uses SMS permissions",
    "Starts on boot",
    "Uses overlay permission"
  ]
}
```

Next improvements should be static string extraction, API pattern detection, and multi-condition
heuristic rules.

## 16. One-Sentence Project Summary

Android Antivirus Engine is a clean-architecture Android and FastAPI prototype that scans selected
Android folders, matches files against MD5/SHA-256 threat signatures, quarantines detections,
reports privacy-safe telemetry, and displays results in a backend dashboard.
