![Android Antivirus Engine banner](docs/assets/readme-banner.png)

# Android Antivirus Engine

Android Antivirus Engine is a Kotlin + FastAPI prototype for an Android threat detection and
response platform. It implements a practical MVP slice of an antivirus system: on-demand scanning,
local/cloud signatures, encrypted quarantine, privacy-first telemetry, and a backend dashboard.

This project is based on **Project 4: Android Antivirus Engine - Real-Time Threat Detection &
Response Platform** from the internship project brief.

## Features

- Clean Architecture on both Android and backend.
- Recursive Android folder scanning through the Storage Access Framework.
- MD5 and SHA-256 hashing in one pass per file.
- Signature matching against a bundled and cloud-synced threat database.
- Safe EICAR test-file detection support.
- Encrypted quarantine using AES-GCM and Android Keystore.
- Detection telemetry with hashes and metadata only, never file contents.
- FastAPI backend for signatures, telemetry, device status, and dashboard.
- SQLite local storage for prototype use.
- YAML signature source of truth with JSON bundle generation.

## Repository Structure

```text
android-app/   Android Kotlin app
backend/       FastAPI backend, SQLite storage, HTML dashboard
docs/          Architecture, setup, and MVP status notes
signatures/    YAML signatures and bundle generator
```

## Architecture

The project uses **Clean Architecture with Ports and Adapters**.

Android:

```text
ui -> domain/usecase -> domain/ports <- data/platform adapters
```

Backend:

```text
presentation/API -> application services -> domain <- infrastructure
```

See [docs/clean-architecture.md](docs/clean-architecture.md) for the full architecture notes.

Related docs:

- [Understanding the Flow of the Project](docs/understanding-the-flow-of-the-project.md)
- [Architecture & Threat Model](docs/architecture-and-threat-model.md)
- [Demo Results](docs/demo-results.md)
- [MVP Status](docs/mvp-status.md)

## Backend Setup

From the repository root:

```powershell
cd backend
python -m venv .venv
.venv/Scripts/activate
pip install -r requirements.txt
uvicorn main:app --reload --port 8123
```

Useful endpoints:

- `http://127.0.0.1:8123/health`
- `http://127.0.0.1:8123/signatures`
- `http://127.0.0.1:8123/telemetry`
- `http://127.0.0.1:8123/devices`
- `http://127.0.0.1:8123/dashboard`

Optional telemetry API key:

```powershell
$env:AVENGINE_API_KEY="change-me"
uvicorn main:app --reload --port 8123
```

When set, Android clients must send the same value in the `X-API-Key` header.

## Android Setup

Open this folder in Android Studio:

```text
android-app/
```

The emulator can reach the backend through:

```text
http://10.0.2.2:8123/
```

For a physical Android device, change the backend base URL in:

```text
android-app/app/src/main/java/com/avengine/antivirus/data/network/ApiClient.kt
```

Use your laptop LAN IP, for example:

```kotlin
private const val BASE_URL = "http://192.168.1.20:8123/"
```

Then run the backend with:

```powershell
uvicorn main:app --host 0.0.0.0 --port 8123
```

## Signature Bundles

Edit signatures in:

```text
signatures/signatures.yaml
```

Regenerate backend and Android bundles:

```powershell
cd signatures
python generate.py
```

This writes:

- `backend/signatures.json`
- `android-app/app/src/main/assets/signatures.json`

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

- On-demand recursive scan.
- MD5 and SHA-256 matching.
- Cloud signature sync.
- Encrypted quarantine.
- Telemetry and device status dashboard.
- Clean Architecture foundation.

Still prototype-level:

- The signature database is intentionally small.
- Backend storage is SQLite, not PostgreSQL.
- Signature sync is full-bundle refresh, not delta updates.
- Dashboard is server-rendered HTML, not a full React/Vue admin UI.
- Android build still needs Gradle/Android Studio to compile.

Important limitation:

True real-time monitoring of `/data/app/`, system app installs, and protected file-system writes
requires system-level privileges, device-owner deployment, rooted lab access, or vendor/ROM support.
A normal user-installed Android app cannot fully intercept those areas on modern Android.

See [docs/mvp-status.md](docs/mvp-status.md) for the detailed MVP mapping.

## Security Notes

- No real malware samples are included.
- Telemetry sends hashes and metadata only, not file contents.
- Quarantine files are encrypted locally with AES-GCM.
- The backend is suitable for local/demo use unless hardened further.
- Do not expose the prototype backend publicly without authentication, HTTPS, rate limiting, and a
  production database.

## Verification

Backend tests:

```powershell
cd backend
.venv/Scripts/python.exe -m unittest discover -s tests
```

Known local limitation: this repository currently does not include a Gradle wrapper, and this
environment did not have Gradle/Android SDK installed, so Android compilation must be verified in
Android Studio or a machine with Android build tools.
