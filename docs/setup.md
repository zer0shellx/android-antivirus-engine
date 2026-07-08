# Setup — Prototype

## 1. Regenerate signatures (only needed after editing `signatures/signatures.yaml`)

```
cd signatures
python -m venv .venv          # first time only
.venv/Scripts/activate         # Windows; use `source .venv/bin/activate` on macOS/Linux
pip install pyyaml
python generate.py
```

This writes `backend/signatures.json` and `android-app/app/src/main/assets/signatures.json`.
Both are already generated and checked in, so this step is optional unless you change signatures.

## 2. Run the backend

```
cd backend
python -m venv .venv
.venv/Scripts/activate          # Windows; use `source .venv/bin/activate` on macOS/Linux
pip install -r requirements.txt
uvicorn main:app --reload --port 8123
```

Verify it's up:
- `http://127.0.0.1:8123/signatures` — should return the seeded signature bundle
- `http://127.0.0.1:8123/dashboard` — should render an empty detections table

## 3. Run the Android app

The app is a standard Gradle/Android Studio project with no wrapper jar checked in yet (binary
files aren't practical to hand-author). To open it:

1. Open the `android-app/` folder in Android Studio ("Open" → select the folder).
2. Android Studio will offer to configure Gradle — accept, or if it doesn't prompt, run
   `gradle wrapper --gradle-version 8.7` once from a terminal with Gradle installed to generate
   `gradlew` / `gradlew.bat`.
3. Let Gradle sync (downloads AGP, Kotlin, and the AndroidX/Retrofit dependencies listed in
   `app/build.gradle.kts`).
4. Run on an emulator (API 26+) or a physical device.

> **Note:** this environment has no Android SDK/emulator installed, so the app scaffold has been
> written carefully but **not compiled or run** here. Please build it in Android Studio and flag
> any compile errors — happy to fix them once you have output.

## 4. Trigger a detection end-to-end

1. On the emulator, use the Files app (or `adb push`) to place a file containing the EICAR test
   string into a folder, e.g. `Download/eicar.txt`:
   ```
   X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*
   ```
   (No trailing newline — that changes the hash.)
2. Open the AVEngine app → **Choose folder to scan** → pick the `Download` folder.
3. Tap **Scan for threats**. You should see a "THREAT: EICAR-Test-File ... quarantined=true" log
   line and a notification.
4. Reload `http://127.0.0.1:8123/dashboard` on your host machine — the detection should appear.

The app talks to the backend at `http://10.0.2.2:8123/` — that's the special alias the Android
emulator uses to reach `localhost` on the host machine. Running on a physical device instead?
Change `BASE_URL` in `android-app/app/src/main/java/com/avengine/antivirus/network/ApiClient.kt`
to your machine's LAN IP.
