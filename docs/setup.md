# Setup

## 1. Regenerate signatures (only after editing `signatures/signatures.yaml`)

```
cd signatures
python -m venv .venv           # first time only
.venv/Scripts/activate          # Windows; `source .venv/bin/activate` on macOS/Linux
pip install pyyaml
python generate.py
```

This writes `backend/signatures.json` and `android-app/app/src/main/assets/signatures.json`.
Both are checked in, so this step is optional unless you change signatures.

To grow the database with real malware hashes from MalwareBazaar:

```
pip install requests pyyaml
python import_bazaar.py --limit 2000     # merges into signatures.yaml, bumps version
python generate.py                        # regenerate both JSON bundles
```

## 2. Generate the bundle-signing keypair

Required once per clone. The backend signs every signature bundle and the app
refuses any bundle it cannot verify, so **sync fails until this is run**:

```
python signatures/keygen.py
```

This writes `backend/signing_key.pem` (private, gitignored — never commit it) and
`android-app/app/src/main/assets/signing_key.pub` (public, ships in the APK).
Rebuild the app after generating, so it picks up the matching public key.

Rotating the key with `--force` invalidates every already-installed APK: each
device carries the old public key and will reject bundles signed by the new one
until it is updated. Only rotate if the private key leaks.

## 3. Run the backend

```
cd backend
python -m venv .venv
.venv/Scripts/activate           # Windows; `source .venv/bin/activate` on macOS/Linux
pip install -r requirements.txt
uvicorn main:app --reload --host 0.0.0.0 --port 8000
```

Verify:
- `http://127.0.0.1:8000/signatures` — returns the signature bundle, with the
  detached signature in the `X-Signature` response header
- `http://127.0.0.1:8000/dashboard` — renders the (initially empty) detections table

`--host 0.0.0.0` lets a physical phone on the same network reach it.

If the backend logs `no signing key at ...`, step 2 was skipped: it will serve
unsigned bundles and the app will report "Sync blocked".

## 4. Build & run the Android app

A Gradle wrapper is checked in. From `android-app/`:

```
# Set JAVA_HOME to a JDK 17+ install, then:
./gradlew assembleDebug          # or gradlew.bat on Windows
./gradlew testDebugUnitTest      # run the engine unit tests
```

Install the APK (`app/build/outputs/apk/debug/app-debug.apk`) on a device/emulator
(API 24+), or open `android-app/` in Android Studio and Run.

## 5. Point the app at your backend

- **Emulator:** the default `http://10.0.2.2:8000` already maps to your host's localhost.
- **Physical device:** open the app → **Settings** (shield icon, top-right of the
  dashboard) → set **Backend URL** to `http://<your-PC-LAN-IP>:8000` → Save.

Tap the **Signature database** card on the dashboard to sync definitions from the
backend (`GET /signatures`). The badge flips from BUNDLED to SYNCED.

## 6. Trigger a detection end-to-end

1. Create a file containing exactly the EICAR test string (no trailing newline —
   it changes the hash):
   ```
   X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*
   ```
   Push it to the device, e.g. `adb push eicar.txt /sdcard/Download/eicar.txt`.
2. In the app: **Scan → APK scanner → Choose a file to scan → pick eicar.txt**.
   It hashes to the EICAR SHA-256 and shows **EICAR-Test-File (test / info)**.
3. Tap **Quarantine this file** to encrypt it into the vault (Settings → Quarantine).
4. Reload `http://<backend>/dashboard` — the detection appears with your device ID.

The **Storage scanner** (Scan → Storage scanner) does the same across an entire
picked folder; the **full-device scan** (Scan → Start scan) hashes every installed
app; **real-time protection** (Protection tab) hashes each newly installed app.
