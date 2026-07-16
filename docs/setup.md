# Setup — the short path

Get AVEngine running on a laptop in about ten minutes.

For anything beyond that — configuration, update policies, key rotation, hardening, deploying to a
server — see **[deployment.md](deployment.md)**, which is the full operations manual (deliverable D8).
This page is deliberately thin so the two cannot drift apart.

---

## 1. Generate the signing keypair

**Do this first.** The app rejects any signature bundle it cannot verify, so nothing syncs until a
keypair exists.

```
python -m pip install cryptography pyyaml
python signatures/keygen.py
```

Writes `backend/signing_key.pem` (private, gitignored — never commit it) and
`android-app/app/src/main/assets/signing_key.pub` (public, compiled into the APK).

## 2. Run the backend

```
cd backend
python -m venv .venv
.venv/Scripts/activate           # Windows; `source .venv/bin/activate` on macOS/Linux
pip install -r requirements.txt
uvicorn main:app --reload --host 0.0.0.0 --port 8000
```

Check it:

- `http://127.0.0.1:8000/health` — `{"status":"ok"}`
- `http://127.0.0.1:8000/signatures` — the bundle; the detached signature is in the `X-Signature`
  response header. **No header means step 1 was skipped** and every device will reject it.
- `http://127.0.0.1:8000/signatures?since=3` — the delta for a device already on v3. ~59 bytes, not 2.5 MB.
- `http://127.0.0.1:8000/dashboard` — the (initially empty) detections table

## 3. Build & run the app

```
cd android-app
./gradlew assembleDebug          # or gradlew.bat on Windows
./gradlew testDebugUnitTest      # 55 unit tests
```

Install `app/build/outputs/apk/debug/app-debug.apk` on a device or emulator (API 28–34), or open
`android-app/` in Android Studio and Run.

**Build after step 1**, not before — the public key is compiled in from `assets/`.

## 4. Point the app at the backend

- **Emulator:** nothing to do. The default `http://10.0.2.2:8000` already reaches your host.
- **Physical device:** cleartext HTTP is blocked to anything but loopback, so plain `http://<LAN-IP>`
  will not work. Use TLS, or tunnel to loopback:
  ```
  adb reverse tcp:8000 tcp:8000     # then set Backend URL to http://localhost:8000
  ```
  Details in [deployment.md §3.6](deployment.md#36-point-devices-at-the-backend).

Tap the **Signature database** card on the dashboard to sync. The badge flips BUNDLED → SYNCED.

## 5. Trigger a real detection

EICAR is the industry-standard antivirus **test string** — safe, not malware, and recognised by every
real engine for exactly this purpose.

```
printf '%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > eicar.txt
adb push eicar.txt /sdcard/Download/eicar.txt
```

No trailing newline — it changes the hash. Windows Defender may block creating the file on your PC;
create it inside the emulator with `adb shell` instead.

In the app: **Scan → APK scanner → Choose a file to scan → eicar.txt**. It reports
**EICAR-Test-File (test / info)**. Tap **Quarantine this file**, then reload `/dashboard` — the
detection appears with your device ID.

Use the **APK scanner**, not the Storage scanner: the storage scan reports matches but has no
quarantine action.

---

## Regenerating the databases

Only needed after editing the sources. Both bundles are checked in.

```
python signatures/import_bazaar.py          # optional: refresh ~13k hashes from MalwareBazaar
python signatures/generate.py               # signatures  -> backend/ + assets/
python signatures/generate_heuristics.py    # heuristic rules -> backend/ + assets/
```

**Bump `version` in the YAML after any change.** Nothing picks up a changed database under an old
version, and nothing warns you. See [deployment.md §5](deployment.md#5-update-policies).
