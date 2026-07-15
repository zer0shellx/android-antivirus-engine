# Demo Results

## End-to-End EICAR Detection Test

The Android antivirus prototype was successfully tested end-to-end on an Android emulator.

## Test Flow

1. The backend was started (`uvicorn main:app --reload --port 8000`).
2. The Android app synced signatures from the backend.
3. The EICAR test file was created inside the emulator Downloads folder.
4. The app scanned the file.
5. The scanner calculated MD5 + SHA-256 hashes.
6. The signature matcher detected `EICAR-Test-File`.
7. The detected file was quarantined (encrypted into the vault).
8. The detection was reported to the backend and appeared on the dashboard.

> **Which screen does what.** Quarantine is offered by the **APK scanner** screen (pick a single
> file → "Quarantine this file"). The **Storage scanner** walks a folder and reports matches, but
> has no quarantine action — so a folder scan cannot end in quarantine. An earlier version of this
> document described the flow that way; use the APK scanner to reproduce step 7.

## Result

The end-to-end detection flow is working:

```text
Android app
-> signature sync (verified: ECDSA P-256 over the served bytes)
-> file scan
-> hash matching
-> threat detection
-> quarantine (AES-GCM, Android Keystore)
-> telemetry report
-> backend dashboard
```

## Evidence Statement

The Android antivirus prototype synced signatures from the backend, hashed the EICAR test file,
detected it by hash-based signature matching, encrypted it into the quarantine vault, and reported
the detection to the backend dashboard.

Two honest caveats:

- Quarantining a file picked via `GetContent` vaults an **encrypted copy**; the platform grants no
  delete permission for that URI, so the original stays on the device and the app says so
  ("original file still on device"). Files reached through a granted SAF tree can be deleted.
- This documents a **functional** demo. No performance, battery, or memory figures were captured —
  see `benchmarking.md`, whose results table is still empty.

## Notes

- EICAR is a safe antivirus test string, not real malware.
- No real malware samples are included in this repository.
- Windows Defender may block creating EICAR on the host machine. In that case, create the file
  directly inside the emulator using `adb shell`.

Example emulator command:

```powershell
.\adb.exe shell "mkdir -p /sdcard/Download; printf '%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}`$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!`$H+H*' > /sdcard/Download/eicar.txt"
```

Verify the file:

```powershell
.\adb.exe shell "ls -l /sdcard/Download/eicar.txt"
.\adb.exe shell "wc -c /sdcard/Download/eicar.txt"
```

The file size should be close to `68` bytes when no trailing newline is added.
