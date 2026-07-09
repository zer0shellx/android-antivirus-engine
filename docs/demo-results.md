# Demo Results

## End-to-End EICAR Detection Test

The Android antivirus prototype was successfully tested end-to-end on an Android emulator.

## Test Flow

1. The backend was started on port `8123`.
2. The Android app synced signatures from the backend.
3. The EICAR test file was created inside the emulator Downloads folder.
4. The app scanned the selected Downloads folder.
5. The scanner calculated file hashes.
6. The signature matcher detected `EICAR-Test-File`.
7. The detected file was quarantined.
8. The scan completed with one threat found.

## Result

The end-to-end detection flow is working successfully:

```text
Android app
-> signature sync
-> folder scan
-> hash matching
-> threat detection
-> quarantine
-> telemetry report
-> backend dashboard
```

## Evidence Statement

The Android antivirus prototype successfully synced signatures from the backend, scanned the
Downloads folder, detected the EICAR test file using hash-based signature matching, quarantined
the file, and completed the scan with one detected threat.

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
