# Project 4 MVP Status

This repository implements a working MVP of Project 4, "Android Antivirus Engine -
Real-Time Threat Detection & Response Platform." The Android app is the
`com.sentinel.antivirus` package; the cloud backend is `backend/` (FastAPI).

## Implemented (real, not simulated)

### Detection engine
- Real installed-app enumeration via `PackageManager` (`AppCatalog`): permissions,
  services, installer source, and APK metadata mapped into the analysis model.
- Behavior-based risk scoring over real app data (`RiskEngine`) with a
  configurable high-risk threshold.
- MD5 + SHA-256 hashing in a single pass (`Hashing`).
- Local signature database (`SignatureDb`) loaded from bundled
  `assets/signatures.json`, matching by SHA-256 then MD5.
- On-demand full-device scan: hashes every installed APK and matches it against
  the database, updating the whole UI (`DeviceScanner`, Scan screen).
- APK file scanner: pick any file, hash it, parse APK metadata, match it
  (an EICAR test file detects end-to-end) (`ApkScanner`, APK screen).
- Storage scanner: walk a user-granted folder tree (SAF) hashing every
  APK/DEX/JAR/archive and matching each (`StorageScanner`, Storage screen).
- Real-time protection: a foreground service registers a `PACKAGE_ADDED`
  receiver that hashes each newly installed app, notifies on a match, and
  records the event (`ProtectionService`, `PackageInstallReceiver`,
  `ProtectionLog`, Protection screen).

### Response
- Encrypted quarantine vault using AES-GCM with an Android Keystore key
  (`Quarantine`); Quarantine screen lists and deletes isolated items.
- Remediation actions on flagged apps: uninstall (system uninstaller), ignore
  (local allowlist); quarantine on scanned files.

### Cloud
- Signature sync from the backend (`GET /signatures`); newer bundles persist to
  `filesDir` and outrank the bundled asset. Tap the dashboard DB card to sync.
- Detection telemetry to the backend (`POST /telemetry`) with the exact
  `DetectionIn` schema, a stable anonymous device UUID, and real verdicts
  (quarantined / flagged). Privacy-first: hashes and metadata only.
- Server-rendered admin dashboard for device status and detection logs.

### Config & quality
- Settings screen: backend URL (needed for physical devices), risk threshold,
  device ID, quarantine vault, sync status.
- JUnit unit tests for `Hashing`, `SignatureDb`, `RiskEngine`, and `LinkScanner`.
- `signatures/import_bazaar.py` imports real malware hashes from MalwareBazaar
  to grow the database toward the PDF's 10,000+ target.

## Still prototype-level / demo-scale

- The bundled database ships 4 safe TEST signatures (EICAR + demo entries). Run
  `import_bazaar.py` then `generate.py` to grow it with real hashes.
- Backend uses SQLite for local demo use; a production MVP should use PostgreSQL.
- Signature sync is a full-bundle refresh, not incremental deltas.
- Signature bundles are unsigned; production must sign server-side and verify
  on device before applying (a MITM could otherwise push fake definitions).
- Backend traffic is plain HTTP (`usesCleartextTraffic`); production must pin
  HTTPS via a network security config.
- Dashboard is server-rendered HTML rather than a React/Vue SPA.

## Requires system-level Android deployment

The PDF asks for real-time monitoring of `/data/app/`, Downloads, external
storage, and file-system writes via inotify/fanotify. A normal user-installed
app cannot fully intercept those on modern Android because of scoped storage,
process isolation, and permission limits. What this MVP does within those
limits, honestly:

- Real-time **install** monitoring via `PACKAGE_ADDED` (no root needed).
- On-demand scanning of installed APKs and user-granted folders (SAF).
- Encrypted quarantine of scanned files in app-private storage.

True filesystem interception would require a signed system/privileged app, a
device-owner/enterprise build, a rooted lab build, or an NDK daemon with
vendor-granted permissions.

## Remaining / stretch

- Behavioral heuristics beyond permissions; on-device ML (TFLite) zero-day model.
- VPN-based network protection; multi-tenant fleet management; anti-tamper
  self-protection; XDR feed integration; AV-TEST certification readiness.
- PostgreSQL backend, signed delta signature updates, React/Vue dashboard.
