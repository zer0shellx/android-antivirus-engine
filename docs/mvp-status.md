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
- **Signed bundles**: the backend signs the exact bytes it serves with an ECDSA
  P-256 key (`signatures/keygen.py`) and returns a detached signature in the
  `X-Signature` header; the app verifies it against a public key compiled into
  the APK before trusting a bundle, and fails closed (`BundleVerifier`). A
  rejected bundle reports "Sync blocked", distinct from "unreachable", so
  tampering is never mistaken for a network problem.
- Detection telemetry to the backend (`POST /telemetry`) with the exact
  `DetectionIn` schema, a stable anonymous device UUID, and real verdicts
  (quarantined / flagged). Privacy-first: hashes and metadata only.
- Server-rendered admin dashboard for device status and detection logs.

### Config & quality
- Settings screen: backend URL (needed for physical devices), risk threshold,
  device ID, quarantine vault, sync status.
- 24 JUnit unit tests: `Hashing`, `SignatureDb`, `RiskEngine`, `LinkScanner`,
  and `BundleVerifier` (which pins the Python↔Java signature format by
  verifying a real backend-produced signature). 9 backend tests.
- `signatures/import_bazaar.py` imported 13,325 real malware hashes from
  MalwareBazaar, taking the database past the PDF's 10,000+ target.

## Still prototype-level / demo-scale

- The database ships **13,329 signatures** — 4 curated (EICAR + `dummy-*` demo entries) plus
  13,325 real MalwareBazaar Android hashes. This meets the PDF's 10,000+ MVP target. Note the
  imported **category/severity labels are inferred**, not authoritative: `import_bazaar.py`
  defaults to `trojan`/`high` when it cannot read a family from the feed, and ~48% of rows are
  unnamed. The hash match is exact; the label is a guess.
- Backend uses SQLite for local demo use; D3 specifies PostgreSQL/MongoDB.
- Signature sync is a full-bundle refresh (~2.5 MB) on a **manual tap**. The PDF asks for a
  **daily incremental** update — neither the delta nor the schedule exists (no WorkManager or
  AlarmManager anywhere in the app). This is MVP scope in the brief, not a stretch goal.
- Backend traffic is plain HTTP (`usesCleartextTraffic`); production must pin HTTPS via a network
  security config. Bundle signing closes forgery, but not eavesdropping, and not an attacker
  silently withholding updates so the device keeps stale definitions.
- Dashboard is server-rendered HTML rather than a React/Vue SPA (D6).
- No NDK component (D2 specifies "Kotlin/Java + NDK").
- D7's benchmarking report has a documented method (`docs/benchmarking.md`) but **no measurements**.
  The PDF's targets — sub-2% battery drain, sub-100MB idle memory — are unverified. Filling in the
  results table needs a physical device.
- SDK range is `minSdk 24` / `targetSdk 35`; the PDF states API 28–34.

## Requires system-level Android deployment

The PDF asks for real-time monitoring of `/data/app/`, Downloads, external storage, and
file-system writes via inotify/fanotify, "with immediate interception".

This is a **deployment-tier decision, not an Android impossibility** — and the brief says so
itself. Its Description specifies "a signed system-level application with a lightweight scanning
daemon, a real-time file system monitor". That tier is exactly where filesystem interception
becomes reachable. What is out of reach is obtaining it: a signed system-level app needs platform
signing keys from the device vendor, a device-owner/enterprise deployment, a rooted lab build, or
vendor/ROM cooperation. None were available for this project, so it was scoped to a normal
user-installed APK.

Within that scope, honestly:

- **Post-install** detection via `PACKAGE_ADDED` (no root needed). This fires *after* the install
  completes, so it detects but never prevents — the UI says "detected", never "blocked".
- On-demand scanning of installed APKs and user-granted folders (SAF).
- Encrypted quarantine of scanned files in app-private storage.

Also out of reach at this tier: auto-quarantining an already-installed app (another app's APK in
`/data/app/` is untouchable — remediation is an `ACTION_DELETE` intent the user confirms), and
deleting a file picked via `GetContent` (handed over read-only, so quarantine vaults an encrypted
copy and reports that the original remains).

## Remaining

Core MVP scope, still open:

- **Incremental delta sync over HTTPS**, on a daily schedule. Named twice in the PDF (Objectives
  and MVP Scope), so this is not optional.
- **D7 measurements** — the method is written, the numbers are not. Needs a physical device.

Deliverable-format gaps: PostgreSQL (D3), React/Vue dashboard (D6), NDK component (D2).

Stretch goals (all unstarted, as expected):

- Behavioral heuristics beyond permissions; on-device ML (TFLite) zero-day model.
- VPN-based network protection; multi-tenant fleet management; anti-tamper self-protection; XDR
  feed integration; AV-TEST certification readiness.

Known accuracy issue: the risk engine awards +25 for "Accessibility service abuse" when an app
merely *declares* the service in its manifest; it never reads
`Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES` to see whether the user enabled it. High-risk
counts are therefore probably overstated.
