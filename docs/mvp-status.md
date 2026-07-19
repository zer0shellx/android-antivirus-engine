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
- On-demand full-device scan: routes every installed APK through `ScanOrchestrator` for hash,
  manifest, adaptive deep analysis, explainable verdict fusion, and cached unchanged results.
- APK file scanner: pick any file, hash it, parse APK metadata, match it
  (an EICAR test file detects end-to-end) (`ApkScanner`, APK screen).
- Storage scanner: walk a user-granted folder tree (SAF) hashing every
  APK/DEX/JAR/archive and matching each (`StorageScanner`, Storage screen).
- Real-time protection: a foreground service registers `PACKAGE_ADDED` and
  `PACKAGE_REPLACED`. The receiver schedules `PackageScanJobService`, which
  forces a deep static pass, persists de-duplicated evidence, notifies on
  suspicious/high-risk/malicious verdicts, and reports explainable telemetry.
- Deep static engine: DEX string extraction, entropy measurement, native-library inventory,
  YAML-generated multi-condition rules, verdict fusion, and a SHA/rule-version result cache.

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
- **Incremental delta sync**: `GET /signatures?since=N` returns only what
  changed — added/relabelled signatures plus tombstones for removals. The
  backend tracks `first_seen_version` per row and keeps a `removed_signatures`
  table, and falls back to a full bundle when a delta cannot be computed
  (unknown version), since under-sending would leave a device silently missing
  signatures. An unchanged sync costs **59 bytes** instead of 2.5 MB. Deltas are
  signed exactly like full bundles.
- **Daily schedule**: `SignatureSyncJob` (platform `JobScheduler`, no extra
  dependency) runs every 24h on an unmetered network, persists across reboot,
  and retries when the backend is unreachable.
- **HTTPS enforced** via `res/xml/network_security_config.xml`. Release builds
  refuse cleartext outright; the debug variant permits it only to loopback
  (`10.0.2.2`, `localhost`, `127.0.0.1`) so the emulator can reach a dev
  backend. `usesCleartextTraffic="true"` is gone.
- Detection telemetry to the backend (`POST /telemetry`) distinguishes signature from heuristic
  findings and includes the score and reasons. Privacy-first: hashes and metadata only.
- Server-rendered admin dashboard for device status and detection logs.

### Config & quality
- Settings screen: backend URL (needed for physical devices), risk threshold,
  device ID, quarantine vault, sync status.
- 58 JUnit unit tests cover hashing, signatures, risk scoring, links, bundle verification, DEX
  parsing, rule fusion, verdicts, and result policy. 20 backend tests pass.
- `signatures/import_bazaar.py` imported 13,325 real malware hashes from
  MalwareBazaar, taking the database past the PDF's 10,000+ target.

## Still prototype-level / demo-scale

- The database ships **13,329 signatures** — 4 curated (EICAR + `dummy-*` demo entries) plus
  13,325 real MalwareBazaar Android hashes. This meets the PDF's 10,000+ MVP target. Note the
  imported **category/severity labels are inferred**, not authoritative: `import_bazaar.py`
  defaults to `trojan`/`high` when it cannot read a family from the feed, and ~48% of rows are
  unnamed. The hash match is exact; the label is a guess.
- Backend uses SQLite for local demo use; D3 specifies PostgreSQL/MongoDB.
- No NDK component (D2 specifies "Kotlin/Java + NDK").
- D7's benchmarking report has a documented method (`docs/benchmarking.md`) but **no measurements**.
  The PDF's targets — sub-2% battery drain, sub-100MB idle memory — are unverified. Filling in the
  results table needs a physical device.
- SDK range matches the PDF's API 28–34: `compileSdk 34` / `minSdk 28` / `targetSdk 34`. This drops
  Android 7 and 8 support — a deliberate cost, since the brief names the range.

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

- **D7 measurements** — the method is written, the numbers are not. Memory, CPU and scan
  throughput can be captured on an emulator; **battery cannot** (emulator battery stats are
  synthetic) and needs a physical device.

Deliverable-format gaps: PostgreSQL (D3), NDK component (D2).

D6 (Admin Dashboard) is complete: `dashboard/` is a React 19 + TypeScript console reading the
backend's REST API — devices, detection log, severity/category breakdown, search, filters and
auto-refresh. The server-rendered `/dashboard` page remains as a dependency-free fallback.

D8 (Operational Deployment Guide) is complete: `docs/deployment.md` covers installation,
configuration, update policies, key rotation, verification and hardening.

Stretch goals (all unstarted, as expected):

- Dynamic runtime behavior monitoring; on-device ML (TFLite) zero-day model.
- VPN-based network protection; multi-tenant fleet management; anti-tamper self-protection; XDR
  feed integration; AV-TEST certification readiness.

Known accuracy issue: the risk engine awards +25 for "Accessibility service abuse" when an app
merely *declares* the service in its manifest; it never reads
`Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES` to see whether the user enabled it. High-risk
counts are therefore probably overstated.
