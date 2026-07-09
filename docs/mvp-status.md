# Project 4 MVP Status

This repository implements a practical MVP slice of Project 4, "Android Antivirus Engine -
Real-Time Threat Detection & Response Platform."

## Implemented

- Clean Architecture on backend and Android.
- On-demand scan from a user-selected Android folder.
- Recursive folder scanning through Android Storage Access Framework.
- MD5 and SHA-256 hashing in one pass per file.
- Local bundled signature database generated from YAML.
- Cloud signature sync through `GET /signatures`.
- Detection telemetry through `POST /telemetry`.
- Device status endpoint through `GET /devices`.
- Server-rendered admin dashboard for device status and detection logs.
- Encrypted quarantine files using AES-GCM and Android Keystore.
- Quarantine result tracking: copied, deleted, quarantined, or flagged.
- Privacy-first telemetry: hash and metadata only, no file content upload.

## Still Prototype-Level

- Signature count is intentionally small and safe. The PDF calls for 10,000+ signatures.
- The backend uses SQLite for local demo use. A production MVP should use PostgreSQL.
- Signature sync is full-bundle refresh. The PDF calls for incremental delta updates.
- Dashboard is server-rendered HTML. The PDF calls for a richer React/Vue dashboard.
- Android build has not been compiled in this environment because Gradle/Android SDK are missing.

## Requires System-Level Android Deployment

The PDF asks for real-time monitoring of `/data/app/`, Downloads, external storage, and file
system writes using inotify/fanotify. A normal user-installed Android app cannot fully monitor
or intercept those locations on modern Android because of scoped storage, process isolation, and
platform permission limits.

To implement that part honestly, the app must be one of:

- A signed system/privileged app installed in the system image.
- A device-owner/enterprise-managed app with policy control.
- A rooted/lab build for research-only file monitoring.
- An app with an NDK daemon plus granted privileged permissions from the ROM/device vendor.

For this repo, the honest MVP path is:

1. Build a strong user-space scanner and encrypted quarantine.
2. Add scheduled/background scans for user-approved folders.
3. Document system-level requirements for true real-time interception.
4. Keep all malware testing limited to safe test signatures such as EICAR.

## Next MVP Milestones

1. Add PostgreSQL-backed backend storage.
2. Add signed signature bundles and Android verification before applying updates.
3. Add delta signature update endpoint.
4. Add Android foreground service for scheduled scanning of approved folders.
5. Add benchmark scripts for scan speed, memory, and battery impact.
6. Add unit tests for Android domain use cases.
