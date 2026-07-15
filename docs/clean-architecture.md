# Clean Architecture Direction

AVEngine should be treated as two products that share a security domain:

- Android scanner: local scanning, quarantine, and telemetry reporting.
- Backend: signature distribution, detection ingestion, and operator visibility.

The goal is not "perfect security" because that does not exist. The goal is a design where
security-sensitive code is isolated, testable, reviewable, and hard to accidentally bypass.

## Backend Layers

The backend now follows this dependency direction:

```text
presentation/FastAPI
        |
application/use cases
        |
domain/models

infrastructure/SQLite implements application ports
```

Rules:

- `domain/` contains pure security/domain concepts. No FastAPI, SQLite, file paths, HTTP, or env vars.
- `application/` contains use cases and repository protocols. It coordinates behavior but does not know storage details.
- `infrastructure/` contains adapters such as SQLite, Postgres, object storage, queues, and signature bundle loading.
- `presentation/` contains FastAPI routes, Pydantic request validation, auth checks, and HTML rendering.
- `main.py` is only the ASGI entrypoint.

This makes it possible to replace SQLite, add authentication, or write tests without rewriting the API.

## Android Layers

**The Android app does not currently follow Clean Architecture.** It is organised by technical
role, with no domain layer:

```text
android-app/app/src/main/java/com/sentinel/antivirus/
├─ MainActivity.kt   screen stack, bottom nav, implements the Nav interface
├─ core/             Prefs (SharedPreferences), Ui (view DSL), LinkScanner
├─ data/             models + engine + sources + response + network, as plain
│                    Kotlin `object` singletons that call Android APIs directly
├─ service/          ProtectionService, PackageInstallReceiver, FloatingShieldService
└─ ui/               Navigator (Screen graph + Nav), RingView, screens/
```

An earlier revision of this file documented a `domain/model`, `domain/ports`, `domain/usecase`,
`data/network` (Retrofit), `data/repository`, `platform/` map. **None of those packages exist** —
they belonged to the `com.avengine.antivirus` module that commit `4abdb04` deleted. The map above
is the real one.

What that costs, concretely: `data/` singletons take a `Context` and call `PackageManager`,
`Keystore`, and `HttpURLConnection` directly, so most of the engine cannot be unit-tested without
an emulator. Only the pieces that avoid Android APIs have tests — `Hashing`, `SignatureDb`
(against the compiled-in fallback), `RiskEngine`, `LinkScanner`, and `BundleVerifier` (whose
crypto is deliberately split into a pure-JVM `Ecdsa` object so it can be tested at all).

Direction if this is ever revisited — not claims about today:

- Scanning decisions should live in use-case code, not in Activity classes or screen builders.
- Android APIs should sit behind small interfaces so scan logic is testable without an emulator.
- Quarantine should be a policy with explicit outcomes: copied, deleted, failed, skipped.
  (Partly true already: `QuarantineRecord.originalRemoved` records whether deletion succeeded.)

Note the honest framing for the README: **the backend is Clean Architecture; the Android app is
not.** Claiming both is the kind of overstatement a reviewer will check.

See `docs/mvp-status.md` for the current Project 4 MVP coverage and system-level Android gaps.

## Security Hardening Roadmap

Before this becomes anything more than a prototype:

1. Require authentication for telemetry and any future admin endpoints. — **open** (`AVENGINE_API_KEY` is opt-in; dashboard has none)
2. Serve the backend only over HTTPS outside local development. — **open** (`usesCleartextTraffic="true"`)
3. Sign signature bundles and verify signatures in the Android app before trusting updates. — **done** (ECDSA P-256, fails closed; see `signatures/keygen.py`, `BundleVerifier.kt`)
4. Add replay protection or short-lived device credentials for telemetry. — **open**
5. Validate uploaded/reported metadata strictly and keep never accepting file content by default. — **done** (Pydantic `DetectionIn`; no content field exists)
6. Store quarantine files encrypted at rest. — **done** (AES-GCM + Android Keystore)
7. Record scan/quarantine failures explicitly so the UI cannot claim success when deletion failed. — **done** (`QuarantineRecord.originalRemoved`)
8. Add rate limits to telemetry and dashboard endpoints. — **open**
9. Add audit logs for signature changes and admin actions. — **open**
10. Add automated tests for hashing, signature matching, telemetry validation, and quarantine outcomes. — **partial** (hashing, matching, scoring, link heuristics, bundle verification, telemetry validation are covered; quarantine and the scanners are not — they need a `Context`)

Two more worth adding, both learned from reading the code:

11. Never let the UI describe an action the platform did not perform. Post-install detection is not
    "blocking"; a declared accessibility service is not an enabled one.
12. Never render invented data as device history. If there is nothing to show, show nothing.

## Current Backend Security Defaults

- `POST /telemetry` can be protected by setting `AVENGINE_API_KEY`.
- When `AVENGINE_API_KEY` is set, clients must send `X-API-Key`.
- Security headers are added to all responses.
- CORS is not enabled by default.
- The dashboard and telemetry list are still unauthenticated in this prototype.

For local demo use, leaving `AVENGINE_API_KEY` unset keeps the Android app working without changes.
