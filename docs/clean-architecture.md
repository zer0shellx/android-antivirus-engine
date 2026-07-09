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

The Android app now follows this dependency direction:

```text
domain/
  models, ports, use cases
        ^
        |
data/
  Retrofit DTOs, API client, repository adapters
        ^
        |
platform/
  Storage Access Framework, quarantine, notifications
        ^
        |
ui/
  MainActivity wiring and rendering
```

Rules:

- Scanning decisions should live in domain/use-case code, not directly in Activity classes.
- Android APIs should be behind small adapters so scan logic can be unit-tested without an emulator.
- Network models should not leak everywhere. Map API DTOs into domain models.
- Quarantine should become its own policy with explicit outcomes: copied, deleted, failed, skipped.

Current Android package map:

- `domain/model`: pure scan, signature, and quarantine result models.
- `domain/ports`: interfaces for scanning, signatures, quarantine, and telemetry.
- `domain/usecase`: scan, sync, and threat-handling workflows.
- `data/network`: Retrofit API client and DTOs.
- `data/repository`: signature cache and backend telemetry adapters.
- `platform`: Android Storage Access Framework, quarantine, and notification adapters.
- `ui`: Activity wiring and screen updates.

See `docs/mvp-status.md` for the current Project 4 MVP coverage and system-level Android gaps.

## Security Hardening Roadmap

Before this becomes anything more than a prototype:

1. Require authentication for telemetry and any future admin endpoints.
2. Serve the backend only over HTTPS outside local development.
3. Sign signature bundles and verify signatures in the Android app before trusting updates.
4. Add replay protection or short-lived device credentials for telemetry.
5. Validate uploaded/reported metadata strictly and keep never accepting file content by default.
6. Store quarantine files encrypted at rest.
7. Record scan/quarantine failures explicitly so the UI cannot claim success when deletion failed.
8. Add rate limits to telemetry and dashboard endpoints.
9. Add audit logs for signature changes and admin actions.
10. Add automated tests for hashing, signature matching, telemetry validation, and quarantine outcomes.

## Current Backend Security Defaults

- `POST /telemetry` can be protected by setting `AVENGINE_API_KEY`.
- When `AVENGINE_API_KEY` is set, clients must send `X-API-Key`.
- Security headers are added to all responses.
- CORS is not enabled by default.
- The dashboard and telemetry list are still unauthenticated in this prototype.

For local demo use, leaving `AVENGINE_API_KEY` unset keeps the Android app working without changes.
