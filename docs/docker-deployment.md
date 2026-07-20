# Running the backend with Docker + PostgreSQL

The cloud backend (deliverable D3) now runs as a container, backed by
PostgreSQL, from a single command — the D8 "operational deployment" without the
"install Python, make a venv, set up a database" preamble.

```sh
docker compose up --build
```

That brings up two services from `docker-compose.yml`:

- **db** — PostgreSQL 16, its data on a named volume so it survives the
  container being replaced.
- **backend** — the FastAPI app, built from `backend/Dockerfile`, wired to the
  database through `DATABASE_URL` and waiting for it to be healthy before it
  starts.

The API is then on <http://localhost:8000> (`/health`, `/stats`, `/signatures`,
`/heuristics`, …), reading and writing the fleet's data in Postgres.

## SQLite vs PostgreSQL

The backend chooses its storage from one environment variable:

| `DATABASE_URL`            | Storage                                   |
| ------------------------- | ----------------------------------------- |
| unset                     | SQLite (a single file — zero setup)       |
| `postgresql://user:pw@host/db` | PostgreSQL                           |

Nothing above the storage layer changes: both stores satisfy the same
repository interface, so the API neither knows nor cares which it holds. SQLite
stays the default for a laptop or a quick demo; Postgres is the deployment path,
and the brief's named format for D3.

## Enabling the extras

Uncomment (or set) these in `docker-compose.yml` under the `backend` service to
turn on the cloud features, each off by default:

```yaml
AVENGINE_VT_API_KEY:   your-virustotal-key       # file + domain/IP reputation
AVENGINE_FEED_API_KEY: your-malwarebazaar-key     # auto-updating signatures
AVENGINE_ADMIN_KEY:    a-long-random-secret       # manual feed trigger
```

Also inject the signing key so devices can verify update bundles — mount it and
point `AVENGINE_SIGNING_KEY` at it, rather than baking a secret into the image
(the `.dockerignore` deliberately keeps `signing_key.pem` out of the build).

## Verification status

The storage selection, the Postgres store's imports, and the fact that both
stores expose the identical repository surface are covered by the backend test
suite. The Postgres store is a faithful port of the SQLite one — same tables,
same delta history, Postgres dialect — but its SQL runs against a live database
only under `docker compose up`. Bring the stack up and hit `/stats` and
`/signatures` to confirm the signature bundle loaded into Postgres on first
start.
