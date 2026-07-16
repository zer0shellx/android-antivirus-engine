# Sentinel Console

**Deliverable D6** — the admin dashboard, in React.

Reads fleet telemetry from the FastAPI backend: devices, detections, severity and category
breakdowns, and the signature database version. Search, filter, auto-refresh.

React 19 + TypeScript + Vite. No UI framework, no chart library — two bar charts do not justify a
dependency, and hand-rolling them keeps the colours on the same semantic tokens as everything else.

## Run it

The backend must be running first — the console reads from it and shows an error if it cannot.

```bash
cd backend && uvicorn main:app --port 8000     # terminal 1
cd dashboard && npm install && npm run dev     # terminal 2
```

Open http://localhost:5173.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `VITE_API_URL` | `http://localhost:8000` | Where the backend lives |

```bash
VITE_API_URL=https://avengine.example.com npm run build
```

Vite bakes this in at **build** time, not run time — a different backend means a different build.

### CORS

The console runs on its own origin (`:5173`), so the backend must allow it. It permits
`localhost:5173` by default; anything else needs:

```bash
export AVENGINE_CORS_ORIGINS="https://console.example.com"
```

Never `*` — that would let any page on the internet read your fleet's detection log out of an
operator's browser.

## Build

```bash
npm run build      # tsc -b && vite build  ->  dist/
npm run preview    # serve dist/ locally
```

`dist/` is static: any web server, or `StaticFiles` on the FastAPI app itself.

## The login is thinner than it looks

The gate asks for the operator API key and sends it as `X-API-Key`. But the backend's auth is
**opt-in**: with `AVENGINE_API_KEY` unset it accepts everyone, and `GET /telemetry`, `/devices` and
`/stats` have no auth dependency at all — only `POST /telemetry` checks the key.

So this gate is currently a **speed bump, not a lock**, and it says so on screen rather than
pretending otherwise. Making it real means adding the dependency to the read endpoints too; that is
tracked in [../docs/architecture-and-threat-model.md](../docs/architecture-and-threat-model.md).

The key is held **in memory only** — deliberately not `localStorage`. It can post telemetry as any
device, and a key in `localStorage` survives the tab, is readable by any script that reaches the
page, and outlives the operator walking away. The cost is retyping after a refresh, which is the
right trade for a fleet console.

## Structure

```
src/
├─ api.ts              typed client; mirrors backend/app/domain/models.py
├─ time.ts             relative timestamps
├─ App.tsx             shell, polling, error states
├─ index.css           design system (palette from the Android app's core/Ui.kt)
└─ components/
   ├─ Gate.tsx         API key entry
   ├─ Tiles.tsx        summary counts
   ├─ SeverityBars.tsx severity + category breakdown
   ├─ Devices.tsx      device table
   └─ Detections.tsx   detection log, search + filters
```

## Notes

- **Polling, not push.** Every 15s. The backend has no websocket, and a console a few seconds stale
  is fine.
- **Filtering is client-side.** The backend caps at 500 rows, so everything on screen is already in
  memory and a round-trip per keystroke would be waste. Past that cap it must move server-side.
- **`/stats` exists so the console never fetches the bundle.** `GET /signatures` returns 2.5 MB;
  downloading it to read one version number would be absurd.
- **The palette is the Android app's**, from `core/Ui.kt`. The scanner and the console that watches
  it should look like one product.
- Timestamps arrive as UTC without a zone suffix, so they are pinned to UTC explicitly — otherwise
  every time on screen is wrong by the operator's offset.
