import { useCallback, useEffect, useState } from "react";
import { ApiError, api, hasApiKey, setApiKey } from "./api";
import type { Detection, DeviceStatus, FleetStats } from "./api";
import { Gate } from "./components/Gate";
import { Tiles } from "./components/Tiles";
import { SeverityBars } from "./components/SeverityBars";
import { Devices } from "./components/Devices";
import { Detections } from "./components/Detections";

/** Poll rather than push: the backend has no websocket, and a fleet console
 *  reading a few seconds stale is fine. Long enough not to hammer SQLite. */
const REFRESH_MS = 15_000;

export default function App() {
  const [authed, setAuthed] = useState(false);
  const [stats, setStats] = useState<FleetStats | null>(null);
  const [devices, setDevices] = useState<DeviceStatus[]>([]);
  const [detections, setDetections] = useState<Detection[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [online, setOnline] = useState(false);
  const [loading, setLoading] = useState(true);
  const [exporting, setExporting] = useState(false);

  const load = useCallback(async () => {
    try {
      const [s, d, t] = await Promise.all([api.stats(), api.devices(), api.detections()]);
      setStats(s);
      setDevices(d);
      setDetections(t);
      setOnline(true);
      setError(null);
    } catch (e) {
      setOnline(false);
      // Distinguish "backend is down" from "backend said no" -- they need
      // different actions from the operator.
      if (e instanceof ApiError && e.status === 401) {
        setError("Rejected: the API key is wrong.");
        setAuthed(false);
        setApiKey(null);
      } else if (e instanceof ApiError && e.status === 0) {
        setError(`Cannot reach the backend at ${api.baseUrl}. Is it running?`);
      } else {
        setError(e instanceof Error ? e.message : "Unknown error");
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!authed) return;
    void load();
    const id = setInterval(() => void load(), REFRESH_MS);
    return () => clearInterval(id);
  }, [authed, load]);

  // Threat-intel exports the backend serves: a CSV of detections and a STIX 2.1
  // bundle. Both are fetched with the operator key and saved to disk.
  const exportFile = useCallback(async (kind: "csv" | "stix") => {
    setExporting(true);
    try {
      if (kind === "csv") await api.exportDetectionsCsv();
      else await api.exportStix();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Export failed");
    } finally {
      setExporting(false);
    }
  }, []);

  // A backend with no AVENGINE_API_KEY set accepts anyone. Probing /health lets
  // the gate skip itself rather than demanding a key that does not exist.
  const onUnlock = useCallback(
    async (key: string) => {
      setApiKey(key || null);
      await api.health();
      setAuthed(true);
      setLoading(true);
    },
    []
  );

  if (!authed) return <Gate onUnlock={onUnlock} hasKey={hasApiKey()} />;

  return (
    <div className="shell">
      <header className="topbar">
        <div className="brand">
          <div className="brand-mark" aria-hidden="true">
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2">
              <path d="M12 2 4 6v6c0 5 3.4 9.4 8 10 4.6-.6 8-5 8-10V6l-8-4Z" />
            </svg>
          </div>
          <div>
            <h1>Sentinel Console</h1>
            <div className="sub">AVEngine fleet telemetry</div>
          </div>
        </div>
        <div className="status">
          <span className="dot" style={{ background: online ? "var(--good)" : "var(--bad)" }} />
          {online ? "connected" : "offline"}
        </div>
        <button className="ghost" onClick={() => void load()} disabled={loading}>
          Refresh
        </button>
        <button className="ghost" onClick={() => void exportFile("csv")} disabled={exporting || !online}>
          Export CSV
        </button>
        <button className="ghost" onClick={() => void exportFile("stix")} disabled={exporting || !online}>
          Export STIX
        </button>
      </header>

      {error && (
        <div className="error">
          {error}
          <code>{api.baseUrl}</code>
        </div>
      )}

      <Tiles stats={stats} />

      <div className="grid-2">
        <SeverityBars stats={stats} />
        <Devices devices={devices} />
      </div>

      <Detections detections={detections} />
    </div>
  );
}
