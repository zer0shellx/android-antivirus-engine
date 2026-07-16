import { useState } from "react";
import { api } from "../api";

/**
 * The console's front door.
 *
 * The backend's telemetry auth is opt-in (`AVENGINE_API_KEY`). When it is unset
 * the backend accepts anyone, so this gate cannot pretend to protect anything —
 * it says so plainly rather than showing a lock that is not locked.
 */
export function Gate({ onUnlock }: { onUnlock: (key: string) => Promise<void>; hasKey: boolean }) {
  const [key, setKey] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      await onUnlock(key.trim());
    } catch {
      setErr(`Cannot reach the backend at ${api.baseUrl}.`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="gate">
      <div className="brand-mark" aria-hidden="true">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2">
          <path d="M12 2 4 6v6c0 5 3.4 9.4 8 10 4.6-.6 8-5 8-10V6l-8-4Z" />
        </svg>
      </div>
      <h1>Sentinel Console</h1>
      <p>Enter the operator API key to view fleet telemetry.</p>

      <form onSubmit={submit}>
        <input
          type="password"
          placeholder="API key"
          value={key}
          onChange={(e) => setKey(e.target.value)}
          autoFocus
          aria-label="Operator API key"
        />
        <button type="submit" disabled={busy}>
          {busy ? "Checking…" : "Open console"}
        </button>
      </form>

      {err && <p className="hint" style={{ color: "var(--bad)" }}>{err}</p>}

      <p className="hint">
        The key is <code>AVENGINE_API_KEY</code> on the backend. If it is not set, the backend accepts
        any client — leave this blank and continue, but understand that the fleet's detection log is
        then readable by anyone who can reach the port.
      </p>
    </div>
  );
}
