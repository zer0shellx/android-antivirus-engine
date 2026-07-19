import { useMemo, useState } from "react";
import type { Detection } from "../api";
import { ago } from "../time";

/**
 * The detection log, searchable and filterable.
 *
 * Filtering happens client-side: the backend caps at 500 rows, so everything on
 * screen is already in memory and a round-trip per keystroke would be waste.
 * Past that cap this needs to move server-side.
 */
export function Detections({ detections }: { detections: Detection[] }) {
  const [q, setQ] = useState("");
  const [severity, setSeverity] = useState("all");
  const [verdict, setVerdict] = useState("all");

  const severities = useMemo(
    () => Array.from(new Set(detections.map((d) => d.severity))).sort(),
    [detections]
  );

  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return detections.filter((d) => {
      if (severity !== "all" && d.severity !== severity) return false;
      if (verdict !== "all" && d.verdict !== verdict) return false;
      if (!needle) return true;
      return (
        d.name.toLowerCase().includes(needle) ||
        d.category.toLowerCase().includes(needle) ||
        (d.file_name ?? "").toLowerCase().includes(needle) ||
        d.sha256.toLowerCase().includes(needle) ||
        d.device_id.toLowerCase().includes(needle)
      );
    });
  }, [detections, q, severity, verdict]);

  return (
    <>
      <div className="controls">
        <input
          type="text"
          placeholder="Search threat, file, hash or device…"
          value={q}
          onChange={(e) => setQ(e.target.value)}
          aria-label="Search detections"
        />
        <select value={severity} onChange={(e) => setSeverity(e.target.value)} aria-label="Filter by severity">
          <option value="all">All severities</option>
          {severities.map((s) => (
            <option key={s} value={s}>{s}</option>
          ))}
        </select>
        <select value={verdict} onChange={(e) => setVerdict(e.target.value)} aria-label="Filter by verdict">
          <option value="all">All verdicts</option>
          <option value="quarantined">Quarantined</option>
          <option value="flagged">Flagged</option>
          <option value="ignored">Ignored</option>
        </select>
      </div>

      <section className="panel" style={{ marginTop: 14 }}>
        <div className="panel-head">
          <h2>Detection log</h2>
          <span className="count">
            {rows.length === detections.length ? rows.length : `${rows.length} of ${detections.length}`}
          </span>
        </div>
        {rows.length === 0 ? (
          <div className="empty">
            {detections.length === 0
              ? "No detections reported yet. Scan an EICAR test file in the app to see one here."
              : "No detections match these filters."}
          </div>
        ) : (
          <div className="scroller">
            <table>
              <thead>
                <tr>
                  <th>Threat</th>
                  <th>Severity</th>
                  <th>Engine</th>
                  <th>Score</th>
                  <th>Verdict</th>
                  <th>File</th>
                  <th>Device</th>
                  <th>SHA-256</th>
                  <th>Reported</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((d) => (
                  <tr key={d.id}>
                    <td>{d.name} <span style={{ color: "var(--faint)" }}>· {d.category}</span></td>
                    <td><span className={`chip sev-${d.severity}`}>{d.severity}</span></td>
                    <td>{d.detection_method}</td>
                    <td className="mono" title={d.reasons.join("\n")}>{d.score}/100</td>
                    <td><span className={`chip v-${d.verdict}`}>{d.verdict}</span></td>
                    <td className="mono">{d.file_name ?? "—"}</td>
                    <td className="mono" title={d.device_id}>{d.device_id.slice(0, 8)}…</td>
                    {/* Enough to recognise, full value on hover. */}
                    <td className="hash" title={d.sha256}>{d.sha256.slice(0, 16)}…</td>
                    <td className="mono" title={d.reported_at}>{ago(d.reported_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}
