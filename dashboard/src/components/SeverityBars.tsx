import type { FleetStats } from "../api";

const SEVERITY_COLOR: Record<string, string> = {
  critical: "var(--bad)",
  high: "var(--bad)",
  medium: "var(--warn)",
  low: "var(--special)",
  info: "var(--accent)",
};

// Most severe first, so the eye lands on what matters rather than on
// whatever the database happened to group first.
const ORDER = ["critical", "high", "medium", "low", "info"];

/**
 * Detections by severity and category.
 *
 * Hand-rolled bars: two charts do not justify a charting dependency, and this
 * way the colours come from the same semantic tokens as the rest of the console.
 */
export function SeverityBars({ stats }: { stats: FleetStats | null }) {
  const sev = stats?.by_severity ?? {};
  const cat = stats?.by_category ?? {};
  const sevRows = ORDER.filter((k) => sev[k]).map((k) => [k, sev[k]] as const);
  const catRows = Object.entries(cat).sort((a, b) => b[1] - a[1]);
  const max = Math.max(1, ...sevRows.map(([, v]) => v), ...catRows.map(([, v]) => v));

  return (
    <section className="panel">
      <div className="panel-head">
        <h2>Detections by severity</h2>
        <span className="count">{stats?.detection_count ?? 0} total</span>
      </div>
      <div className="panel-body">
        {sevRows.length === 0 ? (
          <div className="empty">No detections reported yet.</div>
        ) : (
          <div className="bars">
            {sevRows.map(([k, v]) => (
              <div className="bar-row" key={k}>
                <span className="bar-label">{k}</span>
                <div className="bar-track">
                  <div
                    className="bar-fill"
                    style={{ width: `${(v / max) * 100}%`, background: SEVERITY_COLOR[k] ?? "var(--muted)" }}
                  />
                </div>
                <span className="bar-n">{v}</span>
              </div>
            ))}
          </div>
        )}

        {catRows.length > 0 && (
          <>
            <div className="panel-head" style={{ margin: "18px -16px 12px", padding: "10px 16px" }}>
              <h2>By category</h2>
            </div>
            <div className="bars">
              {catRows.map(([k, v]) => (
                <div className="bar-row" key={k}>
                  <span className="bar-label">{k}</span>
                  <div className="bar-track">
                    <div className="bar-fill" style={{ width: `${(v / max) * 100}%`, background: "var(--accent)" }} />
                  </div>
                  <span className="bar-n">{v}</span>
                </div>
              ))}
            </div>
          </>
        )}
      </div>
    </section>
  );
}
