import type { FleetStats } from "../api";

/** Summary before detail: what an operator needs at a glance. */
export function Tiles({ stats }: { stats: FleetStats | null }) {
  const n = (v: number | undefined) => (v === undefined ? "—" : v.toLocaleString());

  return (
    <div className="tiles">
      <div className="tile">
        <div className="n" style={{ color: "var(--accent)" }}>{n(stats?.device_count)}</div>
        <div className="k">Devices reporting</div>
      </div>
      <div className="tile">
        <div className="n" style={{ color: stats && stats.detection_count > 0 ? "var(--bad)" : "var(--good)" }}>
          {n(stats?.detection_count)}
        </div>
        <div className="k">Detections</div>
      </div>
      <div className="tile">
        <div className="n" style={{ color: "var(--good)" }}>{n(stats?.quarantined_count)}</div>
        <div className="k">Quarantined</div>
      </div>
      <div className="tile">
        <div className="n">{n(stats?.signature_count)}</div>
        <div className="k">Signatures · v{stats?.signature_version ?? "—"}</div>
      </div>
    </div>
  );
}
