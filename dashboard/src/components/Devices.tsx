import type { DeviceStatus } from "../api";
import { ago } from "../time";

export function Devices({ devices }: { devices: DeviceStatus[] }) {
  return (
    <section className="panel">
      <div className="panel-head">
        <h2>Devices</h2>
        <span className="count">{devices.length}</span>
      </div>
      {devices.length === 0 ? (
        <div className="empty">
          No device has reported yet. Run a scan in the app and it will appear here.
        </div>
      ) : (
        <div className="scroller">
          <table>
            <thead>
              <tr>
                <th>Device</th>
                <th>Detections</th>
                <th>Last threat</th>
                <th>Last seen</th>
              </tr>
            </thead>
            <tbody>
              {devices.map((d) => (
                <tr key={d.device_id}>
                  {/* A UUID in full is unreadable and never needs reading in full. */}
                  <td className="mono" title={d.device_id}>{d.device_id.slice(0, 8)}…</td>
                  <td className="mono">{d.detections}</td>
                  <td>
                    <span className={`chip v-${d.last_verdict}`}>{d.last_verdict}</span>{" "}
                    {d.last_threat}
                  </td>
                  <td className="mono" title={d.last_seen_at}>{ago(d.last_seen_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
