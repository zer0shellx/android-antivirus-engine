/**
 * Relative time, for a console that is read at a glance.
 *
 * The backend sends UTC ISO strings without a zone suffix, so they must be
 * pinned to UTC explicitly -- otherwise the browser reads them as local time
 * and every timestamp is wrong by the operator's offset.
 */
export function ago(iso: string): string {
  const utc = /[zZ]|[+-]\d{2}:?\d{2}$/.test(iso) ? iso : `${iso}Z`;
  const then = new Date(utc).getTime();
  if (Number.isNaN(then)) return "—";

  const secs = Math.floor((Date.now() - then) / 1000);
  if (secs < 0) return "just now";
  if (secs < 60) return `${secs}s ago`;
  const mins = Math.floor(secs / 60);
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  const days = Math.floor(hrs / 24);
  if (days < 30) return `${days}d ago`;
  return new Date(utc).toLocaleDateString();
}
