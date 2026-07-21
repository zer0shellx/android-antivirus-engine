/**
 * Typed client for the AVEngine backend.
 *
 * The backend is the source of truth for these shapes — they mirror the
 * dataclasses in `backend/app/domain/models.py`. If the two drift, the
 * dashboard shows wrong numbers rather than failing loudly, so keep them in
 * step.
 */

const BASE: string = (import.meta.env.VITE_API_URL as string | undefined)?.replace(/\/$/, "") ?? "http://localhost:8000";

export type Verdict = "quarantined" | "flagged" | "ignored";

export interface FleetStats {
  signature_version: number;
  signature_count: number;
  device_count: number;
  detection_count: number;
  quarantined_count: number;
  by_severity: Record<string, number>;
  by_category: Record<string, number>;
}

export interface DeviceStatus {
  device_id: string;
  detections: number;
  last_seen_at: string;
  last_verdict: Verdict;
  last_threat: string;
}

export interface Detection {
  id: number;
  device_id: string;
  md5: string | null;
  sha256: string;
  file_name: string | null;
  matched_hash_type: "md5" | "sha256" | "none";
  detection_method: "signature" | "heuristic";
  name: string;
  category: string;
  severity: string;
  score: number;
  reasons: string[];
  verdict: Verdict;
  reported_at: string;
}

/** Thrown for a non-2xx response, so callers can tell "down" from "rejected". */
export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

/**
 * The operator's key, held in memory only.
 *
 * Deliberately not localStorage: this key can post telemetry as any device, and
 * a key in localStorage survives the tab, is readable by any script that lands
 * on the page, and outlives the person walking away from the machine. The cost
 * is retyping it after a refresh, which is the right trade for a fleet console.
 */
let apiKey: string | null = null;

export function setApiKey(key: string | null): void {
  apiKey = key;
}

export function hasApiKey(): boolean {
  return apiKey !== null && apiKey.length > 0;
}

async function get<T>(path: string): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${BASE}${path}`, {
      headers: apiKey ? { "X-API-Key": apiKey } : {},
    });
  } catch {
    // fetch only rejects on a network-level failure; anything else is a status.
    throw new ApiError(0, `Cannot reach the backend at ${BASE}`);
  }
  if (!res.ok) {
    throw new ApiError(res.status, `${path} returned ${res.status}`);
  }
  return (await res.json()) as T;
}

/**
 * Fetch a file endpoint and save it to disk.
 *
 * A plain `<a href>` cannot carry the `X-API-Key` header, so an authenticated
 * backend would reject it. We fetch with the header, turn the body into a blob,
 * and click a synthetic link — the export then works whether or not a key is set.
 */
async function download(path: string, filename: string): Promise<void> {
  let res: Response;
  try {
    res = await fetch(`${BASE}${path}`, {
      headers: apiKey ? { "X-API-Key": apiKey } : {},
    });
  } catch {
    throw new ApiError(0, `Cannot reach the backend at ${BASE}`);
  }
  if (!res.ok) {
    throw new ApiError(res.status, `${path} returned ${res.status}`);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export const api = {
  baseUrl: BASE,
  health: () => get<{ status: string }>("/health"),
  stats: () => get<FleetStats>("/stats"),
  devices: (limit = 100) => get<DeviceStatus[]>(`/devices?limit=${limit}`),
  detections: (limit = 200) => get<Detection[]>(`/telemetry?limit=${limit}`),
  // Threat-intel exports the backend already serves but nothing consumed.
  exportDetectionsCsv: () => download("/export/detections.csv", "avengine-detections.csv"),
  exportStix: () => download("/export/stix.json", "avengine-stix.json"),
};
