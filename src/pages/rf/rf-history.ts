import type { SignalHistoryPoint } from "@/types/cellcore";

export type ScopeWindow = "180s" | "15m" | "1h" | "24h";

export interface WindowMeta {
  id: ScopeWindow;
  label: string;
  short: string;
  ms: number;
  bucketMs: number;
}

export const SCOPE_WINDOWS: readonly WindowMeta[] = [
  { id: "180s", label: "180s Live (1s)", short: "180s", ms: 180_000, bucketMs: 1_000 },
  { id: "15m", label: "15m", short: "15m", ms: 15 * 60_000, bucketMs: 5_000 },
  { id: "1h", label: "1h", short: "1h", ms: 60 * 60_000, bucketMs: 20_000 },
  { id: "24h", label: "24h", short: "24h", ms: 24 * 60 * 60_000, bucketMs: 300_000 },
] as const;

export interface CombinedRfSample {
  ts: number;
  label: string;
  rsrp: (number | null)[];
  sinr: (number | null)[];
  rsrq: (number | null)[];
}

const STORAGE_KEY = "cellcore-rf-history-v1";
const MAX_STORED_SAMPLES = 720;
const MIN_RECORD_GAP_MS = 5_000;
const DAY_MS = 24 * 60 * 60_000;

export function normalizeTsMs(ts: number): number {
  return ts < 1e12 ? ts * 1000 : ts;
}

export function formatSampleTime(ts: number, windowId: ScopeWindow): string {
  const ms = normalizeTsMs(ts);
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return "--:--";
  if (windowId === "24h") {
    return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
  }
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
}

function normChains(chains: (number | null)[] | undefined, fallback: number | null): (number | null)[] {
  const out: (number | null)[] = [null, null, null, null];
  for (let i = 0; i < 4; i++) {
    const v = chains?.[i];
    if (typeof v === "number" && Number.isFinite(v)) out[i] = Math.round(v * 10) / 10;
  }
  if (out[0] == null && fallback != null && Number.isFinite(fallback)) {
    out[0] = Math.round(fallback * 10) / 10;
  }
  return out;
}

export function loadStoredRfHistory(): CombinedRfSample[] {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as unknown;
    if (!Array.isArray(parsed)) return [];
    const cutoff = Date.now() - DAY_MS;
    return parsed
      .filter((x): x is CombinedRfSample => Boolean(x && typeof x === "object" && typeof (x as CombinedRfSample).ts === "number"))
      .filter((x) => normalizeTsMs(x.ts) >= cutoff)
      .slice(-MAX_STORED_SAMPLES);
  } catch {
    return [];
  }
}

export function recordStoredRfSample(
  existing: CombinedRfSample[],
  sample: CombinedRfSample | null
): CombinedRfSample[] {
  if (!sample) return existing;
  const last = existing[existing.length - 1];
  if (last && sample.ts - last.ts < MIN_RECORD_GAP_MS) return existing;
  const cutoff = sample.ts - DAY_MS;
  const next = [...existing.filter((x) => x.ts >= cutoff), sample].slice(-MAX_STORED_SAMPLES);
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
  } catch {
    // storage full or restricted; keep in-memory copy
  }
  return next;
}

/** Merge live 1s RSRP/SINR/RSRQ arrays into aligned CombinedRfSample entries. */
export function zipLiveHistory(
  rsrp: SignalHistoryPoint[],
  sinr: SignalHistoryPoint[],
  rsrq: SignalHistoryPoint[]
): CombinedRfSample[] {
  const base = rsrp.length >= sinr.length ? rsrp : sinr;
  const n = base.length;
  if (n === 0) return [];
  const startR = Math.max(0, rsrp.length - n);
  const startS = Math.max(0, sinr.length - n);
  const startQ = Math.max(0, rsrq.length - n);
  const out: CombinedRfSample[] = [];
  for (let i = 0; i < n; i++) {
    const rp = rsrp[startR + i];
    const sp = sinr[startS + i];
    const qp = rsrq[startQ + i];
    const ref = rp ?? sp ?? qp;
    if (!ref) continue;
    const ts = normalizeTsMs(ref.ts);
    out.push({
      ts,
      label: ref.label || formatSampleTime(ts, "180s"),
      rsrp: normChains(rp?.chains, rp?.value ?? null),
      sinr: normChains(sp?.chains, sp?.value ?? null),
      rsrq: normChains(qp?.chains, qp?.value ?? null),
    });
  }
  return out;
}

/** Slice and lightly bucket samples for the selected window (180s / 15m / 1h / 24h). */
export function selectWindowSamples(
  live: CombinedRfSample[],
  stored: CombinedRfSample[],
  windowId: ScopeWindow
): CombinedRfSample[] {
  if (windowId === "180s") {
    return live.slice(-180);
  }
  const meta = SCOPE_WINDOWS.find((w) => w.id === windowId) ?? SCOPE_WINDOWS[0];
  const now = live.length > 0 ? live[live.length - 1].ts : Date.now();
  const cutoff = now - meta.ms;

  // Combine stored historical points with the latest live stream without duplicates.
  const merged = new Map<number, CombinedRfSample>();
  for (const pt of stored) {
    if (pt.ts >= cutoff) {
      const bucket = Math.floor(pt.ts / meta.bucketMs) * meta.bucketMs;
      merged.set(bucket, pt);
    }
  }
  for (const pt of live) {
    if (pt.ts >= cutoff) {
      const bucket = Math.floor(pt.ts / meta.bucketMs) * meta.bucketMs;
      merged.set(bucket, pt);
    }
  }
  return Array.from(merged.entries())
    .sort((a, b) => a[0] - b[0])
    .map(([, pt]) => pt)
    .slice(-240);
}

export function formatSpanLabel(samples: CombinedRfSample[]): string {
  if (samples.length < 2) return `${samples.length} pt`;
  const spanSec = Math.max(1, Math.round((samples[samples.length - 1].ts - samples[0].ts) / 1000));
  if (spanSec < 120) return `${spanSec}s span`;
  if (spanSec < 7200) return `${Math.round(spanSec / 60)}m span`;
  return `${(spanSec / 3600).toFixed(1)}h span`;
}
