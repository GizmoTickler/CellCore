import { useCallback, useEffect, useRef, useState } from "react";
import { fmtSigned } from "../../../lib/format.ts";
import { overallTier, type SignalTier } from "../../../lib/signal.ts";
import { useWsStore } from "../../../stores/ws-store";

export type Vec = (number | null)[];
export type AudioMode = "off" | "voice" | "tone" | "geiger";
export type FocusTarget = "all" | 0 | 1 | 2 | 3;
export type Labels = [string, string, string, string];

export interface AlignBookmark {
  id: string;
  label: string;
  meanRsrp: number | null;
  peakMeanRsrp: number | null;
  meanSinr: number | null;
  spread: number | null;
  pci: number | null;
  band: string;
  beam: number | null;
  ts: string;
}

const BOOKMARKS_KEY = "qm.align.bookmarks.v1";
export const AUDIO_VOL_KEY = "qm.align.volume.v1";

/** The modem's four receive chains. RX0 and RX2 also transmit. */
export const CHAINS = [
  { idx: 0 as const, id: "RX0", name: "Main", role: "Main, also transmits", tx: "TX0" },
  { idx: 1 as const, id: "RX1", name: "Diversity", role: "Diversity", tx: null },
  { idx: 2 as const, id: "RX2", name: "MIMO 3", role: "MIMO, also transmits", tx: "TX1" },
  { idx: 3 as const, id: "RX3", name: "MIMO 4", role: "MIMO", tx: null },
] as const;
export type Chain = (typeof CHAINS)[number];

export const JACK_SLOTS = [
  { slot: 0, title: "Jack 1 · Far Left" },
  { slot: 1, title: "Jack 2 · Ctr Left" },
  { slot: 2, title: "Jack 3 · Ctr Right" },
  { slot: 3, title: "Jack 4 · Far Right" },
] as const;

/** How much history the trace keeps and shows. */
export const TRACE_WINDOW_MS = 60_000;
const TRACE_MAX_SAMPLES = 400;

export function loadBookmarks(): AlignBookmark[] {
  try {
    const raw = window.localStorage.getItem(BOOKMARKS_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as AlignBookmark[]).slice(0, 25) : [];
  } catch {
    return [];
  }
}

export function saveBookmarks(list: AlignBookmark[]) {
  try {
    window.localStorage.setItem(BOOKMARKS_KEY, JSON.stringify(list.slice(0, 25)));
  } catch {
    // ignore storage errors
  }
}

export function loadSavedVolume(): number {
  try {
    const v = Number(window.localStorage.getItem(AUDIO_VOL_KEY));
    if (Number.isFinite(v) && v >= 0.2 && v <= 1) return v;
  } catch {
    // ignore
  }
  return 0.75;
}

export function computeAimScore(rsrpVal: number | null, sinrVal: number | null): number {
  if (rsrpVal == null) return 0;
  return Math.max(0, Math.min(100, Math.round(((rsrpVal + 125) / 55) * 70 + ((sinrVal ?? 5) + 5) * 1.2)));
}

/** Sort rank so physical left-to-right jack labels display in natural bulkhead order. */
export function labelSortRank(label: string, fallbackIdx: number): number {
  const s = label.toLowerCase();
  if (s.includes("jack 1") || s.includes("j1") || s.includes("far left") || s.includes("port 1")) return 0;
  if (s.includes("jack 2") || s.includes("j2") || s.includes("ctr left") || s.includes("center left") || s.includes("port 2")) return 1;
  if (s.includes("jack 3") || s.includes("j3") || s.includes("ctr right") || s.includes("center right") || s.includes("port 3")) return 2;
  if (s.includes("jack 4") || s.includes("j4") || s.includes("far right") || s.includes("port 4")) return 3;
  return 10 + fallbackIdx;
}

export function speakText(text: string, volume: number) {
  try {
    if (typeof window === "undefined" || !("speechSynthesis" in window)) return;
    window.speechSynthesis.cancel();
    const u = new SpeechSynthesisUtterance(text);
    u.rate = 1.15;
    u.pitch = 1.0;
    u.volume = Math.max(0.2, Math.min(1, volume));
    window.speechSynthesis.speak(u);
  } catch {
    // ignore speech synthesis errors
  }
}

/* ───────── Sample history ───────── */

export interface TracePoint {
  /** Milliseconds since the epoch. */
  t: number;
  v: number;
}

interface Sample {
  t: number;
  mean: number | null;
  chains: Vec;
}

function meanOf(values: Vec): number | null {
  const live = values.filter((v): v is number => v != null);
  return live.length > 0 ? Math.round((live.reduce((a, b) => a + b, 0) / live.length) * 10) / 10 : null;
}

/**
 * The last minute of readings, for the trace and the 10-second change. Every sample the gateway
 * streams is recorded as it arrives (not once per render), stamped with the gateway's own time.
 */
export function useAimHistory() {
  const buf = useRef<Sample[]>([]);
  // A chain whose peak was reset starts its trace again from that moment.
  const since = useRef<[number, number, number, number]>([0, 0, 0, 0]);
  const [, setRev] = useState(0);

  const push = useCallback((t: number, chains: Vec) => {
    const list = buf.current;
    const sample: Sample = { t, mean: meanOf(chains), chains: [chains[0] ?? null, chains[1] ?? null, chains[2] ?? null, chains[3] ?? null] };
    const last = list[list.length - 1];
    if (!last || t > last.t) {
      list.push(sample);
    } else {
      // A sample that arrives late (a reply to a request, a backlog after a stall) goes where its
      // time puts it; one already recorded is ignored.
      let i = list.length - 1;
      while (i >= 0 && list[i].t > t) i--;
      if (i >= 0 && list[i].t === t) return;
      list.splice(i + 1, 0, sample);
    }
    const cutoff = list[list.length - 1].t - TRACE_WINDOW_MS;
    let drop = Math.max(0, list.length - TRACE_MAX_SAMPLES);
    while (drop < list.length && list[drop].t < cutoff) drop++;
    if (drop > 0) list.splice(0, drop);
  }, []);

  useEffect(
    () =>
      useWsStore.subscribe((s, prev) => {
        const a = s.antennaAlign;
        if (!a || a === prev.antennaAlign) return;
        push(a.updatedAtMs ?? Date.now(), a.rsrp);
      }),
    [push]
  );

  const clear = useCallback(() => {
    buf.current = [];
    since.current = [0, 0, 0, 0];
    setRev((n) => n + 1);
  }, []);

  const restartChain = useCallback((idx: 0 | 1 | 2 | 3) => {
    const last = buf.current[buf.current.length - 1];
    since.current[idx] = last ? last.t : Date.now();
    setRev((n) => n + 1);
  }, []);

  const trace = useCallback((focus: FocusTarget): TracePoint[] => {
    const out: TracePoint[] = [];
    for (const s of buf.current) {
      const v = focus === "all" ? s.mean : s.t >= since.current[focus] ? s.chains[focus] : null;
      if (v != null) out.push({ t: s.t, v });
    }
    return out;
  }, []);

  return { push, clear, restartChain, trace };
}

/** Change against the reading about ten seconds earlier, or null until there is one that old. */
export function changeOver10s(points: TracePoint[]): number | null {
  if (points.length < 2) return null;
  const last = points[points.length - 1];
  const target = last.t - 10_000;
  let ref: TracePoint | null = null;
  for (const p of points) {
    if (p.t <= target) ref = p;
    else break;
  }
  if (!ref || last.t - ref.t > 20_000) return null;
  return Math.round((last.v - ref.v) * 10) / 10;
}

/* ───────── Words ───────── */

/** The one sentence under the figure: what to do with the antenna now. */
export function aimInstruction(cur: number | null, peak: number | null, samples: number): string {
  if (cur == null) return "Waiting for the modem.";
  if (peak == null || samples < 12) return "Turn the antenna slowly. The best reading is kept.";
  const gap = Math.round((peak - cur) * 10) / 10;
  const best = fmtSigned(peak);
  if (gap <= 1) return "Best spot so far. Hold here.";
  const n = gap < 10 ? String(Math.round(gap * 10) / 10) : String(Math.round(gap));
  if (gap <= 3) return `Within ${n} dB of your best (${best}). Hold or nudge back.`;
  return `${n} dB below your best (${best}). Turn back.`;
}

export type AimState = "good" | "warn" | "bad";

export function stateOfTier(tier: SignalTier | null): AimState | null {
  if (tier == null) return null;
  return tier === "weak" ? "bad" : tier === "fair" ? "warn" : "good";
}

const TIER_RANK: Record<SignalTier, number> = { weak: 0, fair: 1, strong: 2, excellent: 3 };

/**
 * The tier the readout shows. A new tier is taken up after it has held for three samples in a
 * row, or at once when the reading is 2 dB or more past the boundary, so the colour does not
 * flicker while the antenna is being turned through a threshold.
 */
export function useHeldTier(rsrp: number | null, sinr: number | null, sampleKey: string | number): SignalTier | null {
  const live = overallTier(rsrp, sinr);
  const [shown, setShown] = useState<SignalTier | null>(live);
  const pending = useRef<{ tier: SignalTier | null; n: number }>({ tier: live, n: 0 });
  const shownRef = useRef(shown);
  useEffect(() => {
    const cur = shownRef.current;
    let next = cur;
    if (live === cur) {
      pending.current = { tier: live, n: 0 };
    } else if (live == null || cur == null) {
      next = live;
    } else {
      const better = TIER_RANK[live] > TIER_RANK[cur];
      const margin = overallTier(rsrp != null ? rsrp + (better ? -2 : 2) : rsrp, sinr != null ? sinr + (better ? -2 : 2) : sinr);
      if (margin != null && (better ? TIER_RANK[margin] > TIER_RANK[cur] : TIER_RANK[margin] < TIER_RANK[cur])) {
        next = live;
      } else {
        pending.current = pending.current.tier === live ? { tier: live, n: pending.current.n + 1 } : { tier: live, n: 1 };
        if (pending.current.n >= 3) next = live;
      }
    }
    if (next !== cur) {
      pending.current = { tier: next, n: 0 };
      shownRef.current = next;
      setShown(next);
    }
    // Evaluated once per sample, not per render.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sampleKey]);
  return shown;
}

/** True from 1024 px: the desktop layout. The phone layout is a different arrangement, not a reflow. */
export function useIsDesktop(): boolean {
  const query = "(min-width: 1024px)";
  const [wide, setWide] = useState(() => typeof window !== "undefined" && typeof window.matchMedia === "function" && window.matchMedia(query).matches);
  useEffect(() => {
    if (typeof window.matchMedia !== "function") return;
    const mq = window.matchMedia(query);
    const on = () => setWide(mq.matches);
    on();
    mq.addEventListener("change", on);
    return () => mq.removeEventListener("change", on);
  }, []);
  return wide;
}
