/**
 * The one table of signal thresholds. Every surface that grades RSRP, RSRQ or SINR (the Status
 * headline, the header bars, per-antenna meters, Antenna Aim colour and speech, tooltips) derives
 * from this module, so one reading gets one verdict everywhere.
 *
 * Pure module: no DOM, no React, no store access (unit-tested with `node --test`).
 */

export type SignalMetric = "rsrp" | "rsrq" | "sinr";
export type SignalTier = "excellent" | "strong" | "fair" | "weak";
export type SignalTone = "jade" | "saffron" | "crimson" | "muted";

export interface TierBand {
  tier: SignalTier;
  /** Inclusive lower bound of the band; the last band has no lower bound. */
  min: number;
}

/** Lower bounds, best first. A value below the last bound is `weak`. */
export const SIGNAL_BANDS: Record<SignalMetric, readonly TierBand[]> = {
  rsrp: [
    { tier: "excellent", min: -85 },
    { tier: "strong", min: -98 },
    { tier: "fair", min: -108 },
  ],
  rsrq: [
    { tier: "excellent", min: -10 },
    { tier: "strong", min: -15 },
    { tier: "fair", min: -20 },
  ],
  sinr: [
    { tier: "excellent", min: 15 },
    { tier: "strong", min: 8 },
    { tier: "fair", min: 0 },
  ],
};

/** Display range of each metric, used for meters and dials. */
export const SIGNAL_RANGE: Record<SignalMetric, { min: number; max: number; unit: string }> = {
  rsrp: { min: -130, max: -70, unit: "dBm" },
  rsrq: { min: -25, max: -3, unit: "dB" },
  sinr: { min: -5, max: 30, unit: "dB" },
};

const TIER_ORDER: readonly SignalTier[] = ["excellent", "strong", "fair", "weak"];

export const TIER_LABEL: Record<SignalTier, string> = {
  excellent: "Excellent",
  strong: "Strong",
  fair: "Fair",
  weak: "Weak",
};

export const TIER_TONE: Record<SignalTier, Exclude<SignalTone, "muted">> = {
  excellent: "jade",
  strong: "jade",
  fair: "saffron",
  weak: "crimson",
};

export const TIER_BARS: Record<SignalTier, 1 | 2 | 3 | 4> = {
  excellent: 4,
  strong: 3,
  fair: 2,
  weak: 1,
};

function usable(v: number | null | undefined): v is number {
  return v != null && Number.isFinite(v);
}

/** Tier of one metric, or null when there is no reading. */
export function tierOf(metric: SignalMetric, value: number | null | undefined): SignalTier | null {
  if (!usable(value)) return null;
  for (const band of SIGNAL_BANDS[metric]) {
    if (value >= band.min) return band.tier;
  }
  return "weak";
}

export function worseTier(a: SignalTier, b: SignalTier): SignalTier {
  return TIER_ORDER.indexOf(a) >= TIER_ORDER.indexOf(b) ? a : b;
}

/**
 * Overall link tier: the worse of the RSRP tier and the SINR tier. A loud but noisy cell
 * (RSRP -80 dBm, SINR -4 dB) is `weak`, not `fair`. Without SINR the RSRP tier stands alone.
 */
export function overallTier(rsrp: number | null | undefined, sinr?: number | null): SignalTier | null {
  const r = tierOf("rsrp", rsrp);
  if (r == null) return null;
  const s = tierOf("sinr", sinr);
  return s == null ? r : worseTier(r, s);
}

export function toneOf(tier: SignalTier | null): SignalTone {
  return tier == null ? "muted" : TIER_TONE[tier];
}

export function metricTone(metric: SignalMetric, value: number | null | undefined): SignalTone {
  return toneOf(tierOf(metric, value));
}

/** 0 (no reading) to 4 bars for the overall link. */
export function signalBars(rsrp: number | null | undefined, sinr?: number | null): 0 | 1 | 2 | 3 | 4 {
  const t = overallTier(rsrp, sinr);
  return t == null ? 0 : TIER_BARS[t];
}

/** Position of a reading on its display range, 0-100. `floor` keeps a sliver visible for weak readings. */
export function signalPercent(metric: SignalMetric, value: number | null | undefined, floor = 4): number {
  if (!usable(value)) return 0;
  const { min, max } = SIGNAL_RANGE[metric];
  return Math.max(floor, Math.min(100, ((value - min) / (max - min)) * 100));
}

const TONE_TEXT_CLASS: Record<SignalTone, string> = {
  jade: "text-jade-ink",
  saffron: "text-saffron-ink",
  crimson: "text-crimson-ink",
  muted: "text-muted",
};

export function signalColorClass(metric: SignalMetric, value: number | null | undefined): string {
  return TONE_TEXT_CLASS[metricTone(metric, value)];
}

/** "Above −98 dBm is strong; below −108 dBm is weak." for glossary popovers. */
export function describeBands(metric: SignalMetric): string {
  const bands = SIGNAL_BANDS[metric];
  const unit = SIGNAL_RANGE[metric].unit;
  const fmt = (n: number) => `${n < 0 ? "−" : ""}${Math.abs(n)} ${unit}`;
  const strong = bands.find((b) => b.tier === "strong")!;
  const fair = bands.find((b) => b.tier === "fair")!;
  return `${fmt(strong.min)} or better is strong; below ${fmt(fair.min)} is weak.`;
}
