/**
 * Timing and interpolation for the throughput waveform. A new sample starts one bounded
 * transition from what is on screen to the new series; when it ends the canvas is drawn a last
 * time and nothing runs until the next sample. There is no idle animation loop.
 *
 * Pure module: no DOM, no React (unit-tested with `node --test`).
 */

/** Length of the ease after each sample. Well under the 1 s sample period, so the loop sleeps most of the time. */
export const TRANSITION_MS = 280;
/** Minimum spacing between canvas draws during a transition (about 30 fps). */
export const MIN_FRAME_MS = 30;

export function easeOutCubic(t: number): number {
  const c = t <= 0 ? 0 : t >= 1 ? 1 : t;
  return 1 - Math.pow(1 - c, 3);
}

/** Progress 0..1 of a transition that started at `startedAt`. */
export function transitionProgress(startedAt: number, now: number, durationMs = TRANSITION_MS): number {
  if (durationMs <= 0) return 1;
  const t = (now - startedAt) / durationMs;
  return t <= 0 ? 0 : t >= 1 ? 1 : t;
}

/** Upper bound on canvas draws for one sample, including the final settled frame. */
export function maxDrawsPerTransition(durationMs = TRANSITION_MS, minFrameMs = MIN_FRAME_MS): number {
  return Math.ceil(durationMs / minFrameMs) + 1;
}

export function sanitizeSeries(values: readonly number[]): number[] {
  const out = new Array<number>(values.length);
  for (let i = 0; i < values.length; i++) {
    const v = values[i];
    out[i] = Number.isFinite(v) && v >= 0 ? v : 0;
  }
  return out;
}

/** Vertical scale for a series: its peak plus headroom, never zero. */
export function seriesScale(values: readonly number[]): number {
  let peak = 0;
  for (let i = 0; i < values.length; i++) if (values[i] > peak) peak = values[i];
  return Math.max(1e-3, peak * 1.12);
}

/**
 * The series a transition starts from, shaped like the next one.
 * - one sample appended: the new point starts at the previous tip and grows out of it;
 * - window slid by one (history is capped): previous values shift left with the data;
 * - any other length change: the previous curve is resampled onto the new length.
 */
export function alignStart(prev: readonly number[], next: readonly number[]): number[] {
  const n = next.length;
  if (prev.length === 0) return next.slice();
  if (n === prev.length + 1) return [...prev, prev[prev.length - 1]];
  if (n === prev.length && n > 1) {
    const out = prev.slice(1);
    out.push(prev[prev.length - 1]);
    return out;
  }
  const out = new Array<number>(n);
  for (let i = 0; i < n; i++) {
    const idx = n <= 1 ? 0 : (i / (n - 1)) * (prev.length - 1);
    const lo = Math.floor(idx);
    const hi = Math.min(prev.length - 1, lo + 1);
    const f = idx - lo;
    out[i] = prev[lo] * (1 - f) + prev[hi] * f;
  }
  return out;
}

/** Writes `from + (to - from) * k` into `out` (all three the same length) and returns `out`. */
export function lerpInto(out: number[], from: readonly number[], to: readonly number[], k: number): number[] {
  const n = to.length;
  out.length = n;
  for (let i = 0; i < n; i++) {
    const a = i < from.length ? from[i] : to[i];
    out[i] = a + (to[i] - a) * k;
  }
  return out;
}
