/**
 * State machine for "the gateway is about to drop this connection" (reboot, update, slot switch).
 * Fed one probe result at a time; pure, so it is unit-tested with `node --test`.
 *
 *   waiting  the action was accepted; the gateway still answers
 *   down     probes fail: it is restarting
 *   back     it answers again (after having been down, or after the grace period)
 *   timeout  it has not come back within the expected window
 */
export type ReconnectPhase = "waiting" | "down" | "back" | "timeout";

export interface ReconnectProgress {
  phase: ReconnectPhase;
  startedAt: number;
  /** When the gateway was first seen down, if it was. */
  downAt: number | null;
}

export interface ReconnectLimits {
  /**
   * If the gateway never stops answering for this long, treat it as already back: a restart can be
   * faster than the probe interval, or the action did not need one.
   */
  graceMs: number;
  /** Give up waiting (and say so) after this long. */
  timeoutMs: number;
}

export const DEFAULT_LIMITS: ReconnectLimits = { graceMs: 45_000, timeoutMs: 300_000 };
export const PROBE_INTERVAL_MS = 2_000;

/**
 * `alreadyDown`: the caller handed over because its own polling found the gateway gone (an update
 * restarting the service), so the first answer means it is back, with no grace period to sit out.
 */
export function startReconnect(now: number, alreadyDown = false): ReconnectProgress {
  return alreadyDown ? { phase: "down", startedAt: now, downAt: now } : { phase: "waiting", startedAt: now, downAt: null };
}

export function advanceReconnect(
  p: ReconnectProgress,
  probeOk: boolean,
  now: number,
  limits: ReconnectLimits = DEFAULT_LIMITS
): ReconnectProgress {
  if (p.phase === "back") return p;
  const elapsed = now - p.startedAt;
  if (probeOk) {
    if (p.downAt != null) return { ...p, phase: "back" };
    if (elapsed >= limits.graceMs) return { ...p, phase: "back" };
    return p.phase === "timeout" ? { ...p, phase: "back" } : p;
  }
  if (elapsed >= limits.timeoutMs) return { ...p, phase: "timeout", downAt: p.downAt ?? now };
  return { ...p, phase: "down", downAt: p.downAt ?? now };
}
