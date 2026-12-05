/**
 * When may the telemetry socket be closed because nobody is looking?
 *
 * A hidden tab that keeps its WebSocket open makes the browser parse and render every frame and
 * keeps the gateway building frames for a client that shows nothing. After a grace period the
 * socket is paused; it resumes (and re-hydrates) when the tab is visible again. Work that must
 * keep streaming in the background is exempt.
 *
 * Pure module (unit-tested with `node --test`).
 */

/** Grace period before a hidden tab's socket is paused. Covers quick app or tab switches. */
export const HIDDEN_PAUSE_AFTER_MS = 20_000;
/** A socket that delivered a frame this recently is healthy; a wake-up does not need a re-hydrate. */
export const FRESH_FRAME_MS = 3_000;

export interface BackgroundWork {
  speedtestRunning: boolean;
  /** Antenna Aim holds a fast-RF lease while its view is open. */
  alignActive: boolean;
  /** An update, reboot or other tracked gateway action is in flight. */
  gatewayActionPending: boolean;
}

export function mayPauseWhenHidden(work: BackgroundWork): boolean {
  return !work.speedtestRunning && !work.alignActive && !work.gatewayActionPending;
}

export type WakeAction = "none" | "reconnect" | "redial" | "rehydrate";

/**
 * What to do when the tab becomes visible or the browser comes back online.
 * - no socket: reconnect (the connect path hydrates);
 * - open but silent or stale: redial and hydrate;
 * - open and fresh: nothing, the stream is already current.
 */
export function wakeAction(state: {
  socketOpen: boolean;
  socketConnecting: boolean;
  stale: boolean;
  frameAgeMs: number;
  staleAfterMs: number;
}): WakeAction {
  if (!state.socketOpen && !state.socketConnecting) return "reconnect";
  if (state.socketConnecting) return "none";
  if (state.stale || state.frameAgeMs > state.staleAfterMs) return "redial";
  if (state.frameAgeMs > FRESH_FRAME_MS) return "rehydrate";
  return "none";
}
