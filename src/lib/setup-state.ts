/**
 * First-run guide and safe mode, as the daemon reports them (docs/SAFETY.md). Whether the guide is
 * due is the gateway's `setupRequired` marker on flash, from `auth/status` and the bootstrap; the
 * browser keeps nothing. Pure helpers, unit-tested with `node --test`.
 */

/**
 * `setupRequired` from a payload: true or false when the daemon says so, null when the payload
 * does not carry it (an older daemon, or a caller that is not signed in). Null never opens the guide.
 */
export function readSetupRequired(payload: unknown): boolean | null {
  if (!payload || typeof payload !== "object") return null;
  const v = (payload as Record<string, unknown>).setupRequired;
  return typeof v === "boolean" ? v : null;
}

export interface SetupGateInput {
  /** The daemon's marker (null: not known). */
  required: boolean | null;
  /** The console has its first data and a live connection to the gateway. */
  ready: boolean;
  /** The guide is open now. */
  open: boolean;
  /** The guide was already opened (or answered) on this page load; it is not pushed twice. */
  handled: boolean;
}

/** Whether to open the guide by itself now. */
export function shouldOpenSetup(s: SetupGateInput): boolean {
  return s.required === true && s.ready && !s.open && !s.handled;
}

/**
 * The body of POST /api/v1/system/setup/complete: nothing when the guide was finished,
 * `{ skipped: true }` when it was closed or dismissed before the end.
 */
export function setupCompleteBody(finished: boolean): string {
  return finished ? "{}" : JSON.stringify({ skipped: true });
}

export interface SafeModeStatus {
  active: boolean;
  abnormalExits: number;
  threshold: number;
  windowSecs: number;
  heldForUpgrade: boolean;
}

/**
 * `safeMode` from the bootstrap (an object) or `auth/status` (a boolean). Undefined when the
 * payload does not carry it, so a payload that says nothing never clears a known state.
 */
export function readSafeMode(payload: unknown): SafeModeStatus | undefined {
  if (!payload || typeof payload !== "object") return undefined;
  const v = (payload as Record<string, unknown>).safeMode;
  if (typeof v === "boolean") return { active: v, abnormalExits: 0, threshold: 4, windowSecs: 600, heldForUpgrade: false };
  if (!v || typeof v !== "object") return undefined;
  const o = v as Record<string, unknown>;
  const n = (x: unknown, d: number) => (typeof x === "number" && Number.isFinite(x) ? x : d);
  return {
    active: o.active === true,
    abnormalExits: n(o.abnormalExits, 0),
    threshold: n(o.threshold, 4),
    windowSecs: n(o.windowSecs, 600),
    heldForUpgrade: o.heldForUpgrade === true,
  };
}

/** Merges a newer report into a known one: a bare boolean keeps the counts already known. */
export function mergeSafeMode(prev: SafeModeStatus | null, next: SafeModeStatus | undefined): SafeModeStatus | null {
  if (next === undefined) return prev;
  if (prev && next.active === prev.active && next.abnormalExits === 0 && prev.abnormalExits > 0) return { ...next, abnormalExits: prev.abnormalExits };
  return next;
}

/** Why the gateway is in safe mode, in one sentence for the banner. */
export function safeModeReason(s: SafeModeStatus): string {
  const mins = Math.max(1, Math.round(s.windowSecs / 60));
  const exits = s.abnormalExits >= s.threshold ? s.abnormalExits : s.threshold;
  return `CellCore stopped unexpectedly ${exits} times in ${mins} min. Its data connection, VPN tunnels and certificate renewal are paused; the modem runs the connection.`;
}

/** Password rules shown in the guide and in Security; the daemon enforces its own as well. */
export function passwordProblems(next: string, confirm: string, current: string): string[] {
  const out: string[] = [];
  if (next.length < 8) out.push("Use at least 8 characters.");
  // An empty confirmation is a mismatch too: this password is also the SSH root password, and a
  // single unconfirmed typo locks the owner out.
  if (next && next !== confirm) out.push(confirm ? "The two entries do not match." : "Enter the new password a second time.");
  if (next && current && next === current) out.push("The new password is the same as the current one.");
  return out;
}
