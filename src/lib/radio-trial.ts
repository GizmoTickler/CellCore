/**
 * Keep-or-revert for radio changes (bands, network mode, cell lock), as the daemon runs it
 * (docs/SAFETY.md): a change sent with `commitConfirm` is applied on trial, the daemon counts down
 * and puts the previous setting back unless the change is kept. The browser only shows the
 * countdown and sends keep (confirm) or revert (cancel); nothing here restores anything itself.
 *
 * Pure helpers, unit-tested with `node --test`.
 */

export interface RadioSnapshot {
  lteBands: string[];
  nsaNr5gBands: string[];
  nr5gBands: string[];
  modePref: string;
  nr5gDisableMode: number;
}

export interface CellLockSnapshot {
  lte: string;
  nr5g: string;
  ltePersist: boolean;
  nr5gPersist: boolean;
}

export interface Trial<T> {
  previous: T;
  applied: T;
  partial?: boolean;
}

/** A change on trial, as `pendingRevert` in the REST answers, the bootstrap and the `radio_revert` frame. */
export interface PendingRevert {
  id: string;
  /** "bands", "mode", "cellLock". */
  what: string[];
  windowSecs: number;
  /** Seconds to the revert (attempts 0) or to the next revert attempt (attempts above 0). */
  remainingSecs: number | null;
  /** Unix seconds. */
  startedAt: number;
  deadlineAt: number;
  /** Reverts the modem refused so far. Above 0 the window is over and the daemon keeps retrying. */
  attempts: number;
  lastError: string;
  radio: Trial<RadioSnapshot> | null;
  cellLock: Trial<CellLockSnapshot> | null;
}

export type RevertOutcome = "confirmed" | "reverted" | "superseded" | "failed";

/** How the last trial ended. */
export interface LastRevert {
  id: string;
  outcome: RevertOutcome;
  /** "confirm", "cancel" or "timeout". */
  reason: string;
  /** Unix seconds. */
  at: number;
  detail: string;
}

export interface RevertStatus {
  pendingRevert: PendingRevert | null;
  lastRevert: LastRevert | null;
  defaultConfirmSecs: number;
}

/** The window the console asks for. The daemon's default; long enough for a re-registration. */
export const DEFAULT_CONFIRM_SECS = 90;

const num = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) ? v : null);
const str = (v: unknown): string => (typeof v === "string" ? v : "");
const obj = (v: unknown): Record<string, unknown> | null => (v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null);

/** A `pendingRevert` value from the daemon, or null when it is null, absent or not usable. */
export function parsePending(v: unknown): PendingRevert | null {
  const o = obj(v);
  if (!o) return null;
  const id = str(o.id);
  const deadlineAt = num(o.deadlineAt);
  const remainingSecs = num(o.remainingSecs);
  // Without an id there is nothing to keep or cancel; without either clock there is no countdown.
  if (!id || (deadlineAt == null && remainingSecs == null)) return null;
  return {
    id,
    what: Array.isArray(o.what) ? o.what.filter((x): x is string => typeof x === "string") : [],
    windowSecs: num(o.windowSecs) ?? DEFAULT_CONFIRM_SECS,
    remainingSecs,
    startedAt: num(o.startedAt) ?? 0,
    deadlineAt: deadlineAt ?? 0,
    attempts: Math.max(0, num(o.attempts) ?? 0),
    lastError: str(o.lastError),
    radio: (obj(o.radio) as Trial<RadioSnapshot> | null) ?? null,
    cellLock: (obj(o.cellLock) as Trial<CellLockSnapshot> | null) ?? null,
  };
}

const OUTCOMES: RevertOutcome[] = ["confirmed", "reverted", "superseded", "failed"];

export function parseLast(v: unknown): LastRevert | null {
  const o = obj(v);
  if (!o) return null;
  const outcome = str(o.outcome) as RevertOutcome;
  if (!str(o.id) || !OUTCOMES.includes(outcome)) return null;
  return { id: str(o.id), outcome, reason: str(o.reason), at: num(o.at) ?? 0, detail: str(o.detail) };
}

/**
 * The parts of a revert status present in `v` (a REST answer, the bootstrap or a WS frame). A
 * field the payload does not carry is left out, so a partial payload never clears state it says
 * nothing about; an explicit `null` does clear it.
 */
export function parseStatus(v: unknown): Partial<RevertStatus> {
  const o = obj(v);
  if (!o) return {};
  const out: Partial<RevertStatus> = {};
  if ("pendingRevert" in o) out.pendingRevert = parsePending(o.pendingRevert);
  if ("lastRevert" in o) out.lastRevert = parseLast(o.lastRevert);
  const d = num(o.defaultConfirmSecs);
  if (d != null) out.defaultConfirmSecs = d;
  return out;
}

/**
 * When the countdown ends on this browser's clock (ms). `remainingSecs` is counted from the moment
 * the answer arrived, so a gateway whose clock is off (no NTP yet, common on a fresh modem) still
 * shows the right countdown; `deadlineAt` is the fallback for a payload without it.
 */
export function trialDeadlineMs(p: PendingRevert, receivedAtMs: number): number {
  if (p.remainingSecs != null) return receivedAtMs + p.remainingSecs * 1000;
  return p.deadlineAt * 1000;
}

export function secondsLeft(deadlineMs: number, nowMs: number): number {
  return Math.max(0, Math.ceil((deadlineMs - nowMs) / 1000));
}

/**
 * Where a trial stands:
 * - `counting`: the window runs; keep or revert.
 * - `due`: the window is over and the daemon is putting the previous setting back now.
 * - `retrying`: the modem refused the revert; the daemon tries again (countdown to the next try).
 */
export type TrialPhase = "counting" | "due" | "retrying";

export function trialPhase(p: PendingRevert, left: number): TrialPhase {
  if (p.attempts > 0) return "retrying";
  return left > 0 ? "counting" : "due";
}

/** "1:42", "0:05": the countdown as the keep-or-revert bar shows it. */
export function formatCountdown(secs: number): string {
  const s = Math.max(0, Math.floor(secs));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}

/** What is on trial, as a noun phrase: "band and network mode settings", "cell lock". */
export function trialSubject(what: string[]): string {
  const bands = what.includes("bands");
  const mode = what.includes("mode");
  const lock = what.includes("cellLock");
  const radio = bands && mode ? "band and network mode settings" : bands ? "band settings" : mode ? "network mode" : "";
  if (radio && lock) return `${radio} and cell lock`;
  if (lock) return "cell lock";
  return radio || "radio settings";
}

/**
 * The trial that just ended, when it is one this console was showing: the pending id it had is
 * gone and the daemon's `lastRevert` names it. Null otherwise (nothing ended, or the record is
 * about another, older trial).
 */
export function endedTrial(prevPendingId: string | null, next: Partial<RevertStatus>): LastRevert | null {
  if (!prevPendingId) return null;
  if (!("pendingRevert" in next)) return null;
  if (next.pendingRevert && next.pendingRevert.id === prevPendingId) return null;
  const last = next.lastRevert;
  return last && last.id === prevPendingId ? last : null;
}

/** How a trial ended, in words: a heading and one sentence. */
export function outcomeText(last: LastRevert, subject = "radio settings"): { title: string; detail: string; tone: "good" | "warn" | "bad" | "info" } {
  switch (last.outcome) {
    case "confirmed":
      return { title: "Change kept", detail: `The new ${subject} stay.`, tone: "good" };
    case "reverted":
      return last.reason === "timeout"
        ? { title: "Previous settings restored", detail: `The change was not kept in time, so the previous ${subject} were put back.`, tone: "warn" }
        : { title: "Reverted", detail: `The previous ${subject} are active again.`, tone: "info" };
    case "superseded":
      return {
        title: "Nothing was restored",
        detail: "The radio settings were changed again elsewhere (AT console, a profile or the scheduler) while the change was on trial, so they were left alone.",
        tone: "info",
      };
    default:
      return { title: "The previous settings were not restored", detail: last.detail || "The gateway could not put them back.", tone: "bad" };
  }
}

/**
 * The body of a radio change that asks for a trial window: `commitConfirm` (the daemon's default
 * window), or `confirmSeconds` when the caller picked a length.
 */
export function withTrial<T extends object>(body: T, confirmSecs?: number): T & { commitConfirm?: true; confirmSeconds?: number } {
  return confirmSecs != null ? { ...body, confirmSeconds: confirmSecs } : { ...body, commitConfirm: true };
}

/** The same for a query string (DELETE /cellular/cell-lock). */
export function withTrialQuery(path: string, confirmSecs?: number): string {
  return `${path}${path.includes("?") ? "&" : "?"}${confirmSecs != null ? `confirmSeconds=${confirmSecs}` : "commitConfirm=true"}`;
}

/**
 * What a refused radio change means for the person, from the HTTP status and the error body:
 * - 409 without `code: failover_active`: another change is on trial and must be kept or reverted first;
 * - 502: the modem refused or did not answer (nothing changed, or the daemon rolled it back);
 * - anything else: the daemon's own message.
 */
export function radioChangeError(status: number, message: string, data?: Record<string, unknown>): { kind: "trial-pending" | "modem" | "other"; title: string; detail: string } {
  if (status === 409 && data?.code !== "failover_active") {
    return {
      kind: "trial-pending",
      title: "Another change is on trial",
      detail: "Keep it or revert it first: the bar at the bottom of the page counts down until it is restored.",
    };
  }
  if (status === 502) {
    return { kind: "modem", title: "The modem did not take the change", detail: message || "The modem refused the request or did not answer. Nothing was changed." };
  }
  return { kind: "other", title: "The change was not applied", detail: message };
}

/**
 * Keep (POST /api/v1/cellular/revert/confirm) refused because the cellular link is down: the daemon
 * answers 409 `code: link_down` with the reason, and keeps the change only with `force: true`.
 * Returns the reason, or null for any other answer.
 */
export function keepRefusedLinkDown(status: number, data?: Record<string, unknown>): string | null {
  if (status !== 409 || data?.code !== "link_down") return null;
  return typeof data.reason === "string" && data.reason ? data.reason : "link down";
}

/** The body of a Keep: forced only after the person saw the link-down warning. */
export function keepBody(force: boolean): string {
  return JSON.stringify(force ? { force: true } : {});
}

/** The bar's warning once Keep was refused for a down link. */
export function linkDownKeepText(reason: string, subject = "radio settings"): string {
  return `The cellular link is down (${reason}). Keeping these ${subject} would keep it down; let them revert unless you are sure.`;
}

/** What a refused revert (cancel, HTTP 502) means: the daemon keeps trying by itself. */
export const REVERT_REFUSED_TEXT =
  "The modem refused to go back to the previous settings. The gateway keeps trying by itself; you can also keep the new settings.";
