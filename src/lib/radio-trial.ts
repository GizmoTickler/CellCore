/**
 * Keep-or-revert for radio changes (bands, network mode, cell lock, MBN, radio tuning), as the daemon runs it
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

/** The MBN state a carrier-configuration trial records ("" = none). */
export interface MbnSnapshot {
  autoSel: boolean;
  selected: string;
  activated: string;
}

/**
 * Where a trial stands in the daemon. MBN and tuning trials are judged only once in effect:
 * `restarting` (the modem restarts to load an MBN), then `settling` (the link gets its chance after
 * the restart or radio cycle), then `window` (the keep countdown). `reverting`: an MBN revert
 * restarted the modem and waits for it.
 */
export type TrialStage = "window" | "restarting" | "settling" | "reverting";

const STAGES: TrialStage[] = ["window", "restarting", "settling", "reverting"];

/** A change on trial, as `pendingRevert` in the REST answers, the bootstrap and the `radio_revert` frame. */
export interface PendingRevert {
  id: string;
  /** "bands", "mode", "cellLock", "mbn", "tuning". */
  what: string[];
  windowSecs: number;
  /**
   * Seconds to the revert (stage `window`, attempts 0), to the next revert attempt (attempts above
   * 0), or the most the daemon still waits for the modem or the link (other stages).
   */
  remainingSecs: number | null;
  stage: TrialStage;
  /** Unix seconds. */
  startedAt: number;
  deadlineAt: number;
  /** Reverts the modem refused so far. Above 0 the window is over and the daemon keeps retrying. */
  attempts: number;
  lastError: string;
  radio: Trial<RadioSnapshot> | null;
  cellLock: Trial<CellLockSnapshot> | null;
  mbn: Trial<MbnSnapshot> | null;
  /** Tuning fields by request name; `previous` holds exactly the fields `applied` sets. */
  tuning: Trial<Record<string, unknown>> | null;
  /** The tuning change was applied with a radio cycle (and its revert cycles too). */
  radioCycle: boolean;
  /** What could not be verified after applying: tuning field names, or "mbn". Always restored by a revert. */
  unverified: string[];
  verifyNote: string;
  /** Opaque revision token covering the persisted trial revision (never countdown ticks). */
  reviewToken: string | null;
  /** Monotonic persisted trial revision. */
  revision: number | null;
  /** True when modem work finished and only removing the rollback journal remains. */
  cleanupOnly: boolean;
  /** Decision that entered cleanup-only mode ("confirm" | "revert" | ""). */
  cleanupOutcome: string;
}

export type RevertOutcome = "confirmed" | "reverted" | "superseded" | "failed";

/** How the last trial ended. */
export interface LastRevert {
  id: string;
  outcome: RevertOutcome;
  /** "confirm", "cancel", "timeout" or "restartFailed". */
  reason: string;
  /** Unix seconds. */
  at: number;
  detail: string;
}

export interface RevertStatus {
  pendingRevert: PendingRevert | null;
  lastRevert: LastRevert | null;
  defaultConfirmSecs: number;
  recoveryBlocked?: boolean;
}

/** The window the console asks for. The daemon's default; long enough for a re-registration. */
export const DEFAULT_CONFIRM_SECS = 90;

/** Windows offered next to a radio change, within the daemon's 15..600 s (revert.rs). */
export const CONFIRM_WINDOWS = [15, 30, 60, 120, 180, 300, 600];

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
  const stage = STAGES.includes(o.stage as TrialStage) ? (o.stage as TrialStage) : "window";
  const strings = (v: unknown) => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);
  const reviewToken = str(o.reviewToken).trim() || null;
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
    stage,
    mbn: (obj(o.mbn) as Trial<MbnSnapshot> | null) ?? null,
    tuning: (obj(o.tuning) as Trial<Record<string, unknown>> | null) ?? null,
    radioCycle: o.radioCycle === true,
    unverified: strings(o.unverified),
    verifyNote: str(o.verifyNote),
    reviewToken,
    revision: num(o.revision),
    cleanupOnly: o.cleanupOnly === true,
    cleanupOutcome: str(o.cleanupOutcome),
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
  if (typeof o.recoveryBlocked === "boolean") out.recoveryBlocked = o.recoveryBlocked;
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
 * - `restarting`: the modem restarts to load the change; the countdown has not started.
 * - `settling`: the modem is back (or the radio was cycled); waiting for the link before the countdown.
 * - `counting`: the window runs; keep or revert.
 * - `due`: the window is over and the daemon is putting the previous setting back now.
 * - `retrying`: the modem refused the revert; the daemon tries again (countdown to the next try).
 * - `reverting`: the previous configuration is selected again and the modem restarts to load it.
 */
export type TrialPhase = "restarting" | "settling" | "counting" | "due" | "retrying" | "reverting";

export function trialPhase(p: PendingRevert, left: number): TrialPhase {
  if (p.stage === "reverting") return "reverting";
  if (p.stage === "restarting") return "restarting";
  if (p.stage === "settling") return "settling";
  if (p.attempts > 0) return "retrying";
  return left > 0 ? "counting" : "due";
}

/** Whether a phase is waiting on the modem or the link rather than counting down to a revert. */
export function phaseWaits(phase: TrialPhase): boolean {
  return phase === "restarting" || phase === "settling" || phase === "reverting";
}

/** "1:42", "0:05": the countdown as the keep-or-revert bar shows it. */
export function formatCountdown(secs: number): string {
  const s = Math.max(0, Math.floor(secs));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}

/** What is on trial, as a noun phrase: "band and network mode settings", "cell lock". */
export function trialSubject(what: string[]): string {
  if (what.includes("mbn")) return "carrier configuration";
  if (what.includes("tuning")) return "radio tuning settings";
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
      if (last.reason === "restartFailed")
        return { title: "Not applied", detail: `The modem could not be restarted to load the new ${subject}, so the previous selection was put back.`, tone: "warn" };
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
      detail: "Keep it or revert it first: the bar at the top of the page counts down until it is restored.",
    };
  }
  if (status === 502) {
    return { kind: "modem", title: "The modem did not take the change", detail: message || "The modem refused the request or did not answer. Nothing was changed." };
  }
  return { kind: "other", title: "The change was not applied", detail: message };
}

/**
 * Keep (confirmRadioRevert) refused because the cellular link is down: the daemon
 * answers 409 `code: link_down` with the reason, and keeps the change only with `force: true`.
 * Returns the reason, or null for any other answer.
 */
export function keepRefusedLinkDown(status: number, data?: Record<string, unknown>): string | null {
  if (status !== 409 || data?.code !== "link_down") return null;
  return typeof data.reason === "string" && data.reason ? data.reason : "link down";
}

/** The body of a Keep: includes reviewToken when reviewed, and force only after link-down warning. */
export function keepBody(force: boolean, reviewToken?: string | null): string {
  const payload: Record<string, unknown> = {};
  const tok = typeof reviewToken === "string" ? reviewToken.trim() : "";
  if (tok) payload.reviewToken = tok;
  if (force) payload.force = true;
  return JSON.stringify(payload);
}

/** The body of a Cancel/Revert: includes reviewToken when reviewed. */
export function cancelBody(reviewToken?: string | null): string {
  const tok = typeof reviewToken === "string" ? reviewToken.trim() : "";
  return JSON.stringify(tok ? { reviewToken: tok } : {});
}

/** Keep or Cancel refused because the pending trial changed while being reviewed (409 `code: trial_changed`). */
export function keepRefusedTrialChanged(status: number, data?: Record<string, unknown>): boolean {
  return status === 409 && data?.code === "trial_changed";
}

/** Keep refused because a revert already ran on the modem and only cleanup remains (409 `code: cleanup_only`). */
export function keepRefusedCleanupOnly(status: number, data?: Record<string, unknown>): boolean {
  return status === 409 && data?.code === "cleanup_only";
}

/** Post-write or cleanup storage failure (507 `code: rollback_storage`). */
export function rollbackStorageError(status: number, data?: Record<string, unknown>): boolean {
  return status === 507 && data?.code === "rollback_storage";
}

/** The bar's warning once Keep was refused for a down link. */
export function linkDownKeepText(reason: string, subject = "radio settings"): string {
  return `The cellular link is down (${reason}). Keeping these ${subject} would keep it down; let them revert unless you are sure.`;
}

/** Keep refused because the previous setting is already being restored (409 `code: reverting`). */
export function keepRefusedReverting(status: number, data?: Record<string, unknown>): boolean {
  return status === 409 && data?.code === "reverting";
}

/**
 * The bar's line for a trial that waits on the modem or the link. `left` is the most the daemon
 * still waits, in seconds.
 */
export function waitingText(phase: TrialPhase, subject: string, left: number): { title: string; detail: string } {
  const most = formatCountdown(left);
  switch (phase) {
    case "restarting":
      return {
        title: `Restarting the modem to load the new ${subject}…`,
        detail: `The keep countdown starts once the modem is back and the link has had its chance (waiting up to ${most}).`,
      };
    case "settling":
      return {
        title: `Waiting for the link with the new ${subject}…`,
        detail: `The keep countdown starts when the link is up, or in ${most} at the latest.`,
      };
    default:
      return {
        title: `Restoring the previous ${subject}…`,
        detail: `The modem is restarting to load it (waiting up to ${most}).`,
      };
  }
}

/** What a trial could not verify, in words (empty when everything was verified). */
export function unverifiedText(p: PendingRevert): string {
  if (p.unverified.length === 0) return "";
  const what = p.verifyNote || `not verified: ${p.unverified.join(", ")}`;
  return `${what[0].toUpperCase()}${what.slice(1)}. A revert puts these back too.`;
}

/**
 * Tuning fields a trial covers. The daemon lists them in the cellular tuning endpoint (`trial`);
 * this is the fallback for an older answer without that list.
 */
export const TUNING_TRIAL_NOT_COVERED = ["simSlot", "sarBackoffLockZero"];

/** Splits a tuning patch into what a trial covers and what it cannot (applied without one). */
export function tuningTrialSplit(patchKeys: string[], notCovered: string[] = TUNING_TRIAL_NOT_COVERED): { onTrial: string[]; notCovered: string[] } {
  return { onTrial: patchKeys.filter((k) => !notCovered.includes(k)), notCovered: patchKeys.filter((k) => notCovered.includes(k)) };
}

/** The body of a tuning change on trial; `radioCycle` (default on) puts it in effect during the window. */
export function withTuningTrial<T extends object>(body: T, radioCycle = true, confirmSecs?: number) {
  return withTrial({ ...body, radioCycle }, confirmSecs);
}

/** Whether the answer to a radio change carries a trial. False: the modem already had these settings. */
export function startedTrial(res: unknown): boolean {
  return parsePending(obj(res)?.pendingRevert) != null;
}

const SCS_CODES = [15, 30, 60, 120, 240];

/**
 * Subcarrier spacing in kHz from a survey row. Modem replies carry either kHz or the 3GPP code
 * 0..4; the two sets do not overlap, so both read safely. Null for anything else.
 */
export function scsKhz(raw: string | null | undefined): number | null {
  const t = (raw ?? "").trim();
  if (!/^\d+$/.test(t)) return null;
  const n = Number(t);
  return SCS_CODES.includes(n) ? n : (SCS_CODES[n] ?? null);
}

/** What a refused revert (cancel, HTTP 502) means: the daemon keeps trying by itself. */
export const REVERT_REFUSED_TEXT =
  "The modem refused to go back to the previous settings. The gateway keeps trying by itself; you can also keep the new settings.";
