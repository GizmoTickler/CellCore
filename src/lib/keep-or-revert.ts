/**
 * Keep-or-revert for changes that can cut the link (bands, network mode): after the change is
 * applied the owner has a fixed window to confirm it; without a confirmation the previous
 * settings are restored. Pure helpers, unit-tested with `node --test`.
 */

/** Long enough for the modem to re-register after a band or mode change (typically 15 to 40 s). */
export const KEEP_WINDOW_S = 120;

export function secondsLeft(startedAt: number, now: number, windowS = KEEP_WINDOW_S): number {
  return Math.max(0, windowS - Math.floor((now - startedAt) / 1000));
}

/**
 * How late the automatic restore may still fire. Timers stop while a phone is locked or a laptop
 * lid is closed; a restore that runs minutes or hours after the deadline would re-register the
 * modem unattended, possibly while it carries traffic. Past this slack the owner is asked instead.
 */
export const REVERT_SLACK_S = 10;

export type RevertPhase = "counting" | "due" | "missed";

/**
 * Where a pending confirmation stands: still counting down, at the deadline (restore now), or
 * past it by more than the slack (the page was suspended, closed or reloaded: ask, never act).
 * A clock that jumped backwards cannot be trusted either and is treated as missed.
 */
export function revertPhase(startedAt: number, now: number, windowS = KEEP_WINDOW_S, slackS = REVERT_SLACK_S): RevertPhase {
  const elapsed = (now - startedAt) / 1000;
  if (elapsed < -slackS) return "missed";
  if (elapsed < windowS) return "counting";
  return elapsed <= windowS + slackS ? "due" : "missed";
}

export interface BandSettings {
  lteBands: string[];
  nsaNr5gBands: string[];
  nr5gBands: string[];
  modePref: string;
  nr5gDisableMode: number;
}

/**
 * The settings to restore, or null when the previous state is not fully known. A partial revert
 * (bands without mode, or an empty band list read from a failed query) could strand the modem, so
 * it is refused rather than guessed.
 */
export function revertTarget(
  bands: { lteBands?: string[]; nsaNr5gBands?: string[]; nr5gBands?: string[] } | undefined,
  mode: { modePref?: string; nr5gDisableMode?: number } | undefined
): BandSettings | null {
  if (!bands || !mode) return null;
  if (!mode.modePref || mode.nr5gDisableMode == null) return null;
  const lteBands = bands.lteBands ?? [];
  const nsaNr5gBands = bands.nsaNr5gBands ?? [];
  const nr5gBands = bands.nr5gBands ?? [];
  if (lteBands.length + nsaNr5gBands.length + nr5gBands.length === 0) return null;
  return { lteBands, nsaNr5gBands, nr5gBands, modePref: mode.modePref, nr5gDisableMode: mode.nr5gDisableMode };
}

function sameSet(a: string[], b: string[]): boolean {
  if (a.length !== b.length) return false;
  const s = new Set(a);
  return b.every((x) => s.has(x));
}

/** True when applying `next` changes nothing, so no confirmation window is needed. */
export function sameBandSettings(a: BandSettings, b: BandSettings): boolean {
  return (
    a.modePref === b.modePref &&
    a.nr5gDisableMode === b.nr5gDisableMode &&
    sameSet(a.lteBands, b.lteBands) &&
    sameSet(a.nsaNr5gBands, b.nsaNr5gBands) &&
    sameSet(a.nr5gBands, b.nr5gBands)
  );
}

export interface PendingRevert {
  /** When the change was applied (ms since epoch). */
  startedAt: number;
  previous: BandSettings;
}

const isBandList = (v: unknown): v is string[] => Array.isArray(v) && v.every((x) => typeof x === "string");

/** Serialise a pending confirmation so it survives a reload of the tab. */
export function encodePending(p: PendingRevert): string {
  return JSON.stringify(p);
}

/** Parse a stored pending confirmation; anything malformed or incomplete is dropped, not guessed. */
export function decodePending(raw: string | null | undefined): PendingRevert | null {
  if (!raw) return null;
  let v: unknown;
  try {
    v = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!v || typeof v !== "object") return null;
  const { startedAt, previous } = v as { startedAt?: unknown; previous?: unknown };
  if (typeof startedAt !== "number" || !Number.isFinite(startedAt) || !previous || typeof previous !== "object") return null;
  const p = previous as Record<string, unknown>;
  if (!isBandList(p.lteBands) || !isBandList(p.nsaNr5gBands) || !isBandList(p.nr5gBands)) return null;
  if (typeof p.modePref !== "string" || !p.modePref || typeof p.nr5gDisableMode !== "number") return null;
  if (p.lteBands.length + p.nsaNr5gBands.length + p.nr5gBands.length === 0) return null;
  return {
    startedAt,
    previous: { lteBands: p.lteBands, nsaNr5gBands: p.nsaNr5gBands, nr5gBands: p.nr5gBands, modePref: p.modePref, nr5gDisableMode: p.nr5gDisableMode },
  };
}
