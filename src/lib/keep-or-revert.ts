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
