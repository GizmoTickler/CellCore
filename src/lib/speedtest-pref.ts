/** Which servers a speed test runs against, remembered in this browser. */
export type SpeedtestEngine = "cloudflare" | "mlab";

export interface SpeedtestPref {
  engine: SpeedtestEngine;
}

const KEY = "cellcore.speedtest";
export const DEFAULT_SPEEDTEST_PREF: SpeedtestPref = { engine: "cloudflare" };

/** A stored value back to a preference; anything else (including the retired "ookla") is the default. */
export function normalizeSpeedtestPref(raw: unknown): SpeedtestPref {
  if (!raw || typeof raw !== "object") return DEFAULT_SPEEDTEST_PREF;
  return (raw as { engine?: unknown }).engine === "mlab" ? { engine: "mlab" } : DEFAULT_SPEEDTEST_PREF;
}

export function loadSpeedtestPref(): SpeedtestPref {
  try {
    const s = globalThis.localStorage?.getItem(KEY);
    return s ? normalizeSpeedtestPref(JSON.parse(s)) : DEFAULT_SPEEDTEST_PREF;
  } catch {
    return DEFAULT_SPEEDTEST_PREF;
  }
}

export function saveSpeedtestPref(p: SpeedtestPref): void {
  try {
    globalThis.localStorage?.setItem(KEY, JSON.stringify(normalizeSpeedtestPref(p)));
  } catch {
    /* private mode: the choice lasts for this page only */
  }
}

/** The body for POST /api/v1/speedtest/start. */
export function speedtestStartBody(p: SpeedtestPref = loadSpeedtestPref()): string {
  return normalizeSpeedtestPref(p).engine === "mlab" ? '{"engine":"mlab"}' : "{}";
}
