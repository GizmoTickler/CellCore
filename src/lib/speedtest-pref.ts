/** Which servers a speed test runs against, remembered in this browser. */
export type SpeedtestEngine = "cloudflare" | "cloudflare-http" | "mlab";

export interface SpeedtestPref {
  engine: SpeedtestEngine;
}

const KEY = "cellcore.speedtest";
export const DEFAULT_SPEEDTEST_PREF: SpeedtestPref = { engine: "cloudflare" };

/** A stored value back to a preference; anything else (including the retired "ookla") is the default. */
export function normalizeSpeedtestPref(raw: unknown): SpeedtestPref {
  if (!raw || typeof raw !== "object") return DEFAULT_SPEEDTEST_PREF;
  const { engine } = raw as { engine?: unknown };
  return engine === "mlab" || engine === "cloudflare-http" ? { engine } : DEFAULT_SPEEDTEST_PREF;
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
  const { engine } = normalizeSpeedtestPref(p);
  return engine === "cloudflare" ? "{}" : JSON.stringify({ engine });
}
