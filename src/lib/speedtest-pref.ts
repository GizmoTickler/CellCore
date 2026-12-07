/** Which servers a speed test runs against, remembered in this browser. */
export type SpeedtestEngine = "cloudflare" | "ookla";

export interface SpeedtestPref {
  engine: SpeedtestEngine;
  /** An Ookla server number, or null for the lowest-latency nearby server. */
  serverId: number | null;
}

const KEY = "cellcore.speedtest";
export const DEFAULT_SPEEDTEST_PREF: SpeedtestPref = { engine: "cloudflare", serverId: null };

/** A stored value back to a preference; anything unexpected means the default. */
export function normalizeSpeedtestPref(raw: unknown): SpeedtestPref {
  if (!raw || typeof raw !== "object") return DEFAULT_SPEEDTEST_PREF;
  const r = raw as { engine?: unknown; serverId?: unknown };
  if (r.engine !== "ookla") return DEFAULT_SPEEDTEST_PREF;
  const id = typeof r.serverId === "number" && Number.isSafeInteger(r.serverId) && r.serverId > 0 ? r.serverId : null;
  return { engine: "ookla", serverId: id };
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
  const n = normalizeSpeedtestPref(p);
  if (n.engine !== "ookla") return "{}";
  return JSON.stringify(n.serverId != null ? { engine: "ookla", serverId: n.serverId } : { engine: "ookla" });
}
