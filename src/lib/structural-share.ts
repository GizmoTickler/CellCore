/**
 * Structural sharing for telemetry frames.
 *
 * The WebSocket replaces whole objects (the modem snapshot every second, the usage summary with
 * every traffic frame). Zustand selectors compare by identity, so without sharing every selector
 * that reads any part of the snapshot re-renders on every frame. `replaceEqualDeep` returns `prev`
 * (or the sub-objects of `prev`) wherever the new value is deeply equal, so unchanged parts keep
 * their identity and only the selectors whose data really changed fire.
 */
import type { ModemIdentity, ModemSnapshot, TimeAdvanceInfo } from "../types/cellcore";

function isPlainObject(v: unknown): v is Record<string, unknown> {
  if (v === null || typeof v !== "object") return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

/**
 * Return `next`, reusing `prev` and its sub-trees wherever they are deeply equal. Only plain
 * objects and arrays are walked; anything else is compared by identity (`Object.is`).
 */
export function replaceEqualDeep<T>(prev: unknown, next: T): T {
  if (Object.is(prev, next)) return prev as T;
  const arrays = Array.isArray(prev) && Array.isArray(next);
  if (!arrays && !(isPlainObject(prev) && isPlainObject(next))) return next;

  const prevObj = prev as Record<string, unknown>;
  const nextObj = next as unknown as Record<string, unknown>;
  const prevKeys = arrays ? null : Object.keys(prevObj);
  const nextKeys = arrays ? null : Object.keys(nextObj);
  const prevSize = arrays ? (prev as unknown[]).length : prevKeys!.length;
  const nextSize = arrays ? (next as unknown[]).length : nextKeys!.length;
  const copy: Record<string, unknown> | unknown[] = arrays ? new Array(nextSize) : {};
  let equalItems = 0;
  let reused = false;

  for (let i = 0; i < nextSize; i++) {
    const key = arrays ? i : nextKeys![i];
    const p = prevObj[key];
    const n = nextObj[key];
    const shared = replaceEqualDeep(p, n);
    (copy as Record<string | number, unknown>)[key] = shared;
    if (shared !== n) reused = true;
    if (shared === p && (arrays || Object.prototype.hasOwnProperty.call(prevObj, key))) equalItems++;
  }

  if (prevSize === nextSize && equalItems === prevSize) return prev as T;
  // Nothing from `prev` was reused: hand back `next` itself rather than an identical copy.
  return (reused ? copy : next) as T;
}

/**
 * Keys an `rf_snapshot` frame may leave out when they did not change since the previous frame.
 * An absent key means "keep the previous value". The daemon sends a complete frame at least every
 * 30 s and to every newly connected client, and `/api/v1/bootstrap` always carries the full snapshot.
 */
export const MODEM_DELTA_KEYS = ["identity", "thermals", "bearers", "timeAdvance"] as const;

const EMPTY_IDENTITY: ModemIdentity = {
  manufacturer: "",
  model: "",
  revision: "",
  rel: "",
  maskedImei: "",
  maskedIccid: "",
  maskedImsi: "",
  phoneNumber: "",
  simSlot: 0,
  // Unknown is treated as "radio on": a 0 here would raise a false "Radio is off" verdict until
  // the next complete frame (at most 30 s away) brings the real functionality level.
  cfun: 1,
  hasPreviousImei: false,
};
const EMPTY_TIME_ADVANCE: TimeAdvanceInfo = {};

function emptyDeltaValue(key: (typeof MODEM_DELTA_KEYS)[number]): unknown {
  switch (key) {
    case "identity":
      return { ...EMPTY_IDENTITY };
    case "timeAdvance":
      return { ...EMPTY_TIME_ADVANCE };
    case "thermals":
    case "bearers":
      return [];
  }
}

/**
 * Apply an `rf_snapshot` frame on top of the previous snapshot: keys the frame omits are kept from
 * `prev` (or filled with a safe empty value when there is no previous snapshot), then the result
 * is structurally shared with `prev`.
 */
export function mergeModemFrame(prev: ModemSnapshot | null, frame: Partial<ModemSnapshot>): ModemSnapshot {
  const merged = { ...frame } as Record<string, unknown>;
  for (const key of MODEM_DELTA_KEYS) {
    if (merged[key] !== undefined) continue;
    merged[key] = prev?.[key] ?? emptyDeltaValue(key);
  }
  return replaceEqualDeep(prev, merged as unknown as ModemSnapshot);
}
