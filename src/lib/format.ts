/**
 * Number and unit formatting used across the console. One place decides units, rounding and the
 * "no data" marker so pages cannot drift apart.
 *
 * Pure module: no DOM, no React, no store access (unit-tested with `node --test`).
 */

/** Shown wherever the gateway reported nothing. Never substitute a plausible-looking value. */
export const NO_DATA = "—";

function usable(v: number | null | undefined): v is number {
  return v != null && Number.isFinite(v);
}

/**
 * A signed reading for display: a true minus sign (U+2212), never a hyphen, and the no-data
 * marker when there is no reading. `fmtSigned(-75)` is "−75"; `fmtSigned(3, { plus: true })` is "+3".
 */
export function fmtSigned(n: number | null | undefined, opts: { decimals?: number; plus?: boolean } = {}): string {
  if (!usable(n)) return NO_DATA;
  const abs = Math.abs(n).toFixed(opts.decimals ?? 0);
  const zero = Number(abs) === 0;
  return `${n < 0 && !zero ? "\u2212" : opts.plus && !zero ? "+" : ""}${abs}`;
}

/** Three significant figures without trailing zeros: 842, 84.2, 8.42, 0.5. */
export function sig3(n: number): string {
  const abs = Math.abs(n);
  if (abs >= 100) return String(Math.round(n));
  if (abs >= 10) return String(Math.round(n * 10) / 10);
  return String(Math.round(n * 100) / 100);
}

export interface RateParts {
  /** Numeric part as text, or the no-data marker. */
  value: string;
  /** Numeric part, or null when there is no reading. */
  num: number | null;
  decimals: number;
  unit: string;
}

/** Bit rate split into number and unit so the number can animate separately. */
export function bitrateParts(bitsPerSec: number | null | undefined): RateParts {
  if (!usable(bitsPerSec) || bitsPerSec < 0) return { value: NO_DATA, num: null, decimals: 0, unit: "" };
  let scaled = bitsPerSec;
  let unit = "bps";
  if (bitsPerSec >= 999_500_000) {
    scaled = bitsPerSec / 1_000_000_000;
    unit = "Gbps";
  } else if (bitsPerSec >= 999_500) {
    scaled = bitsPerSec / 1_000_000;
    unit = "Mbps";
  } else if (bitsPerSec >= 1_000) {
    scaled = bitsPerSec / 1_000;
    unit = "kbps";
  }
  const value = unit === "bps" ? String(Math.round(scaled)) : sig3(scaled);
  const dot = value.indexOf(".");
  return { value, num: Number(value), decimals: dot >= 0 ? value.length - dot - 1 : 0, unit };
}

/** "842 Mbps", "84.2 Mbps", "8.42 Mbps", "512 kbps", "0 bps"; the no-data marker for a missing reading. */
export function formatBitrate(bitsPerSec: number | null | undefined): string {
  const p = bitrateParts(bitsPerSec);
  return p.num == null ? NO_DATA : `${p.value} ${p.unit}`;
}

/** Megabit rate from a speed test, three significant figures. */
export function formatMbps(mbps: number | null | undefined): string {
  return usable(mbps) && mbps >= 0 ? sig3(mbps) : NO_DATA;
}

const DECIMAL_UNITS = ["B", "kB", "MB", "GB", "TB"] as const;
const BINARY_UNITS = ["B", "KiB", "MiB", "GiB", "TiB"] as const;

function scaleBytes(bytes: number, base: number, units: readonly string[], decimals: number): string {
  if (bytes < 1) return `0 ${units[0]}`;
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(base)), units.length - 1);
  return `${(bytes / Math.pow(base, i)).toFixed(i === 0 ? 0 : decimals)} ${units[i]}`;
}

/**
 * Data volume in decimal units (kB, MB, GB), the units carriers bill in. Use this for usage,
 * quotas and transfer totals.
 */
export function formatBytes(bytes: number | null | undefined, decimals = 2): string {
  if (!usable(bytes) || bytes < 0) return NO_DATA;
  return scaleBytes(bytes, 1000, DECIMAL_UNITS, decimals);
}

/** Memory and storage sizes in binary units (KiB, MiB, GiB), as the kernel reports them. */
export function formatBinaryBytes(bytes: number | null | undefined, decimals = 1): string {
  if (!usable(bytes) || bytes < 0) return NO_DATA;
  return scaleBytes(bytes, 1024, BINARY_UNITS, decimals);
}

export const GB = 1_000_000_000;
export const GIB = 1024 * 1024 * 1024;

/** A plan cap typed in GB, as bytes. */
export function gbToBytes(gb: number): number {
  return Math.round(gb * GB);
}

/**
 * The number to show in a "GB" field for a stored cap. Caps saved by older versions were stored
 * as binary gibibytes although owners typed their plan's GB figure; a whole number of GiB is
 * therefore shown as the same number of GB (`legacyBinary: true`) so the field reads what the
 * owner typed, and saving again stores real decimal bytes.
 */
export function quotaBytesToGbField(bytes: number | null | undefined): { gb: number | null; legacyBinary: boolean } {
  if (!usable(bytes) || bytes <= 0) return { gb: null, legacyBinary: false };
  if (bytes % GB === 0) return { gb: bytes / GB, legacyBinary: false };
  if (bytes % GIB === 0) return { gb: bytes / GIB, legacyBinary: true };
  return { gb: Math.round((bytes / GB) * 100) / 100, legacyBinary: false };
}

/** A plan cap the way the owner typed it: "100 GB" for a cap stored as 100 GB or as 100 GiB. */
export function formatPlan(bytes: number | null | undefined): string {
  const { gb } = quotaBytesToGbField(bytes);
  return gb == null ? NO_DATA : `${gb} GB`;
}

export type TemperatureUnit = "celsius" | "fahrenheit";

/** "54 °C" or "129.2 °F", always with a space before the unit. */
export function formatTemp(celsius: number | null | undefined, unit: TemperatureUnit = "celsius"): string {
  if (!usable(celsius)) return NO_DATA;
  if (unit === "fahrenheit") return `${Math.round(((celsius * 9) / 5 + 32) * 10) / 10} °F`;
  return `${Math.round(celsius * 10) / 10} °C`;
}

/** A reading with its unit, or the no-data marker: `withUnit(-92, "dBm")` is "-92 dBm". */
export function withUnit(value: number | null | undefined, unit: string, decimals?: number): string {
  if (!usable(value)) return NO_DATA;
  const text = decimals == null ? String(value) : value.toFixed(decimals);
  return `${text} ${unit}`;
}

/** Elapsed or remaining time at two units of precision: "3d 4h", "23h 23m", "41m 5s", "12s". */
export function formatDuration(seconds: number | null | undefined): string {
  if (!usable(seconds) || seconds < 0) return NO_DATA;
  const s = Math.floor(seconds);
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  const rem = s % 60;
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${rem}s`;
  return `${rem}s`;
}

/** A share: "52%", no space, whole numbers unless `decimals` says otherwise. */
export function formatPercent(pct: number | null | undefined, decimals = 0): string {
  if (!usable(pct)) return NO_DATA;
  return `${pct.toFixed(decimals)}%`;
}

/** Ethernet link speed from megabits per second, or from the driver's "2500Mb/s": "2.5 Gb/s", "100 Mb/s". */
export function formatLinkSpeed(speed: number | string | null | undefined): string {
  const mbps = typeof speed === "string" ? Number.parseFloat(speed) : speed;
  if (!usable(mbps) || mbps <= 0) return NO_DATA;
  return mbps >= 1000 ? `${Math.round(mbps / 100) / 10} Gb/s` : `${Math.round(mbps)} Mb/s`;
}

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"] as const;
const two = (n: number) => String(n).padStart(2, "0");

function toDate(when: number | Date | null | undefined): Date | null {
  if (when instanceof Date) return Number.isFinite(when.getTime()) ? when : null;
  if (!usable(when) || when <= 0) return null;
  // Unix seconds or milliseconds: anything past the year 2286 in seconds is milliseconds.
  return new Date(when > 1e11 ? when : when * 1000);
}

/** Wall-clock time, 24-hour: "18:59" ("18:59:07" with `seconds`). Takes unix seconds, ms or a Date. */
export function formatClock(when: number | Date | null | undefined, seconds = false): string {
  const d = toDate(when);
  if (!d) return NO_DATA;
  return `${two(d.getHours())}:${two(d.getMinutes())}${seconds ? `:${two(d.getSeconds())}` : ""}`;
}

/** A calendar day: "4 Dec", with the year when it is not the current one ("4 Dec 2025"). */
export function formatDate(when: number | Date | null | undefined, now: Date = new Date()): string {
  const d = toDate(when);
  if (!d) return NO_DATA;
  return `${d.getDate()} ${MONTHS[d.getMonth()]}${d.getFullYear() === now.getFullYear() ? "" : ` ${d.getFullYear()}`}`;
}

/** A day key from the daemon ("2026-11-22") as "22 Nov"; anything else comes back unchanged. */
export function formatDayKey(key: string | null | undefined): string {
  const m = /^(\d{4})-(\d{2})-(\d{2})/.exec(key ?? "");
  return m ? `${+m[3]} ${MONTHS[+m[2] - 1]}` : (key ?? NO_DATA);
}

/** The one date-and-time form: "4 Dec 18:59". */
export function formatDateTime(when: number | Date | null | undefined, now: Date = new Date()): string {
  const d = toDate(when);
  if (!d) return NO_DATA;
  return `${formatDate(d, now)} ${formatClock(d)}`;
}

/**
 * When something happened. Relative while it is under an hour old ("just now", "12 s ago",
 * "5 min ago"), the date and time after that ("4 Dec 18:59").
 */
export function formatWhen(when: number | Date | null | undefined, nowMs: number = Date.now()): string {
  const d = toDate(when);
  if (!d) return NO_DATA;
  const age = Math.round((nowMs - d.getTime()) / 1000);
  if (age < 0 || age >= 3600) return formatDateTime(d, new Date(nowMs));
  if (age < 5) return "just now";
  if (age < 60) return `${age} s ago`;
  return `${Math.round(age / 60)} min ago`;
}

/** `formatWhen` for a caller that only knows how many seconds have passed. */
export function formatAgo(elapsedSecs: number | null | undefined, nowMs: number = Date.now()): string {
  if (!usable(elapsedSecs) || elapsedSecs < 0) return NO_DATA;
  return formatWhen(new Date(nowMs - elapsedSecs * 1000), nowMs);
}

const UNIT_RE = /^(.*\d)\s(ms|s|min|h|days?|dBm|dB|[kMG]?Hz|[kMG]?bps|[MG]b\/s|[kMGT]?B|[KMGT]iB|°[CF]|mV|V|mA|W|km|mi|m|ft|packets|addresses)$/;

/** Splits "31 ms" into its figure and unit so they can be set in different faces. */
export function splitUnit(text: string): { value: string; unit: string } {
  const m = UNIT_RE.exec(text);
  return m ? { value: m[1], unit: m[2] } : { value: text, unit: "" };
}
