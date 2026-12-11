import type { MbnProfile, TempSensor } from "../../types/cellcore";
import { cleanAtLines, splitCsvFields, toFloat, toInt, unquote } from "./at.ts";

export function parse3gppRel(resp: string): string {
  for (const line of cleanAtLines(resp)) {
    if (line.includes('"3gpp_rel"') || line.startsWith("+QNWCFG:")) {
      const f = splitCsvFields(line.replace(/^\+QNWCFG:\s*/, ""));
      const token = unquote(f[1] ?? "");
      const m = token.match(/R?(\d+)/i);
      if (m) return `3GPP Rel-${m[1]}`;
    }
    const stripped = line.replace(/"3gpp_rel"/gi, "");
    const m2 = stripped.match(/R?(\d+)/i);
    if (m2) return `3GPP Rel-${m2[1]}`;
  }
  return "N/A";
}

export interface ParsedTimeAdvance {
  nr5gRaw: number | null;
  nr5gSteps: number | null;
  nr5gMeters: number | null;
  lteTa: number | null;
  lteMeters: number | null;
  activeMeters: number | null;
}

export function parseTimeAdvance(lteResp: string, nr5gResp: string): ParsedTimeAdvance {
  let nr5gRaw: number | null = null;
  let nr5gSteps: number | null = null;
  let nr5gMeters: number | null = null;

  for (const line of cleanAtLines(nr5gResp)) {
    if (!line.includes("nr5g_time_advance")) continue;
    const f = splitCsvFields(line.replace(/^\+QNWCFG:\s*/, ""));
    const valid = toInt(f[1]);
    const raw = toInt(f[2]);
    if (valid === 1 && raw != null && raw >= 0 && raw < 20000000) {
      nr5gRaw = raw;
      // SDX75 nr5g_time_advance returns Tc units (Tc = 1/(480000*4096) s; d = raw * c * Tc / 2)
      nr5gMeters = Math.round(raw * 0.07624);
      nr5gSteps = Math.round(raw / 512);
      break;
    }
  }

  let lteTa: number | null = null;
  let lteMeters: number | null = null;
  for (const line of cleanAtLines(lteResp)) {
    if (!line.includes("lte_time_advance")) continue;
    const f = splitCsvFields(line.replace(/^\+QNWCFG:\s*/, ""));
    const valid = f.length >= 3 ? toInt(f[1]) : 1;
    const ta = toInt(f.length >= 3 ? f[2] : f[1]);
    if (valid === 1 && ta != null && ta >= 0 && ta < 65535) {
      lteTa = ta;
      lteMeters = Math.round(ta * 78.12);
      break;
    }
  }

  return {
    nr5gRaw,
    nr5gSteps,
    nr5gMeters,
    lteTa,
    lteMeters,
    activeMeters: nr5gMeters ?? lteMeters ?? null,
  };
}

export function formatDistanceValue(meters: number | null, unit: "mi" | "km" = "mi"): string {
  if (meters == null || !Number.isFinite(meters) || meters < 0) return "--";
  if (unit === "km") {
    const km = meters / 1000;
    return `${km < 10 ? km.toFixed(2) : km.toFixed(1)} km`;
  }
  const miles = meters / 1609.344;
  return `${miles < 10 ? miles.toFixed(2) : miles.toFixed(1)} mi`;
}

export function parseTempSensors(resp: string): TempSensor[] {
  const out: TempSensor[] = [];
  for (const line of cleanAtLines(resp)) {
    if (!line.startsWith("+QTEMP:")) continue;
    const f = splitCsvFields(line.replace(/^\+QTEMP:\s*/, ""));
    const sensor = unquote(f[0]);
    const celsius = toFloat(f[1]);
    if (sensor && celsius != null && celsius > -40 && celsius < 150) {
      out.push({ sensor, celsius });
    }
  }
  return out;
}

export function parseMbnList(resp: string): MbnProfile[] {
  const out: MbnProfile[] = [];
  for (const line of cleanAtLines(resp)) {
    if (!line.startsWith("+QMBNCFG:")) continue;
    const f = splitCsvFields(line.replace(/^\+QMBNCFG:\s*/, ""));
    if (unquote(f[0]).toLowerCase() !== "list") continue;
    const index = toInt(f[1]);
    const selected = toInt(f[2]) === 1;
    const activated = toInt(f[3]) === 1;
    const name = unquote(f[4]);
    const version = unquote(f[5]);
    const date = unquote(f[6]);
    if (index != null && name) {
      out.push({ index, selected, activated, name, version, date });
    }
  }
  return out;
}

export function parseQspnOperator(resp: string): string {
  for (const line of cleanAtLines(resp)) {
    if (!line.startsWith("+QSPN:")) continue;
    const f = splitCsvFields(line.replace(/^\+QSPN:\s*/, ""));
    const full = unquote(f[0]);
    const shortName = unquote(f[1]);
    if (full || shortName) return full || shortName;
  }
  return "";
}

export function parseRegState(resp: string): { stat: number | null; label: string; tac?: string; cellId?: string } {
  for (const line of cleanAtLines(resp)) {
    const m = line.match(/^\+C(?:5G|E|G)?REG:\s*(.+)$/);
    if (!m) continue;
    const f = splitCsvFields(m[1]);
    const stat = f.length >= 2 && Number(unquote(f[0])) <= 2 && Number(unquote(f[1])) <= 11 ? toInt(f[1]) : toInt(f[0]);
    const labels: Record<number, string> = {
      0: "Not Registered",
      1: "Registered (Home)",
      2: "Searching",
      3: "Denied",
      4: "Unknown",
      5: "Registered (Roaming)",
    };
    return {
      stat,
      label: stat != null ? labels[stat] ?? `State ${stat}` : "Unknown",
      tac: unquote(f[2]),
      cellId: unquote(f[3]),
    };
  }
  return { stat: null, label: "Unknown" };
}

export const SMS_UNKNOWN_TIME = "unknown time";

/**
 * Normalise an SMS time stamp to "YYYY-MM-DD hh:mm:ss". Accepts the daemon's format and the
 * modem's text-mode "yy/MM/dd,hh:mm:ss". Anything else (empty, corrupt SCTS) is SMS_UNKNOWN_TIME,
 * never a made-up date.
 */
export function parseSmsTimestamp(raw: string | null | undefined): string {
  const s = String(raw ?? "").trim();
  let y: number, mo: number, d: number, time: string;
  let m = s.match(/^(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2}):(\d{2})$/);
  if (m) {
    [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
    time = `${m[4]}:${m[5]}:${m[6]}`;
  } else if ((m = s.match(/^"?(\d{2})\/(\d{2})\/(\d{2}),(\d{2}):(\d{2}):(\d{2})/))) {
    [y, mo, d] = [2000 + Number(m[1]), Number(m[2]), Number(m[3])];
    time = `${m[4]}:${m[5]}:${m[6]}`;
  } else {
    return SMS_UNKNOWN_TIME;
  }
  const [hh, mm, ss] = time.split(":").map(Number);
  if (mo < 1 || mo > 12 || d < 1 || d > 31 || hh > 23 || mm > 59 || ss > 59) return SMS_UNKNOWN_TIME;
  return `${y}-${String(mo).padStart(2, "0")}-${String(d).padStart(2, "0")} ${time}`;
}
