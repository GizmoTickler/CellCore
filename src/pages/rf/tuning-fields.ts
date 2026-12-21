import type { RadioTuningState } from "@/types/cellcore";

/** Fields and limits of POST /api/v1/cellular/tuning (radio_tuning.rs). */
export type BoolKey =
  | "nrCaEnabled" | "lteCaEnabled" | "nr4mimoEnabled" | "lte4mimoEnabled" | "nrUl256qamFr1" | "nrUl256qamFr2" | "dssEnabled" | "nrdcEnabled"
  | "nrCdrxEnabled" | "lteCdrxEnabled" | "rrcInactiveEnabled" | "dataCentric" | "overheatIndEnabled" | "eventA3Enabled";
export type TextKey = "eventA3Offset" | "ratAcqOrder" | "lteBandPriority" | "nr5gBandPriority" | "nr5gPrefFreqList" | "nr5gEarfcnLock";

/** What the person changed and has not applied; a field that is absent shows the modem's value. */
export type TuningDraft = Partial<Record<BoolKey, boolean>> & Partial<Record<TextKey, string>>;

export interface BoolField {
  key: BoolKey;
  label: string;
  hint?: string;
}

export const CARRIER_FIELDS: BoolField[] = [
  { key: "nrCaEnabled", label: "5G carrier aggregation" },
  { key: "lteCaEnabled", label: "LTE carrier aggregation" },
  { key: "nr4mimoEnabled", label: "5G 4×4 MIMO" },
  { key: "lte4mimoEnabled", label: "LTE 4×4 MIMO" },
  { key: "nrUl256qamFr1", label: "5G uplink 256QAM, sub-6 GHz" },
  { key: "nrUl256qamFr2", label: "5G uplink 256QAM, mmWave" },
  { key: "dssEnabled", label: "Dynamic spectrum sharing", hint: "5G on carriers shared with LTE" },
  { key: "nrdcEnabled", label: "5G dual connectivity", hint: "Combines sub-6 GHz and mmWave cells" },
];

export const POWER_FIELDS: BoolField[] = [
  { key: "nrCdrxEnabled", label: "5G connected-mode sleep", hint: "C-DRX: saves power, adds latency" },
  { key: "lteCdrxEnabled", label: "LTE connected-mode sleep", hint: "C-DRX: saves power, adds latency" },
  { key: "rrcInactiveEnabled", label: "RRC inactive state", hint: "Faster return from idle" },
  { key: "dataCentric", label: "Data-centric device", hint: "Off registers as voice-centric" },
  { key: "overheatIndEnabled", label: "Report overheating to the network", hint: "Lets the cell lower the load" },
];

const LABELS: Record<TextKey | "eventA3Enabled", string> = {
  eventA3Enabled: "Custom handover offset",
  eventA3Offset: "Offset",
  ratAcqOrder: "Search order",
  lteBandPriority: "LTE band priority",
  nr5gBandPriority: "5G band priority",
  nr5gPrefFreqList: "Preferred 5G channels",
  nr5gEarfcnLock: "5G channel lock",
};

export const fieldLabel = (key: string): string =>
  [...CARRIER_FIELDS, ...POWER_FIELDS].find((f) => f.key === key)?.label ??
  LABELS[key as TextKey] ??
  ({ simSlot: "SIM slot", sarBackoffLockZero: "SAR backoff" } as Record<string, string>)[key] ??
  key;

/** RM551E-GL has no WCDMA, so it is not offered. */
export const RAT_ORDERS = [
  { value: "NR5G:LTE", label: "5G, then LTE" },
  { value: "LTE:NR5G", label: "LTE, then 5G" },
];

const splitList = (t: string) => t.split(/[\s,;]+/).filter(Boolean);

function parseBands(text: string): string[] | string {
  const out = splitList(text).map((b) => b.replace(/^[nb]/i, ""));
  if (out.length > 16) return "At most 16 bands";
  for (const b of out) if (!/^\d{1,3}$/.test(b) || Number(b) < 1 || Number(b) > 261) return `${b} is not a band number (1 to 261)`;
  const nums = out.map((b) => String(Number(b)));
  return new Set(nums).size === nums.length ? nums : "A band is listed twice";
}

export function parseArfcns(text: string): string[] | string {
  const out = splitList(text);
  if (out.length > 32) return "At most 32 channels";
  const seen = new Set<number>();
  for (const item of out) {
    const m = /^(\d+)(?::(\d+))?$/.exec(item);
    const n = m ? Number(m[1]) : 0;
    if (!m || n < 1 || n > 3_279_165) return `${item} is not an NR-ARFCN (1 to 3279165)`;
    if (m[2] && ![15, 30, 60, 120].includes(Number(m[2]))) return `${item}: spacing must be 15, 30, 60 or 120 kHz`;
    if (seen.has(n)) return `${n} is listed twice`;
    seen.add(n);
  }
  return out;
}

export function savedText(cur: RadioTuningState | undefined, key: TextKey): string {
  const v = cur?.[key];
  return Array.isArray(v) ? v.join(", ") : v == null ? "" : String(v);
}

/** The request for a draft: only fields that differ from the modem's, with what is wrong with the rest. */
export function tuningPatch(draft: TuningDraft, cur: RadioTuningState | undefined) {
  const patch: Record<string, unknown> = {};
  const errors: Partial<Record<TextKey, string>> = {};
  for (const [k, v] of Object.entries(draft)) {
    const key = k as keyof TuningDraft;
    if (typeof v === "boolean") {
      if (v !== cur?.[key]) patch[key] = v;
      continue;
    }
    const tk = key as TextKey;
    if (v == null || v.trim() === savedText(cur, tk)) continue;
    if (tk === "ratAcqOrder") patch[tk] = v;
    else if (tk === "eventA3Offset") {
      const n = Number(v);
      if (!/^-?\d+$/.test(v.trim()) || Math.abs(n) > 30) errors[tk] = "Enter a whole number from -30 to 30";
      else patch[tk] = n;
    } else {
      const list = tk === "lteBandPriority" || tk === "nr5gBandPriority" ? parseBands(v) : parseArfcns(v);
      if (typeof list === "string") errors[tk] = list;
      else if (list.join(", ") !== savedText(cur, tk)) patch[tk] = list;
    }
  }
  return { patch, errors, count: Object.keys(patch).length + Object.keys(errors).length };
}
