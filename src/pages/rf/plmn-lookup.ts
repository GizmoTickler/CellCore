import type { PillTone } from "@/components/shell/OrbitalPrimitives";

export interface PlmnInfo {
  name: string;
  short: string;
  country: string;
  tone: PillTone;
}

const GLOBAL_PLMN: Record<string, PlmnInfo> = {
  // United States
  "310-260": { name: "T-Mobile US", short: "TMO", country: "US", tone: "accent" },
  "310-160": { name: "T-Mobile US", short: "TMO", country: "US", tone: "accent" },
  "310-240": { name: "T-Mobile US", short: "TMO", country: "US", tone: "accent" },
  "311-490": { name: "T-Mobile US", short: "TMO", country: "US", tone: "accent" },
  "312-250": { name: "T-Mobile US", short: "TMO", country: "US", tone: "accent" },
  "310-410": { name: "AT&T", short: "ATT", country: "US", tone: "good" },
  "310-280": { name: "AT&T", short: "ATT", country: "US", tone: "good" },
  "313-100": { name: "FirstNet", short: "FN", country: "US", tone: "good" },
  "311-480": { name: "Verizon", short: "VZW", country: "US", tone: "warn" },
  "311-481": { name: "Verizon", short: "VZW", country: "US", tone: "warn" },
  "310-004": { name: "Verizon", short: "VZW", country: "US", tone: "warn" },
  "313-340": { name: "Boost / Dish", short: "DISH", country: "US", tone: "warn" },
  "311-580": { name: "US Cellular", short: "USC", country: "US", tone: "neutral" },
  // Canada
  "302-720": { name: "Rogers", short: "RCI", country: "CA", tone: "warn" },
  "302-610": { name: "Bell", short: "BEL", country: "CA", tone: "accent" },
  "302-220": { name: "Telus", short: "TLS", country: "CA", tone: "good" },
  "302-490": { name: "Freedom", short: "FRD", country: "CA", tone: "neutral" },
  // United Kingdom
  "234-15": { name: "Vodafone UK", short: "VOD", country: "UK", tone: "warn" },
  "234-30": { name: "EE", short: "EE", country: "UK", tone: "good" },
  "234-33": { name: "EE", short: "EE", country: "UK", tone: "good" },
  "234-10": { name: "O2 UK", short: "O2", country: "UK", tone: "accent" },
  "234-20": { name: "Three UK", short: "3UK", country: "UK", tone: "neutral" },
  // Germany & Europe
  "262-01": { name: "Telekom DE", short: "DT", country: "DE", tone: "accent" },
  "262-02": { name: "Vodafone DE", short: "VOD", country: "DE", tone: "warn" },
  "262-03": { name: "O2 DE", short: "O2", country: "DE", tone: "good" },
  "208-01": { name: "Orange FR", short: "ORA", country: "FR", tone: "warn" },
  "208-10": { name: "SFR", short: "SFR", country: "FR", tone: "accent" },
  "208-15": { name: "Free Mobile", short: "FREE", country: "FR", tone: "neutral" },
  "208-20": { name: "Bouygues", short: "BYG", country: "FR", tone: "good" },
  "222-01": { name: "TIM", short: "TIM", country: "IT", tone: "accent" },
  "222-10": { name: "Vodafone IT", short: "VOD", country: "IT", tone: "warn" },
  "214-01": { name: "Vodafone ES", short: "VOD", country: "ES", tone: "warn" },
  "214-07": { name: "Movistar", short: "MOV", country: "ES", tone: "accent" },
  "204-04": { name: "Vodafone NL", short: "VOD", country: "NL", tone: "warn" },
  "204-08": { name: "KPN", short: "KPN", country: "NL", tone: "good" },
  "228-01": { name: "Swisscom", short: "SCM", country: "CH", tone: "accent" },
  "240-01": { name: "Telia SE", short: "TEL", country: "SE", tone: "accent" },
  // APAC
  "505-01": { name: "Telstra", short: "TLS", country: "AU", tone: "accent" },
  "505-02": { name: "Optus", short: "OPT", country: "AU", tone: "good" },
  "505-03": { name: "Vodafone AU", short: "VOD", country: "AU", tone: "warn" },
  "440-10": { name: "NTT Docomo", short: "DCM", country: "JP", tone: "warn" },
  "440-20": { name: "SoftBank", short: "SBM", country: "JP", tone: "neutral" },
  "440-50": { name: "KDDI au", short: "AU", country: "JP", tone: "accent" },
  "450-05": { name: "SK Telecom", short: "SKT", country: "KR", tone: "warn" },
  "450-08": { name: "KT", short: "KT", country: "KR", tone: "accent" },
  "525-01": { name: "Singtel", short: "SGT", country: "SG", tone: "warn" },
};

export function lookupPlmn(mcc: string | undefined, mnc: string | undefined): PlmnInfo {
  const c = (mcc ?? "").trim();
  const n = (mnc ?? "").trim();
  if (!c || !n) {
    return { name: "Unknown PLMN", short: "—", country: "", tone: "neutral" };
  }
  const exact = `${c}-${n}`;
  const pad2 = n.length === 1 ? `${c}-0${n}` : exact;
  const pad3 = n.length === 2 ? `${c}-0${n}` : exact;
  const stripZero = n.length === 3 && n.startsWith("0") ? `${c}-${n.slice(1)}` : exact;
  return (
    GLOBAL_PLMN[exact] ??
    GLOBAL_PLMN[pad2] ??
    GLOBAL_PLMN[pad3] ??
    GLOBAL_PLMN[stripZero] ?? {
      name: `PLMN ${exact}`,
      short: exact,
      country: "",
      tone: "neutral",
    }
  );
}
