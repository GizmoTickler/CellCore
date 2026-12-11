import type {
  CarrierComponent,
  MimoSignalData,
  NeighborCellInfo,
  ServingCellInfo,
  SignalHistoryPoint,
} from "../../types/cellcore";
import { cleanAtLines, splitCsvFields, toFloat, toInt, unquote } from "./at.ts";

const LTE_RB_TO_MHZ: Record<number, number> = {
  6: 1.4,
  15: 3,
  25: 5,
  50: 10,
  75: 15,
  100: 20,
};

const LTE_QENG_CODE_TO_MHZ: Record<number, number> = {
  0: 1.4,
  1: 3,
  2: 5,
  3: 10,
  4: 15,
  5: 20,
};

const NR5G_BW_CODE_TO_MHZ: Record<number, number> = {
  0: 5,
  1: 10,
  2: 15,
  3: 20,
  4: 25,
  5: 30,
  6: 40,
  7: 50,
  8: 60,
  9: 70,
  10: 80,
  11: 90,
  12: 100,
  13: 200,
  14: 400,
};

export function decodeNrBwMhz(code: number | null, arfcn: number | null = null, fromQeng = false): number | null {
  if (code == null) return null;
  const isFr1 = arfcn != null && arfcn > 0 && arfcn < 2054166;
  // On SDX75 RM551E-GL R02A02, AT+QENG="servingcell" emits dlBwCode=14 for 90 MHz FR1 carriers.
  if (fromQeng && isFr1 && code === 14) return 90;
  const mapped = NR5G_BW_CODE_TO_MHZ[code];
  if (mapped != null) {
    if (isFr1 && mapped > 100) return null;
    return mapped;
  }
  return null;
}

export function decodeLteBwMhz(code: number | null): number | null {
  if (code == null) return null;
  return LTE_RB_TO_MHZ[code] ?? LTE_QENG_CODE_TO_MHZ[code] ?? null;
}

function decodeScsKhz(code: number | null): number | null {
  switch (code) {
    case 0:
      return 15;
    case 1:
      return 30;
    case 2:
      return 60;
    case 3:
      return 120;
    case 4:
      return 240;
    default:
      return null;
  }
}

export function parseServingCell(qengResp: string, carriers?: CarrierComponent[]): ServingCellInfo | null {
  const lines = cleanAtLines(qengResp).filter((l) => l.startsWith("+QENG:"));
  if (lines.length === 0) return null;

  const pcc = carriers?.find((c) => c.role === "PCC");

  for (const line of lines) {
    const body = line.replace(/^\+QENG:\s*/, "");
    const f = splitCsvFields(body);
    const kind = unquote(f[0]).toLowerCase();

    if (kind === "servingcell") {
      const state = unquote(f[1]) || "UNKNOWN";
      const rat = unquote(f[2]).toUpperCase();

      if (rat === "NR5G-SA") {
        const arfcn = toInt(f[9]);
        const bandNum = unquote(f[10]);
        const dlCode = toInt(f[11]);
        const pci = toInt(f[7]);
        const rawDlBw = decodeNrBwMhz(dlCode, arfcn, true);
        const pccMatches = pcc && ((arfcn != null && pcc.arfcn === arfcn) || (pci != null && pcc.pci === pci));
        const resolvedBw = (pccMatches ? pcc.bandwidthMhz : pcc?.bandwidthMhz) ?? rawDlBw;
        return {
          state,
          rat,
          duplexMode: unquote(f[3]) || "-",
          mcc: unquote(f[4]),
          mnc: unquote(f[5]),
          cellId: unquote(f[6]),
          pci,
          tac: unquote(f[8]),
          arfcn,
          band: bandNum ? `n${bandNum}` : pcc?.band ?? "-",
          ulBandwidthMhz: resolvedBw,
          dlBandwidthMhz: resolvedBw,
          rsrp: toFloat(f[12]),
          rsrq: toFloat(f[13]),
          sinr: toFloat(f[14]),
          txPower: null,
          scsKhz: decodeScsKhz(toInt(f[15])),
          srxlev: toFloat(f[16]),
          raw: line,
        };
      }

      if (rat === "LTE") {
        const ulBw = decodeLteBwMhz(toInt(f[10]));
        const dlBw = decodeLteBwMhz(toInt(f[11]));
        const bandNum = unquote(f[9]);
        return {
          state,
          rat,
          duplexMode: unquote(f[3]) || "-",
          mcc: unquote(f[4]),
          mnc: unquote(f[5]),
          cellId: unquote(f[6]),
          pci: toInt(f[7]),
          tac: unquote(f[12]),
          arfcn: toInt(f[8]),
          band: bandNum ? `B${bandNum}` : "-",
          ulBandwidthMhz: ulBw,
          dlBandwidthMhz: dlBw,
          rsrp: toFloat(f[13]),
          rsrq: toFloat(f[14]),
          sinr: toFloat(f[16]),
          txPower: null,
          srxlev: toFloat(f[17]),
          raw: line,
        };
      }

      return {
        state,
        rat: rat || "UNKNOWN",
        duplexMode: unquote(f[3]) || "-",
        mcc: unquote(f[4]),
        mnc: unquote(f[5]),
        cellId: unquote(f[6]),
        pci: toInt(f[7]),
        tac: unquote(f[8]),
        arfcn: toInt(f[9]),
        band: unquote(f[10]) || "-",
        ulBandwidthMhz: null,
        dlBandwidthMhz: null,
        rsrp: toFloat(f[12]),
        rsrq: toFloat(f[13]),
        sinr: toFloat(f[14]),
        txPower: null,
        srxlev: null,
        raw: line,
      };
    }

    if (kind === "lte") {
      const ulBw = decodeLteBwMhz(toInt(f[9]));
      const dlBw = decodeLteBwMhz(toInt(f[10]));
      const bandNum = unquote(f[8]);
      return {
        state: "CONNECT",
        rat: "LTE (EN-DC)",
        duplexMode: unquote(f[1]) || "-",
        mcc: unquote(f[2]),
        mnc: unquote(f[3]),
        cellId: unquote(f[4]),
        pci: toInt(f[5]),
        tac: unquote(f[11]),
        arfcn: toInt(f[6]),
        band: bandNum ? `B${bandNum}` : "-",
        ulBandwidthMhz: ulBw,
        dlBandwidthMhz: dlBw,
        rsrp: toFloat(f[12]),
        rsrq: toFloat(f[13]),
        sinr: toFloat(f[15]),
        txPower: null,
        srxlev: toFloat(f[16]),
        raw: line,
      };
    }
  }

  return null;
}

export function parseMimoSignal(qrsrpResp: string, qrsrqResp: string, qsinrResp: string): MimoSignalData {
  const parseTuple = (resp: string, prefix: string): { vals: (number | null)[]; rat: string } => {
    const line = cleanAtLines(resp).find((l) => l.startsWith(prefix));
    if (!line) return { vals: [null, null, null, null], rat: "" };
    const f = splitCsvFields(line.replace(new RegExp(`^\\${prefix}:\\s*`), ""));
    const nums = [0, 1, 2, 3].map((idx) => {
      const n = toFloat(f[idx]);
      if (n == null || n === -140 || n === -32768 || n === 255) return null;
      return n;
    });
    const rat = unquote(f[4]);
    return { vals: nums, rat };
  };

  const p = parseTuple(qrsrpResp, "+QRSRP");
  const q = parseTuple(qrsrqResp, "+QRSRQ");
  const s = parseTuple(qsinrResp, "+QSINR");

  return {
    rsrp: p.vals,
    rsrq: q.vals,
    sinr: s.vals,
    rat: p.rat || q.rat || s.rat || null,
  };
}

export function parseCarrierAggregation(qcainfoResp: string): CarrierComponent[] {
  const lines = cleanAtLines(qcainfoResp).filter((l) => l.startsWith("+QCAINFO:"));
  const out: CarrierComponent[] = [];

  for (const line of lines) {
    const f = splitCsvFields(line.replace(/^\+QCAINFO:\s*/, ""));
    const roleRaw = unquote(f[0]).toUpperCase();
    if (roleRaw !== "PCC" && roleRaw !== "SCC") continue;
    const arfcn = toInt(f[1]);
    const bwCode = toInt(f[2]);
    const bandRaw = unquote(f[3]);
    if (arfcn == null || bwCode == null) continue;

    const isNr = bandRaw.toUpperCase().includes("NR5G");
    const bandwidthMhz = isNr ? decodeNrBwMhz(bwCode, arfcn, false) : decodeLteBwMhz(bwCode);
    const filt = (v: number | null): number | null => (v != null && v !== -140 && v !== -32768 ? v : null);

    let pcellState: number | null = null;
    let pci: number | null = null;
    let ulConfigured = roleRaw === "PCC";
    let ulArfcn: number | null = null;
    let ulBandwidthMhz: number | null = null;
    let rsrp: number | null = null;
    let rsrq: number | null = null;
    let rssi: number | null = null;
    let sinr: number | null = null;

    if (isNr) {
      pcellState = roleRaw === "SCC" ? toInt(f[4]) : null;
      pci = roleRaw === "PCC" ? toInt(f[4]) : toInt(f[5]);
      const ulConfiguredFlag = roleRaw === "SCC" ? toInt(f[6]) : null;
      ulConfigured = roleRaw === "PCC" ? true : ulConfiguredFlag === 1;
      ulArfcn = roleRaw === "SCC" ? toInt(f[8]) : null;
      const ulBwCode = roleRaw === "SCC" ? toInt(f[7]) : null;
      ulBandwidthMhz =
        roleRaw === "SCC" && ulBwCode != null
          ? decodeNrBwMhz(ulBwCode, ulArfcn ?? arfcn, false)
          : null;
    } else {
      // Quectel LTE +QCAINFO: "PCC"|"SCC",<earfcn>,<bw>,<band>,<state>,<pcid>,<rsrp>,<rsrq>,<rssi>,<sinr>
      pcellState = f.length >= 6 ? toInt(f[4]) : null;
      pci = f.length >= 6 ? toInt(f[5]) : toInt(f[4]);
      rsrp = filt(toFloat(f[6]));
      rsrq = filt(toFloat(f[7]));
      rssi = filt(toFloat(f[8]));
      sinr = filt(toFloat(f[9]));
    }

    const compactBand = bandRaw
      .replace(/^NR5G\s+BAND\s+/i, "n")
      .replace(/^LTE\s+BAND\s+/i, "B");

    out.push({
      role: roleRaw,
      arfcn,
      bandwidthCode: bwCode,
      bandwidthMhz,
      band: compactBand || bandRaw,
      pci,
      pcellState,
      ulConfigured,
      ulArfcn,
      ulBandwidthMhz,
      rsrp,
      rsrq,
      rssi,
      sinr,
    });
  }

  return out;
}

export function parseSignalHistory(
  entries: Array<{ datetime?: string; timestamp?: string; output?: string }> | undefined
): SignalHistoryPoint[] {
  if (!Array.isArray(entries)) return [];
  const points: SignalHistoryPoint[] = [];

  for (const entry of entries) {
    const dtStr = String(entry.datetime ?? entry.timestamp ?? "").trim();
    const rawOut = String(entry.output ?? "");
    const match = rawOut.match(/\+Q(?:RSRP|RSRQ|SINR):\s*([^\r\n]+)/i);
    if (!match) continue;

    const parts = splitCsvFields(match[1]).slice(0, 4);
    const chains = parts.map((p) => {
      const n = toFloat(p);
      if (n == null || n === -140 || n === -32768 || n === 255) return null;
      return n;
    });
    const valid = chains.filter((v): v is number => v != null);
    if (valid.length === 0) continue;

    const avg = Math.round((valid.reduce((a, b) => a + b, 0) / valid.length) * 10) / 10;
    const parsedTs = dtStr ? Date.parse(dtStr.replace(" ", "T")) : NaN;
    const ts = Number.isFinite(parsedTs) ? parsedTs : Date.now();
    const labelMatch = dtStr.match(/(\d{2}:\d{2}(?::\d{2})?)/);
    const label = labelMatch ? labelMatch[1].slice(0, 5) : "--:--";

    points.push({ ts, label, value: avg, chains });
  }

  return points.slice(-60);
}

export function getBandMetadata(band: string): { label: string; spectrum: string; duplex: string } {
  const b = band.trim().toLowerCase();
  const map: Record<string, { label: string; spectrum: string; duplex: string }> = {
    n41: { label: "n41", spectrum: "2.5 GHz", duplex: "TDD" },
    n25: { label: "n25", spectrum: "1.9 GHz PCS", duplex: "FDD" },
    n66: { label: "n66", spectrum: "AWS-3", duplex: "FDD/SDL" },
    n71: { label: "n71", spectrum: "600 MHz", duplex: "FDD" },
    n77: { label: "n77", spectrum: "3.7 GHz C", duplex: "TDD" },
    n78: { label: "n78", spectrum: "3.5 GHz C", duplex: "TDD" },
    n79: { label: "n79", spectrum: "4.9 GHz", duplex: "TDD" },
    n2: { label: "n2", spectrum: "1.9 GHz PCS", duplex: "FDD" },
    n5: { label: "n5", spectrum: "850 MHz", duplex: "FDD" },
    n7: { label: "n7", spectrum: "2.6 GHz", duplex: "FDD" },
    n12: { label: "n12", spectrum: "700 MHz", duplex: "FDD" },
    n28: { label: "n28", spectrum: "700 MHz APT", duplex: "FDD" },
    n30: { label: "n30", spectrum: "2.3 GHz WCS", duplex: "FDD" },
    n38: { label: "n38", spectrum: "2.6 GHz", duplex: "TDD" },
    n48: { label: "n48", spectrum: "3.5 GHz CBRS", duplex: "TDD" },
    b2: { label: "B2", spectrum: "1.9 GHz PCS", duplex: "FDD" },
    b4: { label: "B4", spectrum: "AWS-1", duplex: "FDD" },
    b5: { label: "B5", spectrum: "850 MHz", duplex: "FDD" },
    b7: { label: "B7", spectrum: "2.6 GHz", duplex: "FDD" },
    b12: { label: "B12", spectrum: "700 MHz", duplex: "FDD" },
    b13: { label: "B13", spectrum: "700 MHz", duplex: "FDD" },
    b14: { label: "B14", spectrum: "FirstNet 700", duplex: "FDD" },
    b25: { label: "B25", spectrum: "1.9 GHz PCS", duplex: "FDD" },
    b30: { label: "B30", spectrum: "2.3 GHz WCS", duplex: "FDD" },
    b38: { label: "B38", spectrum: "2.6 GHz", duplex: "TDD" },
    b41: { label: "B41", spectrum: "2.5 GHz", duplex: "TDD" },
    b48: { label: "B48", spectrum: "3.5 GHz CBRS", duplex: "TDD" },
    b66: { label: "B66", spectrum: "AWS-3", duplex: "FDD" },
    b71: { label: "B71", spectrum: "600 MHz", duplex: "FDD" },
  };
  return map[b] ?? { label: band, spectrum: b.startsWith("n") ? "5G NR" : "4G LTE", duplex: "-" };
}

export function parseNeighborCells(resp: string): NeighborCellInfo[] {
  const out: NeighborCellInfo[] = [];
  for (const line of cleanAtLines(resp)) {
    if (!line.startsWith("+QENG:")) continue;
    const f = splitCsvFields(line.replace(/^\+QENG:\s*/, ""));
    const kind = unquote(f[0]).toLowerCase();
    if (!kind.includes("neighbourcell") && !kind.includes("neighborcell")) continue;
    const rat = unquote(f[1]).toUpperCase() || (kind.includes("nr") ? "NR5G" : "LTE");
    const arfcn = toInt(f[2]);
    const pci = toInt(f[3]);
    const rsrp = toFloat(f[4]);
    const rsrq = toFloat(f[5]);
    const sinr = toFloat(f[6]);
    const srxlev = toFloat(f[7]);
    out.push({
      rat,
      type: kind.includes("inter") ? "inter" : "intra",
      arfcn,
      pci,
      rsrp: rsrp === -140 ? null : rsrp,
      rsrq: rsrq === -140 ? null : rsrq,
      sinr,
      srxlev,
      raw: line,
    });
  }
  return out;
}
