import { useMemo, useState } from "react";
import { AlertTriangle, Lock, Radar, Radio, ShieldCheck, Trash2 } from "lucide-react";
import { ScrollTableWrap, StatusPill, StudioCard } from "@/components/shell/OrbitalPrimitives";
import { fmtSigned, NO_DATA } from "@/lib/format";
import { describeChannel } from "@/lib/rf";
import { scsKhz } from "@/lib/radio-trial";
import type { NeighborCellInfo, ScanEntry, ServingCellInfo } from "@/types/cellcore";
import { lookupPlmn } from "./plmn-lookup";
import type { LockPrefill } from "./RfTuningSheet";

export interface CellScanResp {
  neighbors?: NeighborCellInfo[];
  scanRunning?: boolean;
  scanResult?: {
    status?: string;
    mode?: string;
    timestamp?: string;
    entries?: ScanEntry[];
    error?: string;
  } | null;
}

interface PassiveRow {
  key: string;
  role: "Serving" | "Neighbor";
  typeLabel: string;
  rat: string;
  band: string;
  mhz: number | null;
  pci: number | null;
  arfcn: number | null;
  rsrp: number | null;
  sinr: number | null;
  rsrq: number | null;
  srxlev: number | null;
}

interface Props {
  serving: ServingCellInfo | null;
  scanData: CellScanResp | undefined;
  busyScan: string | null;
  onStartScan: (mode: "all" | "nr5g" | "lte") => Promise<void>;
  onClearScan: () => Promise<void>;
  onLockPrefill: (prefill: LockPrefill) => void;
  initialMode?: "passive" | "survey";
}

function buildLockPrefill(rat: string, band: string, pci: number | null, arfcn: number | null, scsRaw?: string): LockPrefill {
  const isNr = rat.toUpperCase().includes("NR");
  const bandNum = band.replace(/^[nNbB]+/, "").replace(/\D/g, "");
  const reported = scsKhz(scsRaw);
  const scs = reported != null ? String(reported) : (bandNum === "41" || bandNum === "77" || bandNum === "78" || bandNum === "79" ? "30" : "15");
  return {
    rat: isNr ? "nr5g" : "lte",
    pci: pci != null ? String(pci) : "",
    arfcn: arfcn != null ? String(arfcn) : "",
    band: bandNum || "41",
    scs,
  };
}

/** A second line under a table figure. */
const Sub = ({ children }: { children: React.ReactNode }) => <div className="whitespace-nowrap text-[10px] font-normal text-muted">{children}</div>;

export function CellSurveyPanel({
  serving,
  scanData,
  busyScan,
  onStartScan,
  onClearScan,
  onLockPrefill,
  initialMode = "passive",
}: Props) {
  const [tab, setTab] = useState<"passive" | "survey">(initialMode);
  const [scanMode, setScanMode] = useState<"all" | "nr5g" | "lte">("all");

  const passiveRows = useMemo<PassiveRow[]>(() => {
    const rows: PassiveRow[] = [];
    if (serving && serving.pci != null) {
      const desc = serving.arfcn != null ? describeChannel(serving.rat, serving.arfcn, serving.band) : { band: serving.band || serving.rat, mhz: null };
      rows.push({
        key: `serving-${serving.pci}-${serving.arfcn ?? 0}`,
        role: "Serving",
        typeLabel: serving.state || "Active",
        rat: serving.rat,
        band: desc.band,
        mhz: desc.mhz,
        pci: serving.pci,
        arfcn: serving.arfcn,
        rsrp: serving.rsrp,
        sinr: serving.sinr,
        rsrq: serving.rsrq,
        srxlev: serving.srxlev,
      });
    }
    for (const n of scanData?.neighbors ?? []) {
      const desc = n.arfcn != null ? describeChannel(n.rat, n.arfcn, n.band) : { band: n.band || n.rat, mhz: null };
      rows.push({
        key: `nbr-${n.rat}-${n.pci ?? "x"}-${n.arfcn ?? "x"}-${n.type}`,
        role: "Neighbor",
        typeLabel: n.type || "intra",
        rat: n.rat,
        band: desc.band,
        mhz: desc.mhz,
        pci: n.pci,
        arfcn: n.arfcn,
        rsrp: n.rsrp,
        sinr: n.sinr,
        rsrq: n.rsrq,
        srxlev: n.srxlev,
      });
    }
    return rows.sort((a, b) => {
      if (a.role === "Serving") return -1;
      if (b.role === "Serving") return 1;
      return (b.rsrp ?? -999) - (a.rsrp ?? -999);
    });
  }, [serving, scanData?.neighbors]);

  const surveyEntries = useMemo(() => {
    const list = scanData?.scanResult?.entries ?? [];
    return [...list].sort((a, b) => (b.rsrp ?? -999) - (a.rsrp ?? -999));
  }, [scanData?.scanResult?.entries]);

  const scanRunning = Boolean(scanData?.scanRunning);

  return (
    <StudioCard
      title="Passive Neighbors (QMI_NAS 0x0043) & Full PLMN Survey (0x0021)"
      subtitle="Zero-interruption live neighbor cells separated from disruptive full-spectrum PLMN/sector scans"
      badge={
        scanRunning ? (
          <StatusPill tone="accent" dot>
            Survey Running…
          </StatusPill>
        ) : (
          <StatusPill tone="neutral" mono>
            {passiveRows.length} live · {surveyEntries.length} survey
          </StatusPill>
        )
      }
      action={
        <div className="inline-flex rounded-xl border border-rule bg-raised p-0.5" role="tablist" aria-label="Cell survey mode">
          <button
            type="button"
            role="tab"
            aria-selected={tab === "passive"}
            onClick={() => setTab("passive")}
            className={
              tab === "passive"
                ? "inline-flex items-center gap-1.5 rounded-lg bg-accent px-2.5 py-1 text-xs font-semibold text-on-accent"
                : "inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-xs font-medium text-ink-2 hover:text-ink"
            }
          >
            <Radio className="h-3.5 w-3.5" aria-hidden />
            Passive 0x0043 ({passiveRows.length})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "survey"}
            onClick={() => setTab("survey")}
            className={
              tab === "survey"
                ? "inline-flex items-center gap-1.5 rounded-lg bg-accent px-2.5 py-1 text-xs font-semibold text-on-accent"
                : "inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-xs font-medium text-ink-2 hover:text-ink"
            }
          >
            <Radar className="h-3.5 w-3.5" aria-hidden />
            Full PLMN 0x0021 ({surveyEntries.length})
          </button>
        </div>
      }
    >
      {tab === "passive" && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-good/30 bg-good-soft/50 px-3 py-2 text-xs">
            <div className="flex items-center gap-2 text-good-ink">
              <ShieldCheck className="h-4 w-4 shrink-0" aria-hidden />
              <span>
                <strong className="text-ink">Non-Disruptive Passive Read:</strong> Live serving &amp; intra/inter-frequency
                neighbors via <code className="font-mono">QMI_NAS 0x0043</code> with zero bearer interruption.
              </span>
            </div>
            <StatusPill tone="good" mono>
              0 ms Drop
            </StatusPill>
          </div>

          <ScrollTableWrap label="Passive serving and neighbor cells">
            <table className="w-full min-w-[640px] border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-rule bg-raised/80 text-[11px] uppercase tracking-wider text-muted">
                  <th className="px-3 py-2.5 font-semibold">Role</th>
                  <th className="px-3 py-2.5 font-semibold">RAT / Band</th>
                  <th className="px-3 py-2.5 font-semibold">PCI</th>
                  <th className="px-3 py-2.5 font-semibold">ARFCN</th>
                  <th className="px-3 py-2.5 font-semibold">RSRP</th>
                  <th className="px-3 py-2.5 font-semibold">SINR / RSRQ</th>
                  <th className="px-3 py-2.5 text-right font-semibold">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-rule">
                {passiveRows.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="px-3 py-6 text-center text-muted">
                      No live serving or neighbor cells reported by the modem.
                    </td>
                  </tr>
                ) : (
                  passiveRows.map((row) => (
                    <tr key={row.key} className="hover:bg-fill/50">
                      <td className="px-3 py-2">
                        <StatusPill tone={row.role === "Serving" ? "good" : "accent"}>
                          {row.role} · {row.typeLabel}
                        </StatusPill>
                      </td>
                      <td className="px-3 py-2 font-mono text-ink">
                        {row.rat} · {row.band}
                        {row.mhz != null && <span className="ml-1 text-[10px] text-muted">{row.mhz} MHz</span>}
                      </td>
                      <td className="tabular px-3 py-2 font-mono text-ink">{row.pci ?? NO_DATA}</td>
                      <td className="tabular px-3 py-2 font-mono text-ink-2">{row.arfcn ?? NO_DATA}</td>
                      <td className="tabular px-3 py-2 font-semibold text-ink">
                        {row.rsrp != null ? `${fmtSigned(row.rsrp)} dBm` : NO_DATA}
                      </td>
                      <td className="tabular px-3 py-2 text-ink-2">
                        {row.sinr != null ? `${fmtSigned(row.sinr)} dB` : NO_DATA} /{" "}
                        {row.rsrq != null ? `${fmtSigned(row.rsrq)} dB` : NO_DATA}
                        <Sub>Selection {row.srxlev != null ? `${fmtSigned(row.srxlev)} dB` : NO_DATA}</Sub>
                      </td>
                      <td className="px-3 py-2 text-right">
                        <button
                          type="button"
                          disabled={row.pci == null || row.arfcn == null}
                          onClick={() => onLockPrefill(buildLockPrefill(row.rat, row.band, row.pci, row.arfcn))}
                          className="og-btn og-btn-sm"
                        >
                          <Lock className="h-3 w-3" aria-hidden />
                          Lock Trial
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </ScrollTableWrap>
        </div>
      )}

      {tab === "survey" && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2.5 rounded-xl border border-warn/40 bg-warn-soft/70 px-3 py-2.5 text-xs">
            <div className="flex items-start gap-2 text-warn-ink">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />
              <div>
                <strong className="text-ink">Active-Traffic Warning (Disruptive Scan):</strong>{" "}
                Full PLMN / RF survey (<code className="font-mono">QMI_NAS 0x0021</code> /{" "}
                <code className="font-mono">AT+QSCAN</code>) retunes the transceiver across all carriers and pauses live
                cellular traffic for 15–60 seconds.
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              <select
                aria-label="Full survey RAT scope"
                value={scanMode}
                onChange={(e) => setScanMode(e.target.value as "all" | "nr5g" | "lte")}
                disabled={busyScan !== null || scanRunning}
                className="og-input !min-h-[30px] !w-auto !px-2 !py-0.5 font-mono text-xs"
              >
                <option value="all">LTE + NR5G</option>
                <option value="nr5g">NR5G Only</option>
                <option value="lte">LTE Only</option>
              </select>
              <button
                type="button"
                disabled={busyScan !== null || scanRunning}
                onClick={() => void onStartScan(scanMode)}
                className="og-btn og-btn-primary og-btn-sm"
              >
                <Radar className="h-3.5 w-3.5" aria-hidden />
                {scanRunning ? "Scanning…" : "Start Full Survey"}
              </button>
              <button
                type="button"
                disabled={busyScan !== null || surveyEntries.length === 0}
                onClick={() => void onClearScan()}
                className="og-btn og-btn-sm"
                aria-label="Clear cached survey results"
              >
                <Trash2 className="h-3.5 w-3.5" aria-hidden />
              </button>
            </div>
          </div>

          {scanData?.scanResult?.error && (
            <div className="rounded-xl border border-bad/40 bg-bad-soft px-3 py-2 text-xs text-bad-ink">
              Last survey error: {scanData.scanResult.error}
            </div>
          )}

          {scanData?.scanResult?.timestamp && (
            <div className="font-mono text-[11px] text-muted">
              Last completed survey: {scanData.scanResult.timestamp} ({surveyEntries.length} sectors)
            </div>
          )}

          <ScrollTableWrap label="Full PLMN and multi-carrier RF survey results">
            <table className="w-full min-w-[700px] border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-rule bg-raised/80 text-[11px] uppercase tracking-wider text-muted">
                  <th className="px-3 py-2.5 font-semibold">Carrier (PLMN)</th>
                  <th className="px-3 py-2.5 font-semibold">RAT / Band</th>
                  <th className="px-3 py-2.5 font-semibold">PCI</th>
                  <th className="px-3 py-2.5 font-semibold">ARFCN</th>
                  <th className="px-3 py-2.5 font-semibold">RSRP</th>
                  <th className="px-3 py-2.5 font-semibold">RSRQ</th>
                  <th className="px-3 py-2.5 text-right font-semibold">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-rule">
                {surveyEntries.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="px-3 py-6 text-center text-muted">
                      {scanRunning
                        ? "Scanning all LTE & NR5G carriers… results will appear automatically."
                        : "No cached full-spectrum survey yet. Run Start Full Survey when traffic interruption is acceptable."}
                    </td>
                  </tr>
                ) : (
                  surveyEntries.map((e, idx) => {
                    const desc = e.arfcn != null ? describeChannel(e.rat, e.arfcn, e.band) : { band: e.band || NO_DATA, mhz: null };
                    const nr = e.rat.includes("NR");
                    const khz = nr ? scsKhz(e.scs) : null;
                    const plmn = lookupPlmn(e.mcc, e.mnc);
                    return (
                      <tr key={`qscan-${e.rat}-${e.mcc}-${e.mnc}-${e.pci}-${e.arfcn}-${idx}`} className="hover:bg-fill/50">
                        <td className="px-3 py-2">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <StatusPill tone={plmn.tone}>{plmn.name}</StatusPill>
                            <span className="font-mono text-[11px] text-muted">
                              {e.mcc}-{e.mnc}
                            </span>
                          </div>
                        </td>
                        <td className="px-3 py-2 font-mono text-ink">
                          {e.rat} · {desc.band}
                          {desc.mhz != null && <span className="ml-1 text-[10px] text-muted">{desc.mhz} MHz</span>}
                        </td>
                        <td className="tabular px-3 py-2 font-mono text-ink">
                          {e.pci ?? NO_DATA}
                          <Sub>Cell {e.cellId || NO_DATA}</Sub>
                          <Sub>TAC {e.tac || NO_DATA}</Sub>
                        </td>
                        <td className="tabular px-3 py-2 font-mono text-ink-2">
                          {e.arfcn ?? NO_DATA}
                          {nr && <Sub>{khz != null ? `${khz} kHz spacing` : `Spacing ${NO_DATA}`}</Sub>}
                          <Sub>Bandwidth {e.bandwidth ? `${e.bandwidth} (modem value)` : NO_DATA}</Sub>
                        </td>
                        <td className="tabular px-3 py-2 font-semibold text-ink">
                          {e.rsrp != null ? `${fmtSigned(e.rsrp)} dBm` : NO_DATA}
                        </td>
                        <td className="tabular px-3 py-2 text-ink-2">
                          {e.rsrq != null ? `${fmtSigned(e.rsrq)} dB` : NO_DATA}
                          <Sub>Selection {e.srxlev != null ? `${fmtSigned(e.srxlev)} dB` : NO_DATA}</Sub>
                        </td>
                        <td className="px-3 py-2 text-right">
                          <button
                            type="button"
                            disabled={e.pci == null || e.arfcn == null}
                            onClick={() => onLockPrefill(buildLockPrefill(e.rat, desc.band, e.pci, e.arfcn, e.scs))}
                            className="og-btn og-btn-sm"
                          >
                            <Lock className="h-3 w-3" aria-hidden />
                            Lock Trial
                          </button>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </ScrollTableWrap>
        </div>
      )}
    </StudioCard>
  );
}
