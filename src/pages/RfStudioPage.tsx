import { useEffect, useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Lock, Radio, Radar, ShieldAlert, Sliders, Trash2 } from "lucide-react";
import {
  MetricTile,
  ScrollTableWrap,
  StatusPill,
  StudioCard,
} from "@/components/shell/OrbitalPrimitives";
import { QueryErrorBanner } from "@/components/ui";
import { clearCellScan, getCellScan, getRadioTuning, startCellScan } from "@/lib/api";
import { fmtSigned, NO_DATA } from "@/lib/format";
import { describeChannel } from "@/lib/rf";
import { useSubRoute } from "@/stores/route-store";
import { useToastStore } from "@/stores/toast-store";
import { useWsStore } from "@/stores/ws-store";
import type { NeighborCellInfo } from "@/types/cellcore";
import { CaSpectrumXray } from "./rf/CaSpectrumXray";
import { MimoOscilloscope } from "./rf/MimoOscilloscope";
import { RfTuningSheet, type LockPrefill, type TuningTab } from "./rf/RfTuningSheet";

interface ScanEntry {
  rat: string;
  mcc: string;
  mnc: string;
  arfcn: number;
  pci: number;
  rsrp: number | null;
  rsrq: number | null;
  scs?: string;
  band?: string;
}

interface CellScanResp {
  neighbors?: NeighborCellInfo[];
  scanRunning?: boolean;
  scanResult?: {
    status?: string;
    timestamp?: string;
    entries?: ScanEntry[];
    error?: string;
  } | null;
}

interface PhyLiteResp {
  phy?: {
    nr5gDlMcs?: { mcs: number; modulation: string } | null;
    nr5gUlMcs?: { mcs: number; modulation: string } | null;
    ssbBeams?: Array<{ beamId: number; isServing: boolean }>;
    airSecurity?: { cipherName: string; nullCipherAlert: boolean } | null;
  };
}

interface UnifiedCellRow {
  key: string;
  source: "Serving" | "Neighbor" | "Survey";
  rat: string;
  band: string;
  pci: number | null;
  arfcn: number | null;
  rsrp: number | null;
  sinr: number | null;
  rsrq: number | null;
}

export function RfStudioPage() {
  const qc = useQueryClient();
  const modem = useWsStore((s) => s.modem);
  const signalHistory = useWsStore((s) => s.signalHistory);
  const rsrqHistory = useWsStore((s) => s.rsrqHistory);
  const align = useWsStore((s) => s.antennaAlign);

  const [subRoute] = useSubRoute("/radio", ["overview", "lock", "bands", "phy", "scan"] as const, "overview");
  const [sheetOpen, setSheetOpen] = useState(false);
  const [sheetTab, setSheetTab] = useState<TuningTab>("lock");
  const [prefill, setPrefill] = useState<LockPrefill | null>(null);
  const [busyScan, setBusyScan] = useState<string | null>(null);

  useEffect(() => {
    if (subRoute === "lock") { setSheetTab("lock"); setSheetOpen(true); }
    else if (subRoute === "bands") { setSheetTab("bands"); setSheetOpen(true); }
    else if (subRoute === "phy") { setSheetTab("tuning"); setSheetOpen(true); }
  }, [subRoute]);

  const scanQ = useQuery({
    queryKey: ["cellular-scan"],
    queryFn: () => getCellScan<CellScanResp>(),
    refetchInterval: (q) => (q.state.data?.scanRunning ? 3_000 : false),
  });

  const phyQ = useQuery({
    queryKey: ["cellular-tuning"],
    queryFn: () => getRadioTuning<PhyLiteResp>(),
    refetchInterval: 30_000,
  });

  const serving = modem?.serving ?? null;
  const carriers = modem?.carriers ?? [];
  const phy = phyQ.data?.phy;
  const ssbBeamId =
    align?.ssbBeamId ?? phy?.ssbBeams?.find((b) => b.isServing)?.beamId ?? phy?.ssbBeams?.[0]?.beamId ?? null;
  const dlMcsLabel = phy?.nr5gDlMcs ? `MCS ${phy.nr5gDlMcs.mcs} (${phy.nr5gDlMcs.modulation})` : null;
  const ulMcsLabel = phy?.nr5gUlMcs ? `MCS ${phy.nr5gUlMcs.mcs} (${phy.nr5gUlMcs.modulation})` : null;
  const airSec = phy?.airSecurity ?? null;
  const isNullCipher = Boolean(
    airSec && (airSec.nullCipherAlert || /^(NEA0|EEA0|GEA0)$/i.test(airSec.cipherName))
  );

  const cellRows = useMemo<UnifiedCellRow[]>(() => {
    const rows: UnifiedCellRow[] = [];
    if (serving && serving.pci != null) {
      rows.push({
        key: `serving-${serving.pci}-${serving.arfcn ?? 0}`,
        source: "Serving",
        rat: serving.rat,
        band: serving.band,
        pci: serving.pci,
        arfcn: serving.arfcn,
        rsrp: serving.rsrp,
        sinr: serving.sinr,
        rsrq: serving.rsrq,
      });
    }
    for (const n of scanQ.data?.neighbors ?? []) {
      const desc = n.arfcn != null ? describeChannel(n.rat, n.arfcn, n.band) : { band: n.band || n.rat, mhz: null };
      rows.push({
        key: `nbr-${n.rat}-${n.pci ?? "x"}-${n.arfcn ?? "x"}`,
        source: "Neighbor",
        rat: n.rat,
        band: desc.band,
        pci: n.pci,
        arfcn: n.arfcn,
        rsrp: n.rsrp,
        sinr: n.sinr,
        rsrq: n.rsrq,
      });
    }
    for (const e of scanQ.data?.scanResult?.entries ?? []) {
      const desc = describeChannel(e.rat, e.arfcn, e.band);
      rows.push({
        key: `qscan-${e.rat}-${e.pci}-${e.arfcn}`,
        source: "Survey",
        rat: e.rat,
        band: desc.band,
        pci: e.pci,
        arfcn: e.arfcn,
        rsrp: e.rsrp,
        sinr: null,
        rsrq: e.rsrq,
      });
    }
    return rows.sort((a, b) => {
      if (a.source === "Serving") return -1;
      if (b.source === "Serving") return 1;
      return (b.rsrp ?? -999) - (a.rsrp ?? -999);
    });
  }, [serving, scanQ.data]);

  function openSheet(tab: TuningTab, nextPrefill?: LockPrefill) {
    if (nextPrefill) setPrefill(nextPrefill);
    setSheetTab(tab);
    setSheetOpen(true);
  }

  function onLockRow(row: UnifiedCellRow) {
    const isNr = row.rat.toUpperCase().includes("NR");
    const bandNum = row.band.replace(/^[nNbB]+/, "").replace(/\D/g, "");
    const scs = bandNum === "41" || bandNum === "77" || bandNum === "78" ? "30" : "15";
    openSheet("lock", {
      rat: isNr ? "nr5g" : "lte",
      pci: row.pci != null ? String(row.pci) : "",
      arfcn: row.arfcn != null ? String(row.arfcn) : "",
      band: bandNum || "41",
      scs,
    });
  }

  async function onStartScan() {
    setBusyScan("start");
    try {
      await startCellScan({});
      void qc.invalidateQueries({ queryKey: ["cellular-scan"] });
      useToastStore.getState().push("Full RF cell survey started", "info", "Scanning nearby LTE & NR5G sectors.");
    } catch (e) {
      useToastStore.getState().push("Cell scan failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusyScan(null);
    }
  }

  async function onClearScan() {
    setBusyScan("clear");
    try {
      await clearCellScan();
      void qc.invalidateQueries({ queryKey: ["cellular-scan"] });
      useToastStore.getState().push("Cleared cached survey results", "info");
    } catch (e) {
      useToastStore.getState().push("Clear scan failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusyScan(null);
    }
  }

  return (
    <div className="space-y-4">
      {isNullCipher && (
        <div role="alert" className="flex items-center justify-between gap-3 rounded-2xl border border-bad bg-bad-soft px-4 py-3 text-xs text-bad-ink">
          <div className="flex items-center gap-2.5">
            <ShieldAlert className="h-4 w-4 shrink-0" aria-hidden />
            <span>
              <strong className="text-ink">Rogue-Cell Alert:</strong> Null air-interface cipher{" "}
              <code className="font-mono font-semibold">{airSec?.cipherName}</code> detected on serving cell.
            </span>
          </div>
          <button type="button" onClick={() => openSheet("tuning")} className="og-btn og-btn-danger og-btn-sm shrink-0">
            Inspect Air-Cipher
          </button>
        </div>
      )}

      {(scanQ.error || phyQ.error) && (
        <QueryErrorBanner
          title="RF telemetry error"
          error={scanQ.error ?? phyQ.error}
          onRetry={() => {
            void scanQ.refetch();
            void phyQ.refetch();
          }}
        />
      )}

      {/* Studio Header Bar with Inline Tuning Sheet Triggers */}
      <StudioCard
        title="Carrier Aggregation Spectrum X-Ray"
        subtitle="Proportional MHz bandwidth allocation across PCC + SCC1..N with band tier, MIMO rank, and MCS"
        action={
          <div className="flex flex-wrap items-center gap-1.5">
            <button type="button" onClick={() => openSheet("lock")} className="og-btn og-btn-sm">
              <Lock className="h-3.5 w-3.5" aria-hidden />
              Cell Lock
            </button>
            <button type="button" onClick={() => openSheet("bands")} className="og-btn og-btn-sm">
              <Radio className="h-3.5 w-3.5" aria-hidden />
              Bands & Mode
            </button>
            <button type="button" onClick={() => openSheet("tuning")} className="og-btn og-btn-primary og-btn-sm">
              <Sliders className="h-3.5 w-3.5" aria-hidden />
              PHY & Cipher
            </button>
          </div>
        }
      >
        <div className="mb-3 grid grid-cols-2 gap-2.5 sm:grid-cols-4">
          <MetricTile label="Serving PCI" value={serving?.pci ?? NO_DATA} mono />
          <MetricTile label="Serving ARFCN" value={serving?.arfcn ?? NO_DATA} mono />
          <MetricTile label="RSRP / SINR" value={`${fmtSigned(serving?.rsrp)} / ${fmtSigned(serving?.sinr)}`} unit="dB" />
          <MetricTile
            label="Air Cipher"
            value={airSec?.cipherName ?? NO_DATA}
            tone={isNullCipher ? "bad" : "good"}
            mono
          />
        </div>
        <CaSpectrumXray
          carriers={carriers}
          dlMcsLabel={dlMcsLabel}
          ulMcsLabel={ulMcsLabel}
          ssbBeamId={ssbBeamId}
        />
      </StudioCard>

      <StudioCard
        title="4-Chain MIMO Oscilloscope"
        subtitle="1s live rolling PRX/DRX/RX2/RX3 RSRP, SINR & RSRQ traces with cross-polarization skew detection"
      >
        <MimoOscilloscope
          rsrpHistory={signalHistory.rsrp}
          sinrHistory={signalHistory.sinr}
          rsrqHistory={rsrqHistory}
          liveMimo={modem?.mimo ?? null}
        />
      </StudioCard>

      <StudioCard
        title="Serving & Neighbor Cell Table"
        subtitle="1-click Lock Trial prefills PCI, ARFCN, and band in the Keep-or-Revert tuning inspector"
        badge={
          scanQ.data?.scanRunning ? (
            <StatusPill tone="accent" dot>
              Scanning…
            </StatusPill>
          ) : (
            <StatusPill tone="neutral" mono>
              {cellRows.length} cells
            </StatusPill>
          )
        }
        action={
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              disabled={busyScan !== null || Boolean(scanQ.data?.scanRunning)}
              onClick={() => void onStartScan()}
              className="og-btn og-btn-primary og-btn-sm"
            >
              <Radar className="h-3.5 w-3.5" aria-hidden />
              {scanQ.data?.scanRunning ? "Scanning…" : "Start Survey"}
            </button>
            <button
              type="button"
              disabled={busyScan !== null}
              onClick={() => void onClearScan()}
              className="og-btn og-btn-sm"
              aria-label="Clear cached scan results"
            >
              <Trash2 className="h-3.5 w-3.5" aria-hidden />
            </button>
          </div>
        }
      >
        <ScrollTableWrap label="Serving and neighbor cellular sectors">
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
              {cellRows.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-3 py-6 text-center text-muted">
                    No neighbor or survey cells yet. Run Start Survey to scan nearby sectors.
                  </td>
                </tr>
              ) : (
                cellRows.map((row) => (
                  <tr key={row.key} className="hover:bg-fill/50">
                    <td className="px-3 py-2">
                      <StatusPill tone={row.source === "Serving" ? "good" : row.source === "Neighbor" ? "accent" : "neutral"}>
                        {row.source}
                      </StatusPill>
                    </td>
                    <td className="px-3 py-2 font-mono text-ink">
                      {row.rat} · {row.band}
                    </td>
                    <td className="tabular px-3 py-2 font-mono text-ink">{row.pci ?? NO_DATA}</td>
                    <td className="tabular px-3 py-2 font-mono text-ink-2">{row.arfcn ?? NO_DATA}</td>
                    <td className="tabular px-3 py-2 font-semibold text-ink">
                      {row.rsrp != null ? `${fmtSigned(row.rsrp)} dBm` : NO_DATA}
                    </td>
                    <td className="tabular px-3 py-2 text-ink-2">
                      {row.sinr != null ? `${fmtSigned(row.sinr)} dB` : NO_DATA} /{" "}
                      {row.rsrq != null ? `${fmtSigned(row.rsrq)} dB` : NO_DATA}
                    </td>
                    <td className="px-3 py-2 text-right">
                      <button
                        type="button"
                        disabled={row.pci == null || row.arfcn == null}
                        onClick={() => onLockRow(row)}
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
      </StudioCard>

      <RfTuningSheet
        open={sheetOpen}
        onClose={() => setSheetOpen(false)}
        activeTab={sheetTab}
        onSelectTab={setSheetTab}
        prefill={prefill}
      />
    </div>
  );
}
