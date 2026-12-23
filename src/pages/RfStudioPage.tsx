import { airCipher } from "@/lib/air-cipher";
import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, Clock, Lock, Radar, Radio, ShieldAlert, Sliders } from "lucide-react";
import { MetricTile, StudioCard } from "@/components/shell/OrbitalPrimitives";
import { QueryErrorBanner } from "@/components/ui";
import { clearCellScan, getCellScan, getRadioTuning, startCellScan } from "@/lib/api";
import { fmtSigned, NO_DATA } from "@/lib/format";
import { useSubRoute } from "@/stores/route-store";
import { useToastStore } from "@/stores/toast-store";
import { useRevertStore } from "@/stores/revert-store";
import { useWsStore } from "@/stores/ws-store";
import type { RadioTuningResponse } from "@/types/cellcore";
import { CaSpectrumXray } from "./rf/CaSpectrumXray";
import { CellSurveyPanel, type CellScanResp } from "./rf/CellSurveyPanel";
import { DieThermalsStrip } from "./rf/DieThermalsStrip";
import { MimoOscilloscope } from "./rf/MimoOscilloscope";
import { RfBandStudioCard } from "./rf/RfBandStudioCard";
import { RfTuningSheet, type LockPrefill, type TuningTab } from "./rf/RfTuningSheet";
import { ScheduledLocksPanel } from "./rf/ScheduledLocksPanel";

type StudioTab = "overview" | "bands" | "survey" | "schedules";

export function RfStudioPage() {
  const qc = useQueryClient();
  const modem = useWsStore((s) => s.modem);
  const signalHistory = useWsStore((s) => s.signalHistory);
  const rsrqHistory = useWsStore((s) => s.rsrqHistory);
  const align = useWsStore((s) => s.antennaAlign);

  const [subRoute] = useSubRoute("/radio", ["overview", "lock", "bands", "phy", "scan"] as const, "overview");
  const [studioTab, setStudioTab] = useState<StudioTab>("overview");
  const [sheetOpen, setSheetOpen] = useState(false);
  const [sheetTab, setSheetTab] = useState<TuningTab>("lock");
  const [prefill, setPrefill] = useState<LockPrefill | null>(null);
  const [busyScan, setBusyScan] = useState<string | null>(null);
  const [confirmSecs, setConfirmSecs] = useState<number | undefined>(undefined);

  // A trial that ended by itself put the previous settings back: read them again.
  const restored = useRevertStore((s) => s.restored);
  useEffect(() => {
    if (restored === 0) return;
    for (const key of ["cellular-tuning", "cellular-bands", "cellular-mode", "cell-lock-state"]) {
      void qc.invalidateQueries({ queryKey: [key] });
    }
  }, [restored, qc]);

  useEffect(() => {
    if (subRoute === "lock") {
      setStudioTab("schedules");
      setSheetTab("lock");
      setSheetOpen(true);
    } else if (subRoute === "bands") {
      setStudioTab("bands");
    } else if (subRoute === "phy") {
      setSheetTab("tuning");
      setSheetOpen(true);
    } else if (subRoute === "scan") {
      setStudioTab("survey");
    } else {
      setStudioTab("overview");
    }
  }, [subRoute]);

  const scanQ = useQuery({
    queryKey: ["cellular-scan"],
    queryFn: () => getCellScan<CellScanResp>(),
    // Neighbour cells are read fresh on every request; only while their tab is on screen.
    refetchInterval: (q) => (q.state.data?.scanRunning ? 3_000 : studioTab === "survey" ? 15_000 : false),
  });

  const phyQ = useQuery({
    queryKey: ["cellular-tuning"],
    queryFn: () => getRadioTuning<RadioTuningResponse>(),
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
  const cipher = airCipher(airSec);

  function openSheet(tab: TuningTab, nextPrefill?: LockPrefill) {
    if (nextPrefill) setPrefill(nextPrefill);
    setSheetTab(tab);
    setSheetOpen(true);
  }

  async function onStartScan(mode: "all" | "nr5g" | "lte") {
    setBusyScan("start");
    try {
      await startCellScan({ mode });
      void qc.invalidateQueries({ queryKey: ["cellular-scan"] });
      useToastStore.getState().push("Full RF cell survey started", "info", `Scanning nearby ${mode.toUpperCase()} sectors.`);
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
      {cipher.alert && (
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

      {/* Flagship Studio Multi-Tab Navigation Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-2xl border border-rule bg-raised/70 p-2">
        <div className="flex flex-wrap items-center gap-1" role="tablist" aria-label="RF Studio workspaces">
          {(
            [
              ["overview", "Spectrum & Scope", Activity],
              ["bands", "Bands & Presets", Radio],
              ["survey", "Neighbors & Survey", Radar],
              ["schedules", "Schedules & Dead-Man", Clock],
            ] as const
          ).map(([id, label, Icon]) => (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={studioTab === id}
              onClick={() => setStudioTab(id)}
              className={
                studioTab === id
                  ? "inline-flex items-center gap-1.5 rounded-xl bg-accent px-3 py-1.5 text-xs font-semibold text-on-accent"
                  : "inline-flex items-center gap-1.5 rounded-xl px-3 py-1.5 text-xs font-medium text-ink-2 hover:bg-fill hover:text-ink"
              }
            >
              <Icon className="h-3.5 w-3.5" aria-hidden />
              {label}
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <button type="button" onClick={() => openSheet("lock")} className="og-btn og-btn-sm">
            <Lock className="h-3.5 w-3.5" aria-hidden />
            Cell lock
          </button>
          <button type="button" onClick={() => openSheet("tuning")} className="og-btn og-btn-primary og-btn-sm">
            <Sliders className="h-3.5 w-3.5" aria-hidden />
            Radio tuning
          </button>
        </div>
      </div>

      {/* Carrier Aggregation Spectrum X-Ray (always visible anchor header in Overview) */}
      {studioTab === "overview" && (
        <>
          <StudioCard
            title="Carrier Aggregation Spectrum X-Ray"
            subtitle="Proportional MHz bandwidth allocation across PCC + SCC1..N with band tier, MIMO rank, and MCS"
          >
            <div className="mb-3 grid grid-cols-2 gap-2.5 sm:grid-cols-4">
              <MetricTile label="Serving PCI" value={serving?.pci ?? NO_DATA} mono />
              <MetricTile label="Serving ARFCN" value={serving?.arfcn ?? NO_DATA} mono />
              <MetricTile label="RSRP / SINR" value={`${fmtSigned(serving?.rsrp)} / ${fmtSigned(serving?.sinr)}`} unit="dB" />
              <MetricTile
                label="Air Cipher"
                value={cipher.label ?? NO_DATA}
                tone={cipher.tone}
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

          <DieThermalsStrip />

          <StudioCard
            title="4-Chain MIMO Oscilloscope"
            subtitle="Multi-window PRX/DRX/RX2/RX3 RSRP, SINR & RSRQ traces with interactive crosshair and skew detection"
          >
            <MimoOscilloscope
              rsrpHistory={signalHistory.rsrp}
              sinrHistory={signalHistory.sinr}
              rsrqHistory={rsrqHistory}
              liveMimo={modem?.mimo ?? null}
            />
          </StudioCard>

          <CellSurveyPanel
            serving={serving}
            scanData={scanQ.data}
            busyScan={busyScan}
            onStartScan={onStartScan}
            onClearScan={onClearScan}
            onLockPrefill={(pf) => openSheet("lock", pf)}
          />

          <ScheduledLocksPanel onOpenLockSheet={() => openSheet("lock")} />
        </>
      )}

      {studioTab === "bands" && <RfBandStudioCard confirmSecs={confirmSecs} setConfirmSecs={setConfirmSecs} />}

      {studioTab === "survey" && (
        <CellSurveyPanel
          serving={serving}
          scanData={scanQ.data}
          busyScan={busyScan}
          onStartScan={onStartScan}
          onClearScan={onClearScan}
          onLockPrefill={(pf) => openSheet("lock", pf)}
          initialMode="survey"
        />
      )}

      {studioTab === "schedules" && <ScheduledLocksPanel onOpenLockSheet={() => openSheet("lock")} />}

      <RfTuningSheet
        open={sheetOpen}
        onClose={() => setSheetOpen(false)}
        activeTab={sheetTab}
        onSelectTab={setSheetTab}
        prefill={prefill}
        confirmSecs={confirmSecs}
        setConfirmSecs={setConfirmSecs}
      />
    </div>
  );
}
