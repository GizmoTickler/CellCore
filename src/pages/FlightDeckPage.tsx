import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, Gauge, RefreshCw, ShieldCheck, Square, Zap } from "lucide-react";
import { MetricTile, StatusPill, StudioCard, StudioSplit, type PillTone } from "@/components/shell/OrbitalPrimitives";
import { Meter, QueryErrorBanner } from "@/components/ui";
import {
  getDataUsageCycle,
  getDiagnosticsHealth,
  getFailover,
  getOverviewPulse,
  getPhyCapacity,
  getUlShaperStatus,
  refreshModem,
  startSpeedtest,
  stopSpeedtest,
  streamPhyCapacity,
  triggerRrcWake,
  type PhyCapacitySnapshot,
} from "@/lib/api";
import { fmtSigned, formatBytes, formatMbps, formatPlan, NO_DATA, withUnit } from "@/lib/format";
import { useLinkVerdict } from "@/lib/use-link-verdict";
import { useDockStore } from "@/stores/dock-store";
import { useObsStore } from "@/stores/obs-store";
import { useSubRoute } from "@/stores/route-store";
import { useToastStore } from "@/stores/toast-store";
import { useWsStore } from "@/stores/ws-store";
import type { OverviewPulse } from "@/types/cellcore";
import type { FailoverStatus, UsageCycle } from "@/types/obs";
import { AssuranceInspectorSheet } from "./flight/AssuranceInspectorSheet";
import { CaEnvelopeStrip } from "./flight/CaEnvelopeStrip";
import { CellularSiliconSchematic } from "./flight/CellularSiliconSchematic";
import { FlightHistoryCharts } from "./flight/FlightHistoryCharts";
import { caTileMeta, ceilingMeta, congestionMeta, mimoTileMeta, offloadMeta, postureMeta } from "./flight/phy-format";
import { ServiceAssuranceCard } from "./flight/ServiceAssuranceCard";
import { TelemetryChart } from "./flight/TelemetryChart";

interface DiagnosticsHealthCheck {
  label: string;
  ok: boolean;
  detail: string;
}

interface DiagnosticsHealthResp {
  checks?: DiagnosticsHealthCheck[];
  passed?: number;
  total?: number;
  atChannel?: Record<string, unknown>;
}

export function FlightDeckPage() {
  const qc = useQueryClient();
  const modem = useWsStore((s) => s.modem);
  const traffic = useWsStore((s) => s.traffic);
  const trafficHistory = traffic.history;
  const transitPps = (traffic.rxPps ?? 0) + (traffic.txPps ?? 0);
  const internals = useWsStore((s) => s.internals);
  const speedtest = useWsStore((s) => s.speedtest);
  const latestRun = useWsStore((s) => s.speedtestHistory[0] ?? null);
  const hydrateBootstrap = useWsStore((s) => s.hydrateBootstrap);
  const [flightSub] = useSubRoute("/", ["overview", "tray-at", "tray-events", "tray-speedtest", "tray-diag"] as const, "overview");
  const verdict = useLinkVerdict();

  const wsConnected = useWsStore((s) => s.status === "connected");
  const wsFailover = useObsStore((s) => s.failover);
  const assurance = useObsStore((s) => s.assurance);
  const assuranceReceivedAt = useObsStore((s) => s.assuranceReceivedAt);
  const routerAssurance = useObsStore((s) => s.routerAssurance);
  const incidents = useObsStore((s) => s.incidents);
  const transitions = useObsStore((s) => s.transitions);
  const incidentsReceivedAt = useObsStore((s) => s.incidentsReceivedAt);
  const refreshAssurance = useObsStore((s) => s.refreshAssurance);
  const [ssePhy, setSsePhy] = useState<PhyCapacitySnapshot | null>(null);
  const [sseLive, setSseLive] = useState(false);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [inspectorOpen, setInspectorOpen] = useState(false);

  const phyQ = useQuery({ queryKey: ["phy-capacity"], queryFn: getPhyCapacity, refetchInterval: sseLive ? false : 5_000 });
  const shaperQ = useQuery({ queryKey: ["dataplane-shaper"], queryFn: getUlShaperStatus, refetchInterval: 15_000 });
  const pulseQ = useQuery({ queryKey: ["overview-pulse"], queryFn: () => getOverviewPulse<OverviewPulse>(), refetchInterval: 60_000 });
  const failoverQ = useQuery({ queryKey: ["failover-status"], queryFn: () => getFailover<FailoverStatus>(), refetchInterval: wsConnected ? false : 20_000 });
  const usageQ = useQuery({ queryKey: ["data-usage-cycle"], queryFn: () => getDataUsageCycle<UsageCycle>(), refetchInterval: 60_000 });
  const healthQ = useQuery({ queryKey: ["diagnostics-health"], queryFn: () => getDiagnosticsHealth<DiagnosticsHealthResp>(), refetchInterval: 60_000 });

  useEffect(() => {
    let es: EventSource | null = null;
    const onPhyEvent = (ev: MessageEvent) => {
      try {
        const parsed = JSON.parse(String(ev.data)) as PhyCapacitySnapshot;
        if (parsed && typeof parsed.dlPhyCeilingMbps === "number") {
          setSsePhy(parsed);
          setSseLive(true);
        }
      } catch {
        // ignore keepalive comments
      }
    };
    try {
      es = streamPhyCapacity();
      es.addEventListener("phy_capacity", onPhyEvent as EventListener);
      es.onmessage = onPhyEvent;
      es.onerror = () => setSseLive(false);
    } catch {
      setSseLive(false);
    }
    return () => {
      es?.removeEventListener("phy_capacity", onPhyEvent as EventListener);
      es?.close();
    };
  }, []);

  const phy =
    ssePhy && (!phyQ.data || ssePhy.updatedAtMs >= phyQ.data.updatedAtMs)
      ? ssePhy
      : (phyQ.data ?? ssePhy ?? null);
  const serving = modem?.serving ?? null;
  const posture = postureMeta(phy?.rrcCampPosture, serving?.band);
  const congestion = congestionMeta(phy?.preCongestionSignal);
  const offload = offloadMeta(phy, transitPps);
  const caTile = caTileMeta(phy);
  const mimoTile = mimoTileMeta(phy);
  const usage = usageQ.data ?? null;
  const failover = wsFailover ?? failoverQ.data ?? null;
  const pulse = pulseQ.data ?? null;
  const health = healthQ.data ?? null;
  const atState = typeof health?.atChannel?.state === "string" ? health.atChannel.state : null;
  const ceiling = ceilingMeta(phy);
  const openIncidents = incidents.filter((inc) => inc.state === "open");
  const firstError = phyQ.error ?? failoverQ.error ?? usageQ.error ?? pulseQ.error ?? healthQ.error;
  const verdictTone: PillTone =
    verdict.tone === "good" ? "good" : verdict.tone === "warn" ? "warn" : verdict.tone === "bad" ? "bad" : "neutral";

  async function runAction(id: string, fn: () => Promise<void>, errTitle: string) {
    setBusyAction(id);
    try {
      await fn();
    } catch (e) {
      useToastStore.getState().push(errTitle, "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusyAction(null);
    }
  }

  const mainCol = (
    <>
      {firstError && (
        <QueryErrorBanner
          title="Telemetry query error"
          error={firstError}
          onRetry={() => {
            void phyQ.refetch();
            void failoverQ.refetch();
            void usageQ.refetch();
            void pulseQ.refetch();
            void healthQ.refetch();
          }}
        />
      )}

      <StudioCard
        title="Cellular Silicon Datapath"
        subtitle="AF_QIPCRTR QMI pipeline from serving sector to upstream Ethernet edge"
        badge={<StatusPill tone={verdictTone} dot data-testid="flight-verdict-headline">{verdict.headline}</StatusPill>}
      >
        <CellularSiliconSchematic modem={modem} phy={phy} internals={internals} atState={atState} />
      </StudioCard>

      <ServiceAssuranceCard
        verdict={verdict}
        phy={phy}
        shaperRuntime={shaperQ.data?.runtime ?? null}
        routerAssurance={routerAssurance}
        openIncidentsCount={openIncidents.length}
        onOpenInspector={() => setInspectorOpen(true)}
      />

      <StudioCard
        title="Live Throughput vs. Est. PHY Ceiling"
        subtitle="60s real-time WAN RX/TX envelope against modeled 5G PHY capacity estimate"
        badge={<StatusPill tone={sseLive ? "good" : "neutral"} dot mono>{sseLive ? "SSE Live" : "Polling"}</StatusPill>}
      >
        <TelemetryChart history={trafficHistory} dlPhyCeilingMbps={phy?.dlPhyCeilingMbps ?? null} />
      </StudioCard>

      <StudioCard
        title="5G PHY Capacity Estimate & Pre-Congestion"
        subtitle="Modeled radio ceiling estimate, carrier aggregation depth, and uplink headroom"
        badge={<StatusPill tone={congestion.tone} dot>{congestion.label}</StatusPill>}
      >
        <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
          <MetricTile label={`${ceiling.prefix}DL PHY Ceiling`} value={phy && ceiling.known ? Math.round(phy.dlPhyCeilingMbps) : NO_DATA} unit="Mbps" hint={ceiling.confidence} tone={phy && ceiling.known && phy.dlPhyCeilingMbps >= 200 ? "good" : "neutral"} />
          <MetricTile label={`${ceiling.prefix}UL PHY Ceiling`} value={phy && ceiling.known ? Math.round(phy.ulPhyCeilingMbps) : NO_DATA} unit="Mbps" hint={ceiling.confidence} />
          <MetricTile label="UL Power Headroom" value={phy?.ulPowerHeadroomDb != null ? fmtSigned(phy.ulPowerHeadroomDb, { decimals: 1 }) : NO_DATA} unit="dB" hint={phy?.ulPowerLimited ? "Power limited" : phy?.ulPowerHeadroomDb != null ? "Not power limited" : undefined} tone={phy?.ulPowerLimited ? "warn" : "neutral"} />
          <MetricTile label="Active CA / BW" value={caTile.value} unit={caTile.unit} hint={caTile.hint} />
          <MetricTile label="MIMO Rank" value={mimoTile.value} hint={mimoTile.hint} />
          <MetricTile label="DL / UL MCS" value={phy?.dlMcs != null || phy?.ulMcs != null ? `${phy?.dlMcs ?? "—"} / ${phy?.ulMcs ?? "—"}` : NO_DATA} mono />
          <MetricTile label="Pre-Congestion" value={congestion.label} tone={congestion.tone} />
          <MetricTile label="HW Offload" value={offload.value} hint={offload.hint} tone={offload.tone} />
        </div>
        <dl className="mt-3 flex flex-wrap gap-x-5 gap-y-1 text-xs">
          <div className="flex gap-1.5">
            <dt className="text-muted">Based on</dt>
            <dd className="text-ink">{ceiling.basis}</dd>
          </div>
          <div className="flex gap-1.5">
            <dt className="text-muted">Maximum uplink power</dt>
            <dd className="tabular text-ink">{withUnit(phy?.ulMaxTxDbm, "dBm")}</dd>
          </div>
        </dl>
        <CaEnvelopeStrip
          carriers={modem?.carriers ?? []}
          rrcState={phy?.rrcState}
          configuredCarriers={phy?.configuredCarriers}
          configuredBwMhz={phy?.configuredBwMhz}
          waking={busyAction === "wake"}
          onWakeProbe={() =>
            void runAction(
              "wake",
              async () => {
                await triggerRrcWake();
                useToastStore.getState().push("5G carrier wake & CA probe triggered", "success");
                void qc.invalidateQueries({ queryKey: ["phy-capacity"] });
              },
              "5G wake failed"
            )
          }
        />
      </StudioCard>

      <StudioCard
        title="Failover Readiness & Data-Cap"
        subtitle="RRC camp posture, WAN failover role, and billing-cycle usage"
        badge={<StatusPill tone={posture.tone} dot>{posture.label}</StatusPill>}
      >
        <p className="mb-3 text-xs text-ink-2">{posture.detail}</p>
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
          <MetricTile
            label="Failover Role"
            value={failover ? (failover.active ? "ACTIVE WAN" : "STANDBY") : NO_DATA}
            tone={failover?.active ? "warn" : "good"}
            hint={failover?.hint ? `Hint: ${failover.hint.role} (${failover.hint.fresh ? "fresh" : "stale"})` : `${failover?.episodesTotal ?? 0} episodes`}
          />
          <MetricTile
            label="Cycle Data Used"
            value={usage ? formatBytes(usage.totalBytes) : NO_DATA}
            hint={usage?.quotaBytes ? `of ${formatPlan(usage.quotaBytes)} · ${usage.daysRemaining}d left` : usage ? `Day ${usage.daysElapsed}/${usage.cycleDays}` : undefined}
          />
          <MetricTile
            label="Health & LinkWatch"
            value={
              health?.passed != null && health?.total != null
                ? `${health.passed}/${health.total}`
                : pulse?.linkWatch?.state ?? NO_DATA
            }
            tone={
              health?.passed != null && health?.total != null
                ? health.passed === health.total
                  ? "good"
                  : health.passed >= Math.ceil(health.total / 2)
                    ? "warn"
                    : "bad"
                : "good"
            }
            hint={pulse ? `Cell Lock: ${pulse.cellLock.bypassed ? "Bypassed" : pulse.cellLock.active ? "Active" : pulse.cellLock.saved ? "Off until its schedule" : "Off"}` : undefined}
          />
        </div>
        {Array.isArray(health?.checks) && health.checks.length > 0 && (
          <div className="mt-3 flex flex-wrap gap-1.5">
            {health.checks.map((c) => (
              <StatusPill key={c.label} tone={c.ok ? "good" : "warn"} dot>
                {c.label}: {c.detail}
              </StatusPill>
            ))}
          </div>
        )}
        {usage?.usedPct != null && (
          <div className="mt-3 space-y-1">
            <div className="flex items-center justify-between text-[11px] text-muted">
              <span>Monthly Cap Utilization</span>
              <span className="tabular font-mono text-ink">
                {usage.usedPct.toFixed(1)}% {usage.projectedPct != null ? `(proj ${Math.round(usage.projectedPct)}%)` : ""}
              </span>
            </div>
            <Meter pct={usage.usedPct} tone={usage.usedPct >= 90 ? "bad" : usage.usedPct >= 75 ? "warn" : "accent"} label="Monthly data cap utilization" />
          </div>
        )}
      </StudioCard>

      <FlightHistoryCharts />
    </>
  );

  const inspectorCol = (
    <StudioCard
      title="Live Radio & Speedtest Pulse"
      subtitle="Instant carrier wake, on-demand speedtest, and radio telemetry sync"
      badge={<StatusPill tone={verdictTone} dot>{verdict.state}</StatusPill>}
    >
      <div className="space-y-3">
        <div className="rounded-xl border border-rule bg-raised/70 p-3 text-xs">
          <div className="flex items-center justify-between gap-2">
            <span className="font-semibold text-ink">{verdict.headline}</span>
            <span className="font-mono text-[11px] text-muted">{serving?.pci != null ? `PCI ${serving.pci}` : NO_DATA}</span>
          </div>
          <p className="mt-1 text-ink-2">{verdict.detail}</p>
          <div className="mt-2.5 grid grid-cols-2 gap-2 border-t border-rule pt-2.5">
            <div>
              <div className="text-[10px] uppercase tracking-wider text-muted">RSRP</div>
              <div className="tabular text-sm font-semibold text-ink">{serving?.rsrp != null ? `${fmtSigned(serving.rsrp)} dBm` : NO_DATA}</div>
            </div>
            <div>
              <div className="text-[10px] uppercase tracking-wider text-muted">SINR</div>
              <div className="tabular text-sm font-semibold text-ink">{serving?.sinr != null ? `${fmtSigned(serving.sinr)} dB` : NO_DATA}</div>
            </div>
            <div>
              <div className="text-[10px] uppercase tracking-wider text-muted">ARFCN</div>
              <div className="tabular font-mono text-xs text-ink">{serving?.arfcn ?? NO_DATA}</div>
            </div>
            <div>
              <div className="text-[10px] uppercase tracking-wider text-muted">Public IP</div>
              <div className="truncate font-mono text-xs text-ink">{modem?.publicIp ?? NO_DATA}</div>
            </div>
          </div>
        </div>

        <div className="flex flex-col gap-2">
          <button
            type="button"
            disabled={busyAction !== null}
            onClick={() =>
              void runAction(
                "wake",
                async () => {
                  await triggerRrcWake();
                  useToastStore.getState().push("5G carrier wake triggered", "success");
                  void qc.invalidateQueries({ queryKey: ["phy-capacity"] });
                },
                "5G wake failed"
              )
            }
            className="og-btn og-btn-primary w-full justify-center"
          >
            <Zap className="h-4 w-4" aria-hidden />
            {busyAction === "wake" ? "Waking 5G Carriers…" : "Wake 5G Carriers"}
          </button>

          <button
            type="button"
            disabled={busyAction !== null && busyAction !== "speedtest"}
            onClick={() =>
              void runAction(
                "speedtest",
                async () => {
                  if (speedtest.running) {
                    await stopSpeedtest();
                    useToastStore.getState().push("Speedtest stopped", "info");
                  } else {
                    await startSpeedtest({ engine: "cloudflare" });
                    useDockStore.getState().show("speedtest");
                    useToastStore.getState().push("Cloudflare 5G speedtest started", "info");
                  }
                },
                "Speedtest error"
              )
            }
            className={speedtest.running ? "og-btn og-btn-danger w-full justify-center" : "og-btn w-full justify-center"}
          >
            {speedtest.running ? <Square className="h-3.5 w-3.5" aria-hidden /> : <Gauge className="h-4 w-4" aria-hidden />}
            {speedtest.running ? `Stop Speedtest (${speedtest.phase})` : "Run 5G Speedtest"}
          </button>

          <button
            type="button"
            disabled={busyAction !== null}
            onClick={() =>
              void runAction(
                "refresh",
                async () => {
                  await refreshModem();
                  await hydrateBootstrap();
                  void qc.invalidateQueries({ queryKey: ["phy-capacity"] });
                  void qc.invalidateQueries({ queryKey: ["overview-pulse"] });
                  useToastStore.getState().push("Modem telemetry refreshed", "success");
                },
                "Modem refresh failed"
              )
            }
            className="og-btn w-full justify-center"
          >
            <RefreshCw className={busyAction === "refresh" ? "h-4 w-4 animate-spin" : "h-4 w-4"} aria-hidden />
            {busyAction === "refresh" ? "Refreshing…" : "Refresh Modem"}
          </button>
        </div>

        <div className="rounded-xl border border-rule bg-raised/70 p-3">
          <div className="mb-2 flex items-center justify-between text-xs">
            <span className="inline-flex items-center gap-1.5 font-semibold text-ink">
              <Activity className="h-3.5 w-3.5 text-accent" aria-hidden />
              {speedtest.running ? `Live Speedtest (${speedtest.phase})` : "Last Speedtest"}
            </span>
            {(speedtest.bufferbloatGrade || latestRun?.bufferbloatGrade) && (
              <StatusPill tone="accent" mono>Grade {speedtest.running ? speedtest.bufferbloatGrade : latestRun?.bufferbloatGrade}</StatusPill>
            )}
          </div>
          <div className="grid grid-cols-3 gap-2 text-center">
            {(
              [
                ["Down", formatMbps(speedtest.running ? speedtest.downloadMbps : latestRun?.downloadMbps), "Mbps"],
                ["Up", formatMbps(speedtest.running ? speedtest.uploadMbps : latestRun?.uploadMbps), "Mbps"],
                [
                  "Ping",
                  speedtest.running
                    ? speedtest.pingMs != null
                      ? String(Math.round(speedtest.pingMs))
                      : NO_DATA
                    : latestRun
                      ? String(Math.round(latestRun.pingMs))
                      : NO_DATA,
                  "ms",
                ],
              ] as const
            ).map(([lbl, val, u]) => (
              <div key={lbl} className="rounded-lg bg-fill/70 p-2">
                <div className="text-[10px] uppercase text-muted">{lbl}</div>
                <div className="tabular text-sm font-semibold text-ink">{val}</div>
                <div className="text-[10px] text-muted">{u}</div>
              </div>
            ))}
          </div>
          {speedtest.running && <div className="mt-2.5"><Meter pct={speedtest.progress} tone="accent" thin label="Speedtest progress" /></div>}
          {pulse && (
            <div className="mt-2.5 flex items-center justify-between border-t border-rule pt-2 text-[11px] text-muted">
              <span className="inline-flex items-center gap-1">
                <ShieldCheck className="h-3.5 w-3.5 text-good" aria-hidden />
                DSP TMD {pulse.dsp.tmdThrottling ? "Throttled" : "Nominal"}
              </span>
              <span className="tabular font-mono">SAR {pulse.dsp.sarState}</span>
            </div>
          )}
        </div>

        <div className="rounded-xl border border-rule bg-raised/70 p-3 text-xs">
          <div className="flex items-center justify-between gap-2">
            <span className="font-semibold text-ink">Assurance &amp; Diagnosis</span>
            <StatusPill tone={openIncidents.length > 0 ? "warn" : verdict.evidenceMode === "v6_limited" ? "warn" : "good"} mono>
              {openIncidents.length > 0 ? `${openIncidents.length} open` : verdict.evidenceMode === "v6_limited" ? "v6 limited" : "v7 active"}
            </StatusPill>
          </div>
          <p className="mt-1 text-[11px] text-ink-2">
            {openIncidents[0]?.diagnosis
              ? `Primary at open: ${openIncidents[0].diagnosis.primaryAtOpen.replace(/_/g, " ")}`
              : verdict.downstream.detail}
          </p>
          <button
            type="button"
            onClick={() => setInspectorOpen(true)}
            className="og-btn og-btn-sm mt-2 w-full justify-center"
          >
            Open Incident Timeline
          </button>
        </div>
      </div>
    </StudioCard>
  );

  return (
    <div data-flight-sub={flightSub}>
      <StudioSplit main={mainCol} inspector={inspectorCol} />
      <AssuranceInspectorSheet
        open={inspectorOpen}
        onClose={() => setInspectorOpen(false)}
        verdict={verdict}
        assurance={assurance}
        assuranceReceivedAt={assuranceReceivedAt}
        routerAssurance={routerAssurance}
        incidents={incidents}
        transitions={transitions}
        incidentsReceivedAt={incidentsReceivedAt}
        onRefresh={refreshAssurance}
      />
    </div>
  );
}
