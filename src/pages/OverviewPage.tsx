import React, { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Check, RefreshCw } from "lucide-react";
import { apiFetch } from "../lib/api";
import { disruptiveFetch, isCancelled } from "../lib/disruptive";
import { speedtestStartBody } from "../lib/speedtest-pref";
import { bitrateParts, fmtSigned } from "../lib/format.ts";
import { ratLabel, type LinkState } from "../lib/link-verdict.ts";
import { getBandMetadata } from "../lib/parsers";
import { useLinkVerdict } from "../lib/use-link-verdict";
import { cn, formatBinaryBytes, formatBytes, formatDayKey, formatDuration, formatLinkSpeed, formatMbps, formatPercent, formatPlan, formatTemp, NO_DATA } from "../lib/utils";
import { hrefFor, type Section } from "../stores/route-store";
import { useObsStore } from "../stores/obs-store";
import { useToastStore } from "../stores/toast-store";
import { useWsStore } from "../stores/ws-store";
import { verdictTone } from "../components/AppShell";
import { BarChart, LineChart, type ChartMarker } from "../components/Charts";
import { EventRow, FailoverBadge, eventLabel } from "../components/obs";
import {
  Button,
  Callout,
  Cols,
  CopyButton,
  DataTable,
  EmptyState,
  Fact,
  Facts,
  Fig,
  Figure,
  KV,
  KVGrid,
  Meter,
  PortBar,
  Readout,
  SegmentedTabs,
  Skeleton,
  StateWord,
  Tag,
  Term,
  type Column,
} from "../components/ui";
import type { CarrierComponent, OverviewPulse } from "../types/cellcore";
import type { UsageCycle } from "../types/obs";

const STATE_WORD: Record<LinkState, string> = {
  online: "Online",
  degraded: "Degraded",
  offline: "Offline",
  "no-service": "No service",
  "radio-off": "Radio off",
  "modem-silent": "Modem silent",
  checking: "Checking",
  "console-stale": "Not updating",
  "console-connecting": "Connecting",
  "console-down": "Disconnected",
};

/** The one next step offered when the link is not healthy. */
const RECOVERY: Partial<Record<LinkState, { label: string; section: Section; sub: string }>> = {
  degraded: { label: "Aim antenna", section: "/cellular", sub: "align" },
  offline: { label: "Open health checks", section: "/diagnostics", sub: "health" },
  "no-service": { label: "Scan for cells", section: "/cellular", sub: "scan" },
  "radio-off": { label: "Open radio settings", section: "/cellular", sub: "tuning" },
  "modem-silent": { label: "Open the service log", section: "/system", sub: "logs" },
};

function SectionLink({ section, sub, children }: { section: Section; sub: string; children: React.ReactNode }) {
  return (
    <a className="qm-link" href={hrefFor(section, sub)}>
      {children}
    </a>
  );
}

/* ───────── Row 1: Link ───────── */

const LinkSection = React.memo(function LinkSection() {
  const verdict = useLinkVerdict();
  const operator = useWsStore((s) => s.modem?.operator || null);
  const serving = useWsStore((s) => s.modem?.serving ?? null);
  const carriers = useWsStore((s) => s.modem?.carriers);
  const hydrateBootstrap = useWsStore((s) => s.hydrateBootstrap);
  const toast = useToastStore((s) => s.push);
  const [refreshing, setRefreshing] = useState(false);

  const tone = verdictTone(verdict.tone);
  const checking = verdict.state === "checking" || verdict.state === "console-connecting";
  const attached = serving != null && verdict.path.value !== "No cell";
  const count = carriers?.length ?? 0;
  const totalBw = (carriers ?? []).reduce((sum, c) => sum + (c.bandwidthMhz ?? 0), 0);
  const recovery = RECOVERY[verdict.state];

  async function refresh() {
    setRefreshing(true);
    try {
      await apiFetch("/api/v1/modem/refresh", { method: "POST", body: "{}" });
      await hydrateBootstrap();
    } catch (e) {
      toast("Refresh failed", "error", e instanceof Error ? e.message : undefined);
    } finally {
      setRefreshing(false);
    }
  }

  // The operator and technology have their own facts; the path adds only the failover role.
  const pathRole = verdict.path.sub.includes(" · ") ? verdict.path.sub.split(" · ").slice(1).join(" · ") : undefined;

  return (
    <section
      aria-labelledby="st-link"
      className={cn(tone === "warn" && "bg-warn-soft", tone === "bad" && "bg-bad-soft", (tone === "warn" || tone === "bad") && "max-lg:-mx-4 max-lg:!px-4 lg:-ml-4 lg:rounded-ctl lg:!pl-4")}
    >
      <div className="qm-sec-h">
        <span className="qm-eyebrow">Link</span>
        <FailoverBadge />
        <div className="qm-meta">
          <button type="button" className="qm-btn qm-btn-ghost qm-btn-sm qm-btn-icon -my-1 -mr-2 max-lg:-mr-3.5" onClick={refresh} disabled={refreshing} aria-label="Refresh radio telemetry" title="Refresh radio telemetry">
            <RefreshCw className="h-3.5 w-3.5" aria-hidden />
          </button>
        </div>
      </div>
      <h1 id="st-link" data-route-heading tabIndex={-1} role="status" aria-live="polite" className="qm-verdict flex items-center gap-3 focus:outline-none" title={verdict.headline}>
        <span className="qm-dot" data-size="lg" data-tone={tone} data-hollow={!verdict.live ? "" : undefined} aria-hidden />
        {STATE_WORD[verdict.state]}
      </h1>
      <p className="mt-2.5 max-w-[56ch] text-ink-2">{verdict.detail}</p>
      {recovery && (
        <a className="qm-btn mt-3" href={hrefFor(recovery.section, recovery.sub)}>
          {recovery.label}
        </a>
      )}
      {checking ? (
        <div className="mt-5 grid grid-cols-2 gap-x-4 gap-y-5 border-t border-rule pt-3 sm:grid-cols-3" aria-hidden>
          {[0, 1, 2, 3, 4, 5].map((i) => (
            <div key={i} className="space-y-2">
              <Skeleton className="h-2.5 w-14" />
              <Skeleton className="h-3.5 w-24" />
            </div>
          ))}
        </div>
      ) : (
        <Facts className="mt-5">
          <Fact label="Path" sub={pathRole} title={`${verdict.path.value} ${verdict.path.sub}`}>
            {verdict.path.value}
          </Fact>
          <Fact label="Internet" sub={verdict.latencyMs != null ? (verdict.lossPct ? `${verdict.lossPct}% loss` : "no loss") : verdict.internet.sub} title={`${verdict.internet.value} ${verdict.internet.sub}`}>
            {verdict.latencyMs != null ? <Fig>{`${Math.round(verdict.latencyMs)} ms`}</Fig> : verdict.internet.value}
          </Fact>
          <Fact label="Session" sub={verdict.session.sub} title={`${verdict.session.value} ${verdict.session.sub}`}>
            {verdict.session.value}
          </Fact>
          <Fact label="Operator" sub={attached && serving?.mcc ? <span className="qm-fig font-normal">{`${serving.mcc}-${serving.mnc}`}</span> : undefined}>
            {operator ?? NO_DATA}
          </Fact>
          <Fact label="Technology" sub={attached ? serving?.duplexMode : undefined}>
            {attached ? ratLabel(serving?.rat) : NO_DATA}
          </Fact>
          <Fact label="Aggregation" sub={count > 0 && totalBw > 0 ? <Fig className="font-normal">{`${totalBw} MHz`}</Fig> : undefined}>
            {count > 1 ? `${count} carriers` : attached ? "Single carrier" : NO_DATA}
          </Fact>
        </Facts>
      )}
    </section>
  );
});

/* ───────── Row 1: Signal ───────── */

const SIGNAL_CHART_EVENT_TYPES = new Set(["handover", "band_change", "ca_change", "rat_change", "quecwatch_recovery", "failover_start", "failover_end"]);

function toEpochMs(ts: number): number {
  return ts < 1e12 ? ts * 1000 : ts;
}

type SigMetric = "rsrp" | "sinr" | "rsrq";

/** Three hours of one-minute samples with radio events marked. Mounted only while open. */
function SignalHistory() {
  const [metric, setMetric] = useState<SigMetric>("rsrp");
  const signalHistory = useWsStore((s) => s.signalHistory);
  const rsrqHistory = useWsStore((s) => s.rsrqHistory);
  const recentEvents = useObsStore((s) => s.recent);

  const points = metric === "rsrp" ? signalHistory.rsrp : metric === "sinr" ? signalHistory.sinr : rsrqHistory;
  const series = useMemo(() => [{ label: metric.toUpperCase(), values: points.map((p) => p.value), unit: metric === "rsrp" ? " dBm" : " dB" }], [points, metric]);
  const labels = useMemo(() => points.map((p) => p.label), [points]);
  const xTicks = useMemo(() => (points.length > 1 ? [points[0].label, points[Math.floor(points.length / 2)].label, points[points.length - 1].label] : undefined), [points]);

  const markers = useMemo<ChartMarker[]>(() => {
    if (points.length < 2 || recentEvents.length === 0) return [];
    const ptMs = points.map((p) => toEpochMs(p.ts));
    const out: ChartMarker[] = [];
    for (const ev of recentEvents) {
      if (!SIGNAL_CHART_EVENT_TYPES.has(ev.type)) continue;
      const evMs = toEpochMs(ev.ts);
      if (evMs < ptMs[0] - 60_000 || evMs > ptMs[ptMs.length - 1] + 60_000) continue;
      let best = 0;
      for (let i = 1; i < ptMs.length; i++) if (Math.abs(ptMs[i] - evMs) < Math.abs(ptMs[best] - evMs)) best = i;
      out.push({
        index: best,
        label: ev.title || eventLabel(ev.type),
        tone: ev.severity === "critical" || ev.type === "quecwatch_recovery" ? "danger" : ev.severity === "warning" || ev.type === "failover_start" ? "warn" : "info",
      });
    }
    return out;
  }, [points, recentEvents]);

  return (
    <div className="mt-6 border-t border-rule pt-4" id="st-signal-history">
      <div className="qm-sec-h">
        <span className="qm-eyebrow">Last 3 hours</span>
        <span className="text-xs text-muted">one-minute samples</span>
        <div className="qm-meta">
          <SegmentedTabs
            ariaLabel="Metric"
            value={metric}
            onChange={setMetric}
            options={[
              { id: "rsrp", label: "RSRP" },
              { id: "sinr", label: "SINR" },
              { id: "rsrq", label: "RSRQ" },
            ]}
          />
        </div>
      </div>
      <LineChart series={series} labels={labels} xTicks={xTicks} markers={markers} height={160} emptyLabel="Waiting for one-minute signal samples" ariaLabel={`${metric.toUpperCase()} over the last three hours`} />
    </div>
  );
}

const SignalSection = React.memo(function SignalSection() {
  const serving = useWsStore((s) => s.modem?.serving ?? null);
  const [history, setHistory] = useState(false);
  return (
    <section aria-labelledby="st-signal">
      <div className="qm-sec-h">
        <span className="qm-eyebrow" id="st-signal">
          Signal
        </span>
        <div className="qm-meta flex items-center gap-4">
          <button type="button" className="qm-link" aria-expanded={history} aria-controls="st-signal-history" onClick={() => setHistory((v) => !v)}>
            {history ? "Hide history" : "History"}
          </button>
          <SectionLink section="/cellular" sub="align">
            Aim antenna
          </SectionLink>
        </div>
      </div>
      <Readout metric="rsrp" value={serving?.rsrp} size="xl" />
      <div className="mt-4 grid grid-cols-2 gap-6">
        <Readout metric="sinr" value={serving?.sinr} />
        <Readout metric="rsrq" value={serving?.rsrq} />
      </div>
      {history && <SignalHistory />}
    </section>
  );
});

/* ───────── Row 2: Throughput ───────── */

const ThroughputSection = React.memo(function ThroughputSection() {
  const rxBps = useWsStore((s) => s.traffic.rxBps);
  const txBps = useWsStore((s) => s.traffic.txBps);
  const history = useWsStore((s) => s.traffic.history);
  const speedtest = useWsStore((s) => s.speedtest);
  const resetSpeedtest = useWsStore((s) => s.resetSpeedtest);
  const toast = useToastStore((s) => s.push);
  const [busy, setBusy] = useState(false);

  const series = useMemo(
    () => [
      { label: "Download", values: history.map((p) => p.rxBps / 1e6), unit: " Mbps" },
      { label: "Upload", values: history.map((p) => p.txBps / 1e6), unit: " Mbps" },
    ],
    [history]
  );
  const peaks = useMemo(() => ({ rx: history.reduce((m, p) => Math.max(m, p.rxBps), 0), tx: history.reduce((m, p) => Math.max(m, p.txBps), 0) }), [history]);
  // The buffer holds one sample a second, at most two minutes of them: say how much is drawn.
  const span = history.length >= 90 ? "last 2 min" : history.length >= 45 ? "last minute" : history.length > 1 ? `last ${history.length} s` : "waiting for samples";
  const xTicks = history.length >= 90 ? ["−2 min", "−1 min", "now"] : history.length > 1 ? [`−${history.length} s`, "now"] : undefined;
  // No traffic sample yet means "unknown", not zero.
  const rx = bitrateParts(history.length > 0 ? rxBps : null);
  const tx = bitrateParts(history.length > 0 ? txBps : null);
  const running = speedtest.running;
  const testing = running || speedtest.phase !== "idle";

  async function startSpeedtest() {
    setBusy(true);
    try {
      await disruptiveFetch("speedtest", "/api/v1/speedtest/start", { method: "POST", body: speedtestStartBody() });
      resetSpeedtest();
    } catch (e) {
      if (!isCancelled(e)) toast("Speedtest failed to start", "error", e instanceof Error ? e.message : undefined);
    } finally {
      setBusy(false);
    }
  }
  async function stopSpeedtest() {
    setBusy(true);
    try {
      await apiFetch("/api/v1/speedtest/stop", { method: "POST", body: JSON.stringify({}) });
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-labelledby="st-tp">
      <div className="qm-sec-h">
        <span className="qm-eyebrow" id="st-tp">
          Throughput
        </span>
        <span className="text-xs text-muted max-sm:hidden">Mbps · {span}</span>
        <div className="qm-meta flex items-center gap-4">
          {!testing && (
            <Button variant="link" onClick={startSpeedtest} disabled={busy}>
              Run speedtest
            </Button>
          )}
          <SectionLink section="/diagnostics" sub="speedtest">
            Speedtest
          </SectionLink>
        </div>
      </div>
      <div className="grid gap-x-6 gap-y-4 sm:grid-cols-[150px_minmax(0,1fr)]">
        <div className="grid grid-cols-2 content-start gap-x-4 gap-y-3 sm:grid-cols-1">
          {[
            { label: "Download", rate: rx, i: 0 },
            { label: "Upload", rate: tx, i: 1 },
          ].map((f) => (
            <div key={f.label}>
              <div className="mb-1 flex items-center gap-1.5 text-xs text-muted">
                <i aria-hidden className={cn("inline-block h-0 w-3.5 border-t-2", f.i === 0 ? "border-accent" : "border-dashed border-series-2")} />
                {f.label}
              </div>
              <div className="qm-fig qm-fig-md">
                {f.rate.value}
                <span className="qm-unit">{f.rate.unit}</span>
              </div>
            </div>
          ))}
          <dl className="col-span-2 grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 border-t border-rule pt-2 text-xs sm:col-span-1">
            <dt className="text-muted">Peak down</dt>
            <dd className="qm-fig text-right">{peaks.rx > 0 ? formatMbps(peaks.rx / 1e6) : NO_DATA}</dd>
            <dt className="text-muted">Peak up</dt>
            <dd className="qm-fig text-right">{peaks.tx > 0 ? formatMbps(peaks.tx / 1e6) : NO_DATA}</dd>
          </dl>
        </div>
        <LineChart series={series} xTicks={xTicks} min={0} height={148} peak emptyLabel="Waiting for traffic samples" ariaLabel={`Download and upload rate, ${span}`} />
      </div>
      {testing && (
        <div className="mt-4 border-t border-rule pt-3" role="status">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
            <span className="font-[550] capitalize">Speedtest · {speedtest.phase}</span>
            <Fig className="text-xs">{`↓ ${formatMbps(speedtest.downloadMbps)} Mbps`}</Fig>
            <Fig className="text-xs">{`↑ ${formatMbps(speedtest.uploadMbps)} Mbps`}</Fig>
            {speedtest.bufferbloatGrade && <span className="text-xs text-muted">Latency under load: grade {speedtest.bufferbloatGrade}</span>}
            <span className="qm-fig ml-auto text-xs text-muted">{speedtest.progress}%</span>
            {running && (
              <Button size="sm" onClick={stopSpeedtest} disabled={busy}>
                Stop
              </Button>
            )}
          </div>
          <Meter className="mt-2" pct={speedtest.progress} tone="accent" thin label="Speedtest progress" />
        </div>
      )}
    </section>
  );
});

/* ───────── Row 2: Data usage ───────── */

const UsageSection = React.memo(function UsageSection() {
  const dataUsage = useWsStore((s) => s.dataUsage);
  const summary = useWsStore((s) => s.usageSummary);
  const cycleQ = useQuery({
    queryKey: ["usage-cycle"],
    queryFn: () => apiFetch<UsageCycle>("/api/v1/network/data-usage/cycle"),
    staleTime: 25_000,
    refetchInterval: 60_000,
    retry: false,
  });
  const cycle = cycleQ.data ?? null;

  const daily = useMemo(() => (cycle?.daily?.length ? cycle.daily : (dataUsage?.daily ?? [])).slice(-14), [cycle, dataUsage]);
  const bars = useMemo(() => daily.map((d) => (d.rxBytes + d.txBytes) / 1e9), [daily]);
  const todayBytes = summary ? summary.todayRx + summary.todayTx : cycle ? cycle.today.rxBytes + cycle.today.txBytes : null;
  const total = cycle ? cycle.totalBytes : summary ? summary.monthRx + summary.monthTx : null;
  const rx = cycle ? cycle.rxBytes : (summary?.monthRx ?? null);
  const tx = cycle ? cycle.txBytes : (summary?.monthTx ?? null);
  const [num, unit] = total != null ? formatBytes(total, 1).split(" ") : [NO_DATA, ""];
  const used = cycle?.usedPct ?? null;
  const quota = cycle?.quotaBytes ?? null;

  return (
    <section aria-labelledby="st-usage">
      <div className="qm-sec-h">
        <span className="qm-eyebrow" id="st-usage">
          Data usage
        </span>
        <span className="text-xs text-muted">GB per day · {daily.length || 14} days</span>
        <div className="qm-meta">
          <SectionLink section="/network" sub="usage">
            Usage
          </SectionLink>
        </div>
      </div>
      <div className="flex items-end gap-6">
        <div>
          <div className="mb-1 text-xs text-muted">{cycle ? "This cycle" : "This month"}</div>
          <div className="qm-fig qm-fig-lg">
            {num}
            <span className="qm-unit">{unit}</span>
          </div>
        </div>
        <dl className="ml-auto grid grid-cols-[auto_auto] gap-x-4 gap-y-0.5 text-xs">
          <dt className="text-muted">Today</dt>
          <dd className="text-right">
            <Fig>{todayBytes != null ? formatBytes(todayBytes, 1) : NO_DATA}</Fig>
          </dd>
          <dt className="text-muted">Download</dt>
          <dd className="text-right">
            <Fig>{rx != null ? formatBytes(rx, 1) : NO_DATA}</Fig>
          </dd>
          <dt className="text-muted">Upload</dt>
          <dd className="text-right">
            <Fig>{tx != null ? formatBytes(tx, 1) : NO_DATA}</Fig>
          </dd>
        </dl>
      </div>
      {bars.length > 0 ? (
        <BarChart
          className="mt-4"
          values={bars}
          height={92}
          startLabel={daily[0]?.date ? formatDayKey(daily[0].date) : undefined}
          endLabel="Today"
          annotate={(v) => `${v.toFixed(1)} GB`}
          ariaLabel={`Daily data use for the last ${bars.length} days${todayBytes != null ? `. Today ${formatBytes(todayBytes, 1)}.` : ""}`}
        />
      ) : (
        <p className="mt-4 text-xs text-muted">No daily history recorded yet.</p>
      )}
      {quota != null && used != null && (
        <div className="mt-3 border-t border-rule pt-3">
          <div className="mb-1.5 flex items-baseline justify-between gap-3 text-xs text-muted">
            <span className="min-w-0">
              Plan <Fig className="text-ink">{formatPlan(quota)}</Fig> · {cycle!.daysRemaining} {cycle!.daysRemaining === 1 ? "day" : "days"} left
              {cycle!.projectedPct != null ? ` · on pace for ${Math.round(cycle!.projectedPct)}%` : ""}
            </span>
            <span className="shrink-0">
              <span className="qm-fig text-ink">{formatPercent(used)}</span> used{used >= 95 ? <StateWord tone="bad" className="ml-2">Nearly out</StateWord> : used >= 80 ? <StateWord tone="warn" className="ml-2">Running low</StateWord> : null}
            </span>
          </div>
          <Meter pct={used} tone={used >= 95 ? "bad" : used >= 80 ? "warn" : "muted"} thin label="Plan used" />
        </div>
      )}
    </section>
  );
});

/* ───────── Row 3: Carriers ───────── */

const CarriersSection = React.memo(function CarriersSection() {
  const carriersRaw = useWsStore((s) => s.modem?.carriers);
  const serving = useWsStore((s) => s.modem?.serving ?? null);
  const carriers = useMemo(() => carriersRaw ?? [], [carriersRaw]);
  const maxBw = Math.max(1, ...carriers.map((c) => c.bandwidthMhz ?? 0));
  const down = carriers.reduce((sum, c) => sum + (c.bandwidthMhz ?? 0), 0);
  const up = carriers.reduce((sum, c) => sum + (c.role === "PCC" || c.ulConfigured ? (c.ulBandwidthMhz ?? (c.role === "PCC" ? (serving?.ulBandwidthMhz ?? 0) : 0)) : 0), 0);

  const columns = useMemo<Array<Column<CarrierComponent>>>(
    () => [
      { id: "role", header: "Role", width: "56px", cell: (c) => <Tag solid={c.role === "PCC"}>{c.role}</Tag> },
      { id: "band", header: "Band", num: true, width: "64px", cell: (c) => <span title={getBandMetadata(c.band).spectrum}>{c.band}</span> },
      {
        id: "spectrum",
        header: "Spectrum",
        noFold: true,
        cell: (c) => <Meter thin pct={((c.bandwidthMhz ?? 0) / maxBw) * 100} tone={c.role === "PCC" ? "accent" : "muted"} className="min-w-12" />,
      },
      { id: "width", header: "Width, MHz", align: "right", num: true, cell: (c) => c.bandwidthMhz ?? NO_DATA },
      { id: "arfcn", header: <Term k="arfcn">ARFCN</Term>, align: "right", num: true, priority: 2, cell: (c) => c.arfcn },
      { id: "pci", header: <Term k="pci">PCI</Term>, align: "right", num: true, priority: 2, cell: (c) => c.pci ?? NO_DATA },
      { id: "mimo", header: "MIMO DL×UL", align: "right", num: true, priority: 3, cell: (c) => (c.dlMimoLayers != null ? `${c.dlMimoLayers}×${c.ulMimoLayers ?? 1}` : NO_DATA) },
      {
        id: "ul",
        header: "Uplink",
        priority: 3,
        foldText: (c) => (c.role === "PCC" || c.ulConfigured ? <Check className="inline h-3 w-3 text-good-ink" aria-label="yes" /> : NO_DATA),
        cell: (c) =>
          c.role === "PCC" || c.ulConfigured ? (
            <span className="inline-flex items-center gap-1 text-xs font-[550]">
              <Check className="h-3.5 w-3.5 text-good-ink" aria-hidden />
              UL
            </span>
          ) : (
            <span className="text-muted">{NO_DATA}</span>
          ),
      },
    ],
    [maxBw]
  );

  return (
    <section aria-labelledby="st-carriers">
      <div className="qm-sec-h">
        <span className="qm-eyebrow" id="st-carriers">
          Carriers
        </span>
        {down > 0 && (
          <span className="whitespace-nowrap text-xs text-muted">
            <span className="qm-fig text-ink-2">{down}</span> MHz down{up > 0 && (
              <>
                {" "}
                · <span className="qm-fig text-ink-2">{up}</span> MHz up
              </>
            )}
          </span>
        )}
        <div className="qm-meta flex items-center gap-4">
          <SectionLink section="/cellular" sub="lock">
            Lock this cell
          </SectionLink>
          <span className="max-sm:hidden">
            <SectionLink section="/cellular" sub="bands">
              Bands
            </SectionLink>
          </span>
        </div>
      </div>
      <DataTable
        caption="Component carriers in use"
        columns={columns}
        rows={carriers}
        rowKey={(c, i) => `${c.arfcn}-${i}`}
        empty={<EmptyState title={serving ? `Single carrier on ${serving.band}${serving.dlBandwidthMhz ? `, ${serving.dlBandwidthMhz} MHz` : ""}` : "No carrier report yet"} hint={serving ? undefined : "The modem lists its carriers once it is attached to a cell."} />}
      />
    </section>
  );
});

/* ───────── Row 3: Antennas ───────── */

const ANT_ROLES = ["PRX · TX0", "DRX", "MIMO · TX1", "MIMO"] as const;
const EMPTY: Array<number | null> = [null, null, null, null];

const AntennasSection = React.memo(function AntennasSection() {
  const rsrp = useWsStore((s) => s.modem?.mimo?.rsrp ?? EMPTY);
  const sinr = useWsStore((s) => s.modem?.mimo?.sinr ?? EMPTY);
  const labels = useWsStore((s) => s.settings?.antennaLabels);

  const valid = rsrp.filter((v): v is number => v != null && Number.isFinite(v));
  const best = valid.length ? Math.max(...valid) : null;
  const spread = valid.length >= 2 ? Math.round((best! - Math.min(...valid)) * 10) / 10 : null;
  const weakest = spread != null && spread > 6 ? rsrp.indexOf(Math.min(...valid)) : -1;
  const name = (i: number) => labels?.[i]?.trim() || `RX${i}`;

  return (
    <section aria-labelledby="st-ant">
      <div className="qm-sec-h">
        <span className="qm-eyebrow" id="st-ant">
          Antennas
        </span>
        {spread != null && (
          <span className="text-xs text-muted">
            spread <span className="qm-fig text-ink-2">{spread}</span> dB
          </span>
        )}
        <div className="qm-meta">
          <SectionLink section="/cellular" sub="align">
            Aim
          </SectionLink>
        </div>
      </div>
      <table className="qm-tbl">
        <caption className="qm-sr-only">Signal on each of the four receive ports</caption>
        <thead>
          <tr>
            <th scope="col">Port</th>
            <th scope="col" style={{ width: "42%" }}>
              RSRP
            </th>
            <th scope="col" data-align="right">
              <span className="normal-case tracking-normal">dBm</span>
            </th>
            <th scope="col" data-align="right">
              SINR
            </th>
          </tr>
        </thead>
        <tbody>
          {[0, 1, 2, 3].map((i) => (
            <tr key={i}>
              <td>
                <span className="font-[550]">{name(i)}</span>
                <span className="ml-2 text-2xs text-muted">
                  {labels?.[i]?.trim() ? `RX${i} · ` : ""}
                  {ANT_ROLES[i]}
                </span>
              </td>
              <td>
                <PortBar rsrp={rsrp[i]} weak={i === weakest} />
              </td>
              <td data-num="" data-align="right" className={rsrp[i] == null ? "text-muted" : undefined}>
                <Figure value={rsrp[i]} />
              </td>
              <td data-num="" data-align="right" className="text-ink-2">
                {sinr[i] != null ? fmtSigned(sinr[i]) : NO_DATA}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {weakest >= 0 && (
        <Callout tone="warn" className="mt-3" title={`${name(weakest)} is ${spread} dB below the strongest port`}>
          A spread above 6 dB usually means a loose connector, a damaged cable or one element pointing away from the tower.
        </Callout>
      )}
    </section>
  );
});

/* ───────── Row 4: Events, addresses ───────── */

const EventsSection = React.memo(function EventsSection() {
  const recent = useObsStore((s) => s.recent);
  const failover = useObsStore((s) => s.failover);
  return (
    <section aria-labelledby="st-events">
      <div className="qm-sec-h">
        <span className="qm-eyebrow" id="st-events">
          Recent events
        </span>
        <div className="qm-meta">
          <SectionLink section="/diagnostics" sub="events">
            Events
          </SectionLink>
        </div>
      </div>
      {failover?.active && <p className="mb-2 text-xs text-warn-ink">Carrying failover traffic: scheduled restarts, lock schedules and LinkWatch resets wait.</p>}
      {recent.length > 0 ? (
        <div>
          {recent.slice(0, 5).map((e) => (
            <EventRow key={e.id} event={e} />
          ))}
        </div>
      ) : (
        <EmptyState title="No events recorded yet" hint="Handovers, carrier changes, recoveries and failover appear here as they happen." />
      )}
    </section>
  );
});

function usePulse() {
  // Shares its cache entry with the shell's banner: one request for both.
  return useQuery({
    queryKey: ["overview-pulse"],
    queryFn: () => apiFetch<OverviewPulse>("/api/v1/overview/pulse"),
    staleTime: 25_000,
    refetchInterval: 30_000,
    retry: false,
  });
}

function Copyable({ value }: { value: string | null | undefined }) {
  if (!value) return <>{NO_DATA}</>;
  return (
    <span className="inline-flex items-center gap-1">
      {value}
      <CopyButton value={value} className="-my-1" />
    </span>
  );
}

const AddressesSection = React.memo(function AddressesSection() {
  const bearer = useWsStore((s) => s.modem?.bearers?.find((b) => b.ipv4 || b.ipv6) ?? s.modem?.bearers?.[0] ?? null);
  const publicIp = useWsStore((s) => s.modem?.publicIp ?? null);
  const internals = useWsStore((s) => s.internals);
  const pulseQ = usePulse();
  const pulse = pulseQ.data;

  const isClat = Boolean(bearer?.ipv4?.startsWith("192.0.0."));
  const dns = Array.from(new Set([bearer?.ipv4Dns1, bearer?.ipv4Dns2, bearer?.ipv6Dns1, bearer?.ipv6Dns2].filter((x): x is string => Boolean(x))));

  const tunnels: string[] = [];
  let tunnelTone: "good" | "warn" | "muted" = "muted";
  if (pulse?.warp.mode && pulse.warp.mode !== "off" && pulse.warp.usable) tunnels.push(`WARP ${pulse.warp.mode}`);
  if (pulse?.tailscale.running && pulse.tailscale.loggedIn) tunnels.push("Tailscale");
  const cfRunning = pulse?.cloudflared.running ?? Boolean(internals?.cloudflaredRunning);
  const cfHa = pulse?.cloudflared.haConnections ?? internals?.cloudflaredHaConnections ?? 0;
  if (cfRunning && cfHa > 0) tunnels.push(`Cloudflare, ${cfHa} links`);
  if (tunnels.length) tunnelTone = "good";
  const tunnelIssue = pulse?.tailscale.enabled && pulse.tailscale.running && !pulse.tailscale.loggedIn ? "Tailscale needs sign-in" : (pulse?.cloudflared.enabled ?? Boolean(internals?.cloudflaredPresent)) && !(cfRunning && cfHa > 0) ? "Cloudflare tunnel down" : null;
  if (tunnelIssue) tunnelTone = "warn";

  return (
    <section aria-labelledby="st-addr">
      <div className="qm-sec-h">
        <span className="qm-eyebrow" id="st-addr">
          Addresses
        </span>
        {bearer && (
          <span className="text-xs text-muted">
            {bearer.apn || "APN"} · {bearer.ipType}
          </span>
        )}
        <div className="qm-meta">
          <SectionLink section="/network" sub="lan">
            Network
          </SectionLink>
        </div>
      </div>
      <KVGrid flush>
        <KV label="Public IP">
          <Copyable value={publicIp} />
        </KV>
        <KV label={isClat ? "WAN IPv4 (464XLAT)" : "WAN IPv4"}>
          <Copyable value={bearer?.ipv4} />
        </KV>
        <KV label="WAN IPv6">
          <Copyable value={bearer?.ipv6} />
        </KV>
        <KV label="DNS">{dns.join(", ") || NO_DATA}</KV>
        <KV label="Remote access" text>
          {pulseQ.isError && !pulse ? (
            <span className="text-muted">Unavailable</span>
          ) : pulseQ.isLoading ? (
            <span className="text-muted">Checking</span>
          ) : (
            <StateWord tone={tunnelTone}>{tunnelIssue ?? (tunnels.length ? tunnels.join(" · ") : "None")}</StateWord>
          )}
        </KV>
      </KVGrid>
    </section>
  );
});

/* ───────── Row 5: Device ───────── */

const DeviceSection = React.memo(function DeviceSection() {
  const settings = useWsStore((s) => s.settings);
  const internals = useWsStore((s) => s.internals);
  const thermals = useWsStore((s) => s.modem?.thermals);
  const memory = useWsStore((s) => s.memory);
  const lanIface = useWsStore((s) => s.traffic.lanIface);
  const sessionUptime = useWsStore((s) => s.sessionUptime);
  const deviceUptime = useWsStore((s) => s.deviceUptime);
  const lastRun = useWsStore((s) => s.speedtestHistory[0] ?? null);
  const pulse = usePulse().data;

  const hottest = useMemo(() => {
    const list = thermals ?? [];
    return list.length ? list.reduce((max, cur) => (cur.celsius > max.celsius ? cur : max), list[0]) : null;
  }, [thermals]);
  const throttling = Boolean(pulse?.dsp.tmdThrottling);
  const heatTone = throttling || (hottest && hottest.celsius >= 85) ? "bad" : hottest && hottest.celsius >= 70 ? "warn" : "good";

  const lwEnabled = pulse?.linkWatch.enabled ?? Boolean(settings?.quecwatchEnabled);
  const lwRecovering = lwEnabled && (pulse?.linkWatch.retry ?? 0) > 0;
  const bypassed = Boolean(pulse?.cellLock.bypassed);
  const locked = pulse != null ? Boolean(pulse.cellLock.active) : Boolean(settings?.cellLockLte || settings?.cellLockNr5g);
  const memPct = memory ? Math.round(memory.percent) : null;
  const storePct = internals?.usrdataTotalBytes ? Math.round((internals.usrdataUsedBytes / internals.usrdataTotalBytes) * 100) : null;

  return (
    <section aria-labelledby="st-device" className="qm-section">
      <div className="qm-sec-h">
        <span className="qm-eyebrow" id="st-device">
          Device
        </span>
        <div className="qm-meta">
          <SectionLink section="/system" sub="hardware">
            Device
          </SectionLink>
        </div>
      </div>
      <KVGrid cols={2} flush>
        <KV label="Ethernet">{[lanIface, internals?.ethSpeed ? formatLinkSpeed(internals.ethSpeed) : null].filter(Boolean).join(" · ") || NO_DATA}</KV>
        <KV label="Session uptime">{sessionUptime?.uptimeSeconds ? formatDuration(sessionUptime.uptimeSeconds) : NO_DATA}</KV>
        <KV label="Memory">{memory ? `${Math.round(memory.used / 1048576)} / ${Math.round(memory.total / 1048576)} MiB · ${formatPercent(memPct)}` : NO_DATA}</KV>
        <KV label="Gateway uptime">{deviceUptime?.uptimeSeconds ? formatDuration(deviceUptime.uptimeSeconds) : NO_DATA}</KV>
        <KV label="Storage">{internals?.usrdataTotalBytes ? `${formatBinaryBytes(internals.usrdataUsedBytes)} / ${formatBinaryBytes(internals.usrdataTotalBytes)} · ${formatPercent(storePct)}` : NO_DATA}</KV>
        <KV label="LinkWatch" text>
          <a className="qm-link" href={hrefFor("/diagnostics", "health")}>
            <StateWord tone={!lwEnabled ? "muted" : lwRecovering ? "warn" : "good"}>{!lwEnabled ? "Off" : lwRecovering ? "Recovering" : "Armed"}</StateWord>
          </a>
        </KV>
        <KV label="Temperature" text>
          {hottest ? (
            <span className="inline-flex items-baseline gap-2">
              <Fig className="text-ink">{formatTemp(hottest.celsius, settings?.temperatureUnit === "fahrenheit" ? "fahrenheit" : "celsius")}</Fig>
              <StateWord tone={heatTone}>{throttling ? "Throttling" : heatTone === "bad" ? "Hot" : heatTone === "warn" ? "Warm" : "Normal"}</StateWord>
            </span>
          ) : (
            NO_DATA
          )}
        </KV>
        <KV label="Cell lock" text>
          <a className="qm-link" href={hrefFor("/cellular", "lock")}>
            <StateWord tone={bypassed ? "bad" : locked ? "warn" : "muted"}>
              {bypassed ? "Released automatically" : locked ? (pulse?.cellLock.pci != null ? `Locked to PCI ${pulse.cellLock.pci}` : "Locked") : "Not locked"}
            </StateWord>
          </a>
        </KV>
        <KV label="Last speedtest">
          {lastRun ? `↓ ${Math.round(lastRun.downloadMbps)} · ↑ ${Math.round(lastRun.uploadMbps)} Mbps · ${Math.round(lastRun.pingMs)} ms` : "No runs yet"}
        </KV>
      </KVGrid>
    </section>
  );
});

/* ───────── Page ───────── */

export function OverviewPage() {
  const hydrated = useWsStore((s) => s.hydrated);
  const hasServing = useWsStore((s) => s.modem?.serving != null);
  const live = useLinkVerdict().live;

  if (!hydrated && !hasServing) {
    return (
      <div role="status" aria-label="Loading status" className="grid gap-8 lg:grid-cols-[7fr_5fr]">
        <div className="space-y-4">
          <Skeleton className="h-2.5 w-12" />
          <Skeleton className="h-9 w-44" />
          <Skeleton className="h-3 w-full max-w-md" />
          <Skeleton className="h-24 w-full" />
        </div>
        <div className="space-y-4">
          <Skeleton className="h-2.5 w-14" />
          <Skeleton className="h-14 w-48" />
          <Skeleton className="h-2 w-full" />
        </div>
      </div>
    );
  }

  const dim = !live && "opacity-60";
  return (
    <div className="qm-status">
      <Cols flush>
        <LinkSection />
        <div className={cn(dim)}>
          <SignalSection />
        </div>
      </Cols>
      <Cols className={cn(dim)}>
        <ThroughputSection />
        <UsageSection />
      </Cols>
      <Cols className={cn(dim)}>
        <CarriersSection />
        <AntennasSection />
      </Cols>
      <Cols className={cn(dim)}>
        <EventsSection />
        <AddressesSection />
      </Cols>
      <div className={cn(dim)}>
        <DeviceSection />
      </div>
    </div>
  );
}
