import React, { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  ArrowDown,
  ArrowUp,
  ChevronRight,
  Clock,
  Crosshair,
  Globe,
  HardDrive,
  Lock,
  Play,
  Radio,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Square,
  Thermometer,
  Timer,
  Zap,
} from "lucide-react";
import { apiFetch } from "../lib/api";
import { disruptiveFetch, isCancelled } from "../lib/disruptive";
import { formatDistanceValue, getBandMetadata } from "../lib/parsers";
import { bitrateParts } from "../lib/format.ts";
import { ratLabel, type VerdictTone } from "../lib/link-verdict.ts";
import { metricTone } from "../lib/signal.ts";
import { useLinkVerdict } from "../lib/use-link-verdict";
import { cn, formatBytes, formatMbps, formatTemp, NO_DATA, signalPercent } from "../lib/utils";
import { hrefFor } from "../stores/route-store";
import { useToastStore } from "../stores/toast-store";
import { useLiveness, useWsStore } from "../stores/ws-store";
import { Badge, Button, CopyButton, LiveDot, Meter, SignalDial, Skeleton, Sparkline, Term, signalQuality } from "../components/ui";
import { HudOscilloscope } from "../components/HudOscilloscope";
import { InteractiveAreaChart, type ChartMarker } from "../components/Charts";
import { EventRow, FailoverBadge, eventLabel } from "../components/obs";
import { RollingNumber } from "../lib/motion";
import { useObsStore } from "../stores/obs-store";
import type { OverviewPulse } from "../types/cellcore";
import { heatInk, heatVerdict } from "./system/parts";

const TONE_INK: Record<VerdictTone, string> = {
  jade: "text-ink",
  saffron: "text-saffron-ink",
  crimson: "text-crimson-ink",
  muted: "text-ink-2",
};

const TONE_VAR: Record<VerdictTone, string> = {
  jade: "var(--qm-jade)",
  saffron: "var(--qm-saffron)",
  crimson: "var(--qm-crimson)",
  muted: "var(--qm-line-strong)",
};

function Panel({ className, children }: { className?: string; children: React.ReactNode }) {
  return <section className={cn("qm-card qm-hud-card p-[var(--qm-pad)] min-w-0", className)}>{children}</section>;
}

function PanelTitle({ title, hint, action }: { title: string; hint?: string; action?: React.ReactNode }) {
  return (
    <div className="mb-4 flex items-start justify-between gap-3">
      <div className="min-w-0">
        <h2 className="qm-display text-[1.15rem] leading-tight text-ink">{title}</h2>
        {hint && <p className="mt-0.5 text-[12.5px] text-muted">{hint}</p>}
      </div>
      {action}
    </div>
  );
}

function KV({ label, value, copy, mono = false }: { label: string; value?: string | null; copy?: string | null; mono?: boolean }) {
  return (
    <div className="flex items-center justify-between gap-3 py-2.5 border-b border-line last:border-0">
      <span className="text-[12.5px] text-muted shrink-0">{label}</span>
      <span className="flex items-center gap-1 min-w-0">
        <span className={cn("truncate text-[13px] font-semibold text-ink qm-tabular", mono && "font-mono text-[12px]")} title={value ?? undefined}>
          {value || "—"}
        </span>
        {copy && <CopyButton value={copy} />}
      </span>
    </div>
  );
}

// Text sits on every segment: solid fills carry on-ember, soft tints carry matching ink (6CC-ready).
const SEGMENT_TONES = [
  "qm-sun-ink text-on-ember",
  "bg-ember text-on-ember",
  "bg-ember/40 text-ink",
  "bg-jade-soft text-jade-ink",
  "bg-berry-soft text-berry-ink",
  "bg-saffron-soft text-saffron-ink",
];

const EMPTY_MIMO = {
  rsrp: [null, null, null, null] as (number | null)[],
  rsrq: [null, null, null, null] as (number | null)[],
  sinr: [null, null, null, null] as (number | null)[],
  rat: "",
};

/* ───────────────────────── Isolated Hero Sub-components ───────────────────────── */

/** A soft wash behind the hero, tinted by the link verdict. A static gradient: no blur filter. */
const HeroBloomOrb = React.memo(function HeroBloomOrb() {
  const tone = useLinkVerdict().tone;
  return (
    <div
      aria-hidden
      className="pointer-events-none absolute -top-40 -right-24 h-[460px] w-[460px] rounded-full opacity-[0.16]"
      style={{ background: `radial-gradient(closest-side, ${TONE_VAR[tone]} 0%, transparent 100%)` }}
    />
  );
});

const HeroSignalDial = React.memo(function HeroSignalDial() {
  const serving = useWsStore((s) => s.modem?.serving ?? null);
  const activeMeters = useWsStore((s) => s.modem?.timeAdvance?.activeMeters ?? null);
  const distUnit: "mi" | "km" = useWsStore((s) => (s.settings?.measurementUnit === "km" ? "km" : "mi"));
  const verdict = useLinkVerdict();
  const liveness = { live: verdict.live };
  const quality = signalQuality(serving?.rsrp ?? null, serving?.sinr ?? null);
  const towerDist = formatDistanceValue(activeMeters, distUnit);

  return (
    <div
      className={cn(
        "lg:col-span-5 flex flex-col items-center justify-center gap-3 px-6 pt-8 pb-4 lg:py-10 lg:border-r border-line transition-opacity",
        !liveness.live && "opacity-60"
      )}
    >
      <SignalDial
        value={serving?.rsrp ?? null}
        sinr={serving?.sinr ?? null}
        live={liveness.live}
        size={236}
        unit="dBm RSRP"
        caption={
          <Badge variant={quality.badge} dot>
            {quality.label}
          </Badge>
        }
      />
      <div className="grid w-full max-w-[300px] grid-cols-3 gap-2 text-center qm-tabular">
        {[
          { k: "SINR", num: serving?.sinr ?? null, text: undefined as string | null | undefined, u: "dB", pct: signalPercent("sinr", serving?.sinr ?? null), tone: metricTone("sinr", serving?.sinr) },
          { k: "RSRQ", num: serving?.rsrq ?? null, text: undefined as string | null | undefined, u: "dB", pct: signalPercent("rsrq", serving?.rsrq ?? null), tone: metricTone("rsrq", serving?.rsrq) },
          { k: "Tower", num: undefined as number | null | undefined, text: towerDist, u: "", pct: null, tone: "muted" as const },
        ].map((m) => (
          <div key={m.k} className="qm-hud-card rounded-2xl border border-line/60 bg-sunk px-2 py-2.5">
            <div className="qm-eyebrow">{m.k === "SINR" ? <Term k="sinr">SINR</Term> : m.k === "RSRQ" ? <Term k="rsrq">RSRQ</Term> : m.k}</div>
            <div className="mt-1 text-[15px] font-bold text-ink">
              {m.num !== undefined ? (
                <RollingNumber
                  value={m.num}
                  decimals={m.num != null && !Number.isInteger(m.num) ? 1 : 0}
                />
              ) : (
                m.text ?? NO_DATA
              )}
              {m.u && m.num != null && <span className="ml-0.5 text-[11px] font-semibold text-muted">{m.u}</span>}
            </div>
            {m.pct != null && <Meter pct={m.pct} thin className="mt-1.5" tone={m.tone} />}
          </div>
        ))}
      </div>
    </div>
  );
});

const HeroThroughput = React.memo(function HeroThroughput() {
  const rxBps = useWsStore((s) => s.traffic.rxBps);
  const txBps = useWsStore((s) => s.traffic.txBps);
  const history = useWsStore((s) => s.traffic.history);
  const liveness = useLiveness();

  const rxSeries = useMemo(() => history.map((p) => p.rxBps), [history]);
  const txSeries = useMemo(() => history.map((p) => p.txBps), [history]);
  // No traffic sample yet means "unknown", not zero.
  const rx = bitrateParts(history.length > 0 ? rxBps : null);
  const tx = bitrateParts(history.length > 0 ? txBps : null);

  return (
    <div className={cn("grid grid-cols-2 gap-3 transition-opacity", !liveness.live && "opacity-60")}>
      {[
        { label: "Download", icon: <ArrowDown className="h-3.5 w-3.5" />, rate: rx, series: rxSeries, color: "var(--qm-jade)", tone: "text-jade-ink" },
        { label: "Upload", icon: <ArrowUp className="h-3.5 w-3.5" />, rate: tx, series: txSeries, color: "var(--qm-berry)", tone: "text-berry-ink" },
      ].map((f) => (
        <div key={f.label} className="qm-hud-card relative overflow-hidden rounded-2xl border border-line bg-raised/60 p-4 min-w-0">
          <div
            aria-hidden
            className="pointer-events-none absolute inset-x-3 top-0 h-px bg-gradient-to-r from-transparent via-white/30 to-transparent"
          />
          <div className={cn("flex items-center gap-1.5 text-[12px] font-bold", f.tone)}>
            {f.icon}
            {f.label}
          </div>
          <div className="mt-1 flex items-baseline gap-1.5 qm-tabular">
            {f.rate.num != null ? (
              <RollingNumber
                value={f.rate.num}
                decimals={f.rate.decimals}
                stiffness={210}
                damping={28}
                className="qm-display text-[1.9rem] leading-none text-ink"
              />
            ) : (
              <span className="qm-display text-[1.9rem] leading-none text-ink">{f.rate.value}</span>
            )}
            <span className="text-[12px] font-semibold text-muted">{f.rate.unit}</span>
          </div>
          <HudOscilloscope
            values={f.series}
            color={f.color}
            height={46}
            className="mt-2.5"
            label={`${f.label} throughput waveform`}
          />
        </div>
      ))}
    </div>
  );
});

const HeroVerdictAndActions = React.memo(function HeroVerdictAndActions() {
  const [speedBusy, setSpeedBusy] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const toast = useToastStore((s) => s.push);

  const serving = useWsStore((s) => s.modem?.serving ?? null);
  const carriers = useWsStore((s) => s.modem?.carriers);
  const speedtest = useWsStore((s) => s.speedtest);
  const hydrateBootstrap = useWsStore((s) => s.hydrateBootstrap);
  const resetSpeedtest = useWsStore((s) => s.resetSpeedtest);
  const verdict = useLinkVerdict();

  const carrierList = useMemo(() => carriers ?? [], [carriers]);
  const totalBw = useMemo(() => carrierList.reduce((sum, c) => sum + (c.bandwidthMhz ?? 0), 0), [carrierList]);
  const running = speedtest.running;
  const chips = [
    { label: "Internet", ...verdict.internet },
    { label: "Signal", ...verdict.signal },
    { label: "Data session", ...verdict.session },
    { label: "Path", ...verdict.path },
  ];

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

  async function startSpeedtest() {
    setSpeedBusy(true);
    try {
      await disruptiveFetch("speedtest", "/api/v1/speedtest/start", { method: "POST", body: JSON.stringify({}) });
      resetSpeedtest();
    } catch (e) {
      if (!isCancelled(e)) toast("Speedtest failed to start", "error", e instanceof Error ? e.message : undefined);
    } finally {
      setSpeedBusy(false);
    }
  }

  async function stopSpeedtest() {
    setSpeedBusy(true);
    try {
      await apiFetch("/api/v1/speedtest/stop", { method: "POST", body: JSON.stringify({}) });
    } finally {
      setSpeedBusy(false);
    }
  }

  return (
    <div className="order-first lg:order-none lg:col-span-7 flex flex-col gap-6 px-6 pb-7 pt-6 lg:p-10">
      <div>
        <div className="qm-eyebrow flex flex-wrap items-center gap-2">
          <LiveDot tone={verdict.tone} />
          <span>{verdict.live ? "Live" : "Not live"}</span>
          <FailoverBadge />
        </div>
        {/* The headline answers "is the internet working?" first; signal quality only qualifies it. */}
        <h1
          data-route-heading
          tabIndex={-1}
          role="status"
          aria-live="polite"
          className={cn("qm-display mt-2 text-[2.1rem] sm:text-[2.75rem] leading-[1.02]", TONE_INK[verdict.tone])}
        >
          {verdict.headline}
        </h1>
        <p className="mt-2.5 text-[14px] text-ink-2 leading-relaxed max-w-xl">{verdict.detail}</p>
        <dl className="mt-5 grid grid-cols-2 gap-2 2xl:grid-cols-4">
          {chips.map((c) => (
            <div key={c.label} className="rounded-xl border border-line bg-sunk px-3 py-2 min-w-0">
              <dt className="text-[10.5px] font-bold uppercase tracking-[0.1em] text-muted">{c.label}</dt>
              <dd className={cn("mt-0.5 text-[14px] font-bold leading-snug qm-tabular [overflow-wrap:anywhere]", TONE_INK[c.tone])}>{c.value}</dd>
              {c.sub.toLowerCase() !== c.label.toLowerCase() && <dd className="truncate text-[11.5px] text-muted qm-tabular" title={c.sub}>{c.sub}</dd>}
            </div>
          ))}
        </dl>
        {serving && verdict.live && (
          <p className="mt-3 text-[12.5px] text-muted qm-tabular">
            {carrierList.length > 1 && `${carrierList.length} carriers · ${totalBw} MHz · `}
            Cell {serving.cellId || NO_DATA} · PCI {serving.pci ?? NO_DATA} · {serving.mcc}-{serving.mnc}
          </p>
        )}
      </div>

      <HeroThroughput />

      {running || speedtest.phase !== "idle" ? (
        <div className="rounded-2xl border border-line bg-sunk p-4 space-y-3">
          <div className="flex items-center justify-between gap-2 text-[13px]">
            <span className="font-bold capitalize text-ink flex items-center gap-2">
              <Zap className="h-4 w-4 text-ember-ink" />
              Speedtest · {speedtest.phase}
            </span>
            <span className="font-bold qm-tabular text-ink">{speedtest.progress}%</span>
          </div>
          <Meter pct={speedtest.progress} tone="sun" shimmer={running} />
          <div className="flex flex-wrap items-center gap-x-5 gap-y-1 text-[13px] qm-tabular">
            <span className="text-jade-ink font-bold">↓ {formatMbps(speedtest.downloadMbps)} Mbps</span>
            <span className="text-berry-ink font-bold">↑ {formatMbps(speedtest.uploadMbps)} Mbps</span>
            {speedtest.bufferbloatGrade && (
              <Badge variant={speedtest.bufferbloatGrade.startsWith("A") ? "success" : "warning"}>
                Latency under load: {speedtest.bufferbloatGrade}
              </Badge>
            )}
            {running ? (
              <Button variant="secondary" size="sm" className="ml-auto" onClick={stopSpeedtest} disabled={speedBusy}>
                <Square className="h-3.5 w-3.5" /> Stop
              </Button>
            ) : (
              <a href={hrefFor("/diagnostics", "speedtest")} className="ml-auto text-[12.5px] font-bold text-ember-ink hover:underline">
                Details →
              </a>
            )}
          </div>
        </div>
      ) : (
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="tier1" size="lg" onClick={startSpeedtest} disabled={speedBusy}>
            <Play className="h-4 w-4" /> Run speedtest
          </Button>
          <Button variant="secondary" size="lg" onClick={() => (window.location.hash = hrefFor("/cellular", "lock"))}>
            <Crosshair className="h-4 w-4" /> Lock this cell
          </Button>
          <Button variant="ghost" size="lg" onClick={refresh} disabled={refreshing} aria-label="Refresh radio telemetry" title="Refresh radio telemetry">
            <RefreshCw className={cn("h-4 w-4", refreshing && "animate-spin")} />
          </Button>
        </div>
      )}
    </div>
  );
});

/* ───────────────────────── System Health & Self-Healing Pulse Strip ───────────────────────── */

const HealthPulseStrip = React.memo(function HealthPulseStrip() {
  const settings = useWsStore((s) => s.settings);
  const internals = useWsStore((s) => s.internals);
  const thermals = useWsStore((s) => s.modem?.thermals);
  const mimoRsrp = useWsStore((s) => s.modem?.mimo?.rsrp);
  const liveness = useLiveness();

  // Single lightweight snapshot endpoint (zero AT commands on the modem).
  const pulseQ = useQuery({
    queryKey: ["overview-pulse"],
    queryFn: () => apiFetch<OverviewPulse>("/api/v1/overview/pulse"),
    staleTime: 25_000,
    refetchInterval: 30_000,
    retry: false,
  });
  const pulse = pulseQ.data;

  // 1. LinkWatch
  const qwEnabled = pulse?.linkWatch.enabled ?? Boolean(settings?.quecwatchEnabled);
  const qwStatus = pulse?.linkWatch.state || (qwEnabled ? "monitoring" : "off");
  const qwRecovering = qwEnabled && (pulse?.linkWatch.retry ?? 0) > 0;

  // 2. Cell Lock / Dead-Man Bypass
  const lockBypassed = Boolean(pulse?.cellLock.bypassed);
  const anyLocked =
    pulse != null
      ? Boolean(pulse.cellLock.active)
      : Boolean(settings?.cellLockLte || settings?.cellLockNr5g);
  const lockSubtext = lockBypassed
    ? pulse?.cellLock.bypassReason
      ? `Dead-Man: ${pulse.cellLock.bypassReason}`
      : "Dead-Man active"
    : anyLocked
      ? pulse?.cellLock.pci != null
        ? `PCI ${pulse.cellLock.pci}${pulse.cellLock.earfcn != null ? ` · ${pulse.cellLock.earfcn}` : ""}`
        : settings?.cellLockNr5g && settings?.cellLockLte
          ? "5G + LTE pinned"
          : settings?.cellLockNr5g
            ? "5G NR pinned"
            : settings?.cellLockLte
              ? "LTE pinned"
              : "Cell lock active"
      : "Roaming freely";

  // 3. VPN / WARP / Tailscale / Cloudflared Tunnel
  const warpMode = pulse?.warp.mode;
  const warpOn = Boolean(warpMode && warpMode !== "off" && pulse?.warp.usable);
  const tsOn = Boolean(pulse?.tailscale.running && pulse?.tailscale.loggedIn);
  const tsNeedsLogin = Boolean(pulse?.tailscale.enabled && pulse?.tailscale.running && !pulse?.tailscale.loggedIn);
  const cfEnabled = pulse?.cloudflared.enabled ?? Boolean(internals?.cloudflaredPresent);
  const cfRunning = pulse?.cloudflared.running ?? Boolean(internals?.cloudflaredRunning);
  const cfHa = pulse?.cloudflared.haConnections ?? internals?.cloudflaredHaConnections ?? 0;

  const tunnelPills: Array<{ label: string; tone: "success" | "warning" }> = [];
  if (warpOn) tunnelPills.push({ label: `WARP (${warpMode})`, tone: "success" });
  if (tsOn) tunnelPills.push({ label: "Tailscale", tone: "success" });
  else if (tsNeedsLogin) tunnelPills.push({ label: "Tailscale · login", tone: "warning" });
  if (cfRunning && cfHa > 0) tunnelPills.push({ label: `Cloudflared · ${cfHa} HA`, tone: "success" });
  else if (cfRunning) tunnelPills.push({ label: "Cloudflared", tone: "warning" });
  else if (cfEnabled) tunnelPills.push({ label: "Cloudflared · down", tone: "warning" });
  const activeTunnelCount = tunnelPills.filter((p) => p.tone === "success").length;

  // 4. Hottest Die Thermal + TMD / SAR
  const hottest = useMemo(() => {
    const list = thermals ?? [];
    if (list.length === 0) return null;
    return list.reduce((max, cur) => (cur.celsius > max.celsius ? cur : max), list[0]);
  }, [thermals]);
  const useF = settings?.temperatureUnit === "fahrenheit";
  const fmtTemp = (c: number) => formatTemp(c, useF ? "fahrenheit" : "celsius");
  const heat = heatVerdict(hottest?.celsius ?? null);
  const tmdThrottle = Boolean(pulse?.dsp.tmdThrottling);
  const sarState = pulse?.dsp.sarState ?? 0;

  // 5. 4x4 MIMO Balance Verdict
  const mimoVerdict = useMemo(() => {
    const vals = (mimoRsrp ?? []).filter((v): v is number => v != null && Number.isFinite(v));
    if (vals.length === 0) return { label: "No MIMO data", tone: "neutral" as const };
    if (vals.length === 1) return { label: "1×1 SISO", tone: "warning" as const };
    const spread = Math.round((Math.max(...vals) - Math.min(...vals)) * 10) / 10;
    if (spread <= 6) return { label: `Balanced · ${spread} dB spread`, tone: "success" as const };
    if (spread <= 10) return { label: `Fair · ${spread} dB spread`, tone: "warning" as const };
    return { label: `Skewed · ${spread} dB`, tone: "danger" as const };
  }, [mimoRsrp]);

  return (
    <section
      aria-label="Gateway health"
      className={cn("qm-stagger grid gap-3 sm:grid-cols-2 lg:grid-cols-5 transition-opacity", !liveness.live && "opacity-60")}
    >
      {pulseQ.isError && !pulse && (
        <div role="alert" className="sm:col-span-2 lg:col-span-5 flex flex-wrap items-center justify-between gap-2 rounded-2xl border border-saffron/45 bg-saffron-soft px-3.5 py-2 text-[12.5px] text-saffron-ink">
          <span className="font-semibold">Status unavailable. The tiles below show saved settings, not the gateway&apos;s current state.</span>
          <Button variant="secondary" size="sm" onClick={() => void pulseQ.refetch()}>
            Retry
          </Button>
        </div>
      )}
      <a
        href={hrefFor("/diagnostics", "health")}
        className={cn(
          "qm-card qm-hud-card qm-reticle p-3.5 hover:border-line-strong transition flex flex-col justify-between gap-1.5 min-w-0",
          qwRecovering && "qm-scan-alert"
        )}
      >
        <div className="flex items-center justify-between gap-2">
          <span className="qm-eyebrow flex items-center gap-1.5">
            <ShieldCheck className="h-3.5 w-3.5" /> LinkWatch
          </span>
          <Badge variant={!qwEnabled ? "neutral" : qwRecovering ? "warning" : "success"} dot>
            {!qwEnabled ? "Off" : qwRecovering ? "Recovering" : "Armed"}
          </Badge>
        </div>
        <div className="text-[13px] font-semibold text-ink capitalize truncate">{qwStatus}</div>
      </a>

      <a
        href={hrefFor("/cellular", "lock")}
        className={cn(
          "qm-card qm-hud-card qm-reticle p-3.5 hover:border-line-strong transition flex flex-col justify-between gap-1.5 min-w-0",
          lockBypassed && "border-crimson/55 bg-crimson-soft qm-scan-alert"
        )}
        style={lockBypassed ? ({ "--qm-alert-color": "var(--qm-crimson)" } as React.CSSProperties) : undefined}
      >
        <div className="flex items-center justify-between gap-2">
          <span className={cn("qm-eyebrow flex items-center gap-1.5", lockBypassed && "text-crimson-ink")}>
            {lockBypassed ? <ShieldAlert className="h-3.5 w-3.5" /> : <Lock className="h-3.5 w-3.5" />} Cell Lock
          </span>
          <Badge variant={lockBypassed ? "danger" : anyLocked ? "warning" : "neutral"} dot={lockBypassed || anyLocked}>
            {lockBypassed ? "Bypassed" : anyLocked ? "Pinned" : "Free"}
          </Badge>
        </div>
        <div className={cn("text-[13px] font-semibold truncate", lockBypassed ? "text-crimson-ink" : "text-ink")} title={lockSubtext}>
          {lockSubtext}
        </div>
      </a>

      <a
        href={hrefFor("/network", "warp")}
        className="qm-card qm-hud-card qm-reticle p-3.5 hover:border-line-strong transition flex flex-col justify-between gap-1.5 min-w-0"
      >
        <div className="flex items-center justify-between gap-2">
          <span className="qm-eyebrow flex items-center gap-1.5">
            <Shield className="h-3.5 w-3.5" /> Tunnels
          </span>
          <Badge
            variant={activeTunnelCount > 0 ? "success" : tunnelPills.length > 0 ? "warning" : "neutral"}
            dot={tunnelPills.length > 0}
          >
            {activeTunnelCount > 0 ? `${activeTunnelCount} up` : tunnelPills.length > 0 ? "Degraded" : "Direct"}
          </Badge>
        </div>
        {tunnelPills.length > 0 ? (
          <div className="flex flex-wrap gap-1">
            {tunnelPills.map((p) => (
              <Badge key={p.label} variant={p.tone}>
                {p.label}
              </Badge>
            ))}
          </div>
        ) : (
          <div className="text-[13px] font-semibold text-ink truncate">
            {pulseQ.isLoading ? "Checking…" : "No VPN / Tunnel"}
          </div>
        )}
      </a>

      <a
        href={hrefFor("/system", "hardware")}
        className={cn(
          "qm-card qm-hud-card qm-reticle p-3.5 hover:border-line-strong transition flex flex-col justify-between gap-1.5 min-w-0",
          tmdThrottle && "qm-scan-alert border-crimson/55"
        )}
        style={tmdThrottle ? ({ "--qm-alert-color": "var(--qm-crimson)" } as React.CSSProperties) : undefined}
      >
        <div className="flex items-center justify-between gap-2">
          <span className="qm-eyebrow flex items-center gap-1.5">
            <Thermometer className="h-3.5 w-3.5" /> Thermal
          </span>
          {tmdThrottle ? (
            <Badge variant="danger" dot>Throttling (heat)</Badge>
          ) : sarState > 0 ? (
            <Badge variant="warning" dot>TX power reduced</Badge>
          ) : (
            <Badge variant={heat.tone === "jade" ? "success" : heat.tone === "saffron" ? "warning" : heat.tone === "crimson" ? "danger" : "neutral"}>
              {heat.label.replace("Running ", "")}
            </Badge>
          )}
        </div>
        <div className="flex items-baseline justify-between gap-2 qm-tabular">
          <span className={cn("text-[14px] font-bold", hottest ? heatInk(hottest.celsius) : "text-muted")}>
            {hottest ? fmtTemp(hottest.celsius) : "—"}
          </span>
          <span className="text-[11px] text-muted font-mono truncate">{hottest?.sensor ?? "—"}</span>
        </div>
      </a>

      <a
        href={hrefFor("/cellular", "align")}
        className="qm-card qm-hud-card qm-reticle p-3.5 hover:border-line-strong transition flex flex-col justify-between gap-1.5 min-w-0"
      >
        <div className="flex items-center justify-between gap-2">
          <span className="qm-eyebrow flex items-center gap-1.5">
            <Radio className="h-3.5 w-3.5" /> 4×4 MIMO
          </span>
          <Badge variant={mimoVerdict.tone} dot={mimoVerdict.tone !== "neutral"}>
            {mimoVerdict.tone === "success" ? "Healthy" : mimoVerdict.tone === "danger" ? "Skewed" : mimoVerdict.tone === "warning" ? "Check" : "Idle"}
          </Badge>
        </div>
        <div className="text-[13px] font-semibold text-ink truncate qm-tabular">{mimoVerdict.label}</div>
      </a>
    </section>
  );
});

/* ───────────────────────── Spectrum & Antennas ───────────────────────── */

const SpectrumPanel = React.memo(function SpectrumPanel() {
  const carriersRaw = useWsStore((s) => s.modem?.carriers);
  const serving = useWsStore((s) => s.modem?.serving ?? null);
  const liveness = useLiveness();

  const carriers = useMemo(() => carriersRaw ?? [], [carriersRaw]);
  const totalBw = useMemo(() => carriers.reduce((sum, c) => sum + (c.bandwidthMhz ?? 0), 0), [carriers]);

  return (
    <Panel className={cn("lg:col-span-8 transition-opacity", !liveness.live && "opacity-60")}>
      <PanelTitle
        title="Spectrum"
        hint={carriers.length ? `${carriers.length} component carriers · ${totalBw} MHz downlink` : "Single carrier"}
        action={
          <a href={hrefFor("/cellular", "bands")} className="inline-flex items-center gap-1 text-[12.5px] font-bold text-ember-ink hover:underline">
            Bands <ChevronRight className="h-3.5 w-3.5" />
          </a>
        }
      />
      {carriers.length > 0 ? (
        <>
          <div className="flex flex-wrap sm:flex-nowrap min-h-16 w-full gap-1 overflow-hidden rounded-2xl" role="img" aria-label="Carrier aggregation by bandwidth">
            {carriers.map((c, i) => {
              const bw = c.bandwidthMhz ?? 5;
              const isActive = c.role === "PCC" || c.pcellState === 2;
              return (
                <div
                  key={`${c.arfcn}-${i}`}
                  className={cn(
                    "flex min-w-[68px] sm:min-w-[52px] flex-col justify-center overflow-hidden px-3 py-2 whitespace-nowrap transition-all duration-500 ease-[cubic-bezier(0.22,1,0.36,1)]",
                    SEGMENT_TONES[Math.min(i, SEGMENT_TONES.length - 1)],
                    isActive ? "qm-energy-shimmer" : "qm-dormant-hatch opacity-80"
                  )}
                  style={{ flexGrow: bw, flexBasis: "68px" }}
                  title={`${c.role} ${c.band} · ${bw} MHz${c.dlMimoLayers ? ` · ${c.dlMimoLayers}×${c.ulMimoLayers ?? 1} MIMO` : ""}`}
                >
                  <span className="text-[14px] font-extrabold leading-none">{c.band}</span>
                  <span className="mt-1 text-[11px] font-semibold qm-tabular">
                    {c.bandwidthMhz ?? "—"}M{c.dlMimoLayers ? ` · ${c.dlMimoLayers}×${c.ulMimoLayers ?? 1}` : ""}
                  </span>
                </div>
              );
            })}
          </div>
          <div className="mt-4 overflow-x-auto -mx-1">
            <table className="w-full min-w-[580px] text-[13px] qm-tabular">
              <thead>
                <tr className="text-left text-[11px] font-bold uppercase tracking-wider text-muted">
                  <th className="px-1 pb-2">Carrier</th>
                  <th className="px-1 pb-2">State</th>
                  <th className="px-1 pb-2">Spectrum</th>
                  <th className="px-1 pb-2 text-right"><Term k="arfcn">ARFCN</Term></th>
                  <th className="px-1 pb-2 text-right"><Term k="pci">PCI</Term></th>
                  <th className="px-1 pb-2 text-right"><Term k="mimo">MIMO</Term></th>
                  <th className="px-1 pb-2 text-right">RSRP / SINR</th>
                  <th className="px-1 pb-2 text-right">Width</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {carriers.map((c, i) => {
                  const meta = getBandMetadata(c.band);
                  const stateBadge = c.role === "PCC" ? "PCC" : c.pcellState === 2 ? "Active" : c.pcellState === 1 ? "Standby" : c.pcellState === 0 ? "Inactive" : "SCC";
                  return (
                    <tr key={`${c.arfcn}-row-${i}`}>
                      <td className="px-1 py-2.5">
                        <span className="flex items-center gap-2">
                          <span className={cn("h-2.5 w-2.5 rounded-full", SEGMENT_TONES[Math.min(i, SEGMENT_TONES.length - 1)].split(" ")[0])} />
                          <span className="font-bold text-ink">{c.band}</span>
                          {c.role === "PCC" ? (
                            <Badge variant="sage">Anchor</Badge>
                          ) : c.ulConfigured ? (
                            <Badge variant="plum">UL CA</Badge>
                          ) : null}
                        </span>
                      </td>
                      <td className="px-1 py-2.5">
                        <Badge variant={c.role === "PCC" || c.pcellState === 2 ? "success" : "neutral"}>{stateBadge}</Badge>
                      </td>
                      <td className="px-1 py-2.5 text-ink-2">
                        {meta.spectrum} · {meta.duplex}
                      </td>
                      <td className="px-1 py-2.5 text-right font-mono text-[12px] text-ink-2">{c.arfcn}</td>
                      <td className="px-1 py-2.5 text-right text-ink-2">{c.pci ?? "—"}</td>
                      <td className="px-1 py-2.5 text-right text-ink-2">{c.dlMimoLayers != null ? `${c.dlMimoLayers}×${c.ulMimoLayers ?? 1}` : "—"}</td>
                      <td className="px-1 py-2.5 text-right text-ink-2">
                        {c.rsrp != null || c.sinr != null ? `${c.rsrp ?? "—"} / ${c.sinr ?? "—"}` : "—"}
                      </td>
                      <td className="px-1 py-2.5 text-right font-bold text-ink">
                        {c.bandwidthMhz ?? "—"}
                        {c.ulBandwidthMhz != null && c.ulBandwidthMhz !== c.bandwidthMhz ? ` / ↑${c.ulBandwidthMhz}` : ""} MHz
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </>
      ) : (
        <div className="rounded-2xl bg-sunk px-4 py-8 text-center text-[13px] text-muted">
          {serving ? `Single carrier on ${serving.band}${serving.dlBandwidthMhz ? ` · ${serving.dlBandwidthMhz} MHz` : ""}` : "Waiting for carrier report…"}
        </div>
      )}
    </Panel>
  );
});

const MimoRadarMini = React.memo(function MimoRadarMini({ rsrp }: { rsrp: (number | null)[] }) {
  const cx = 110;
  const cy = 58;
  const rings = [
    { r: 40, label: "-70" },
    { r: 25, label: "-95" },
    { r: 10, label: "-120" },
  ];

  const valid = rsrp.filter((v): v is number => v != null && Number.isFinite(v));
  const spread = valid.length >= 2 ? Math.round((Math.max(...valid) - Math.min(...valid)) * 10) / 10 : null;
  const accentColor =
    spread == null
      ? "var(--qm-muted)"
      : spread <= 6
        ? "var(--qm-jade)"
        : spread <= 10
          ? "var(--qm-saffron)"
          : "var(--qm-crimson)";

  const radiusFor = (v: number | null) => {
    if (v == null || !Number.isFinite(v)) return 6;
    return Math.max(6, Math.min(40, 10 + ((v + 120) / 50) * 30));
  };

  // RX0 top, RX1 right, RX2 bottom, RX3 left
  const axes = [
    { id: "RX0", dx: 0, dy: -1, lx: cx, ly: cy - 46, anchor: "middle" as const },
    { id: "RX1", dx: 1, dy: 0, lx: cx + 47, ly: cy + 3.5, anchor: "start" as const },
    { id: "RX2", dx: 0, dy: 1, lx: cx, ly: cy + 53, anchor: "middle" as const },
    { id: "RX3", dx: -1, dy: 0, lx: cx - 47, ly: cy + 3.5, anchor: "end" as const },
  ];

  const pts = axes.map((a, i) => {
    const val = rsrp[i] ?? null;
    const rad = radiusFor(val);
    return {
      x: cx + a.dx * rad,
      y: cy + a.dy * rad,
      active: val != null && Number.isFinite(val),
    };
  });

  const diamondPath = (r: number) => `${cx},${cy - r} ${cx + r},${cy} ${cx},${cy + r} ${cx - r},${cy}`;
  const polyPoints = pts.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" ");

  return (
    <div className="mb-4 rounded-2xl border border-line/70 bg-sunk/60 px-3 py-2">
      <svg
        viewBox="0 0 220 116"
        className="h-[112px] w-full overflow-visible"
        role="img"
        aria-label={spread != null ? `4x4 MIMO symmetry radar, spread ${spread} dB` : "4x4 MIMO symmetry radar"}
      >
        {/* Concentric glass diamond rings (-70, -95, -120 dBm) */}
        {rings.map((ring) => (
          <polygon
            key={ring.label}
            points={diamondPath(ring.r)}
            fill="none"
            stroke="currentColor"
            className="text-line-strong"
            strokeWidth={ring.r === 40 ? "1" : "0.85"}
            strokeDasharray={ring.r === 40 ? undefined : "2.5 2.5"}
            opacity={ring.r === 40 ? "0.65" : "0.45"}
          />
        ))}

        {/* Orthogonal RX0-RX3 axes */}
        <line x1={cx} y1={cy - 40} x2={cx} y2={cy + 40} stroke="currentColor" className="text-line" strokeWidth="0.9" opacity="0.7" />
        <line x1={cx - 40} y1={cy} x2={cx + 40} y2={cy} stroke="currentColor" className="text-line" strokeWidth="0.9" opacity="0.7" />

        {/* Subtle ring scale annotations on the right margin */}
        <text x={cx + 80} y={cy - 34} textAnchor="end" className="fill-muted text-[8.5px] font-mono qm-tabular" opacity="0.75">
          -70 dBm
        </text>
        <text x={cx + 80} y={cy - 21} textAnchor="end" className="fill-muted text-[8.5px] font-mono qm-tabular" opacity="0.6">
          -95 dBm
        </text>
        <text x={cx + 80} y={cy - 8} textAnchor="end" className="fill-muted text-[8.5px] font-mono qm-tabular" opacity="0.48">
          -120 dBm
        </text>

        {/* Live plasma MIMO polygon */}
        {valid.length > 0 && (
          <polygon
            points={polyPoints}
            style={{
              fill: accentColor,
              fillOpacity: 0.2,
              stroke: accentColor,
              transition: "all 320ms cubic-bezier(0.22, 1, 0.36, 1)",
            }}
            strokeWidth="1.75"
            strokeLinejoin="round"
          />
        )}

        {/* Glowing vertex dots */}
        {pts.map((p, i) => (
          <g key={i} style={{ transition: "all 320ms cubic-bezier(0.22, 1, 0.36, 1)" }}>
            {p.active && <circle cx={p.x} cy={p.y} r="5.2" style={{ fill: accentColor }} opacity="0.26" />}
            <circle
              cx={p.x}
              cy={p.y}
              r={p.active ? "2.7" : "1.8"}
              style={{
                fill: p.active ? accentColor : "var(--qm-muted)",
                stroke: "var(--qm-surface)",
              }}
              strokeWidth="1"
            />
          </g>
        ))}

        {/* Axis labels */}
        {axes.map((a) => (
          <text
            key={a.id}
            x={a.lx}
            y={a.ly}
            textAnchor={a.anchor}
            className="fill-ink-2 text-[9.5px] font-bold font-mono"
          >
            {a.id}
          </text>
        ))}

        {/* Center spread readout pill */}
        <g>
          <rect
            x={cx - 26}
            y={cy - 9}
            width="52"
            height="18"
            rx="9"
            style={{ fill: "var(--qm-surface)", stroke: "var(--qm-line)" }}
            fillOpacity="0.88"
            strokeWidth="0.9"
          />
          <text
            x={cx}
            y={cy + 3.2}
            textAnchor="middle"
            style={{ fill: spread != null ? accentColor : "var(--qm-muted)" }}
            className="text-[9.5px] font-bold qm-tabular"
          >
            {spread != null ? `Δ ${spread} dB` : "—"}
          </text>
        </g>
      </svg>
    </div>
  );
});

const AntennasPanel = React.memo(function AntennasPanel() {
  const mimo = useWsStore((s) => s.modem?.mimo ?? EMPTY_MIMO);
  const antennaLabels = useWsStore((s) => s.settings?.antennaLabels);
  const liveness = useLiveness();

  return (
    <Panel className={cn("lg:col-span-4 transition-opacity", !liveness.live && "opacity-60")}>
      <PanelTitle
        title="Antennas"
        hint={mimo.rat ? `Four receive paths · ${ratLabel(mimo.rat)}` : "Four receive paths"}
        action={
          <a href={hrefFor("/cellular", "align")} className="inline-flex items-center gap-1 text-[12.5px] font-bold text-ember-ink hover:underline">
            Aim <ChevronRight className="h-3.5 w-3.5" />
          </a>
        }
      />
      <MimoRadarMini rsrp={mimo.rsrp} />
      <div className="space-y-4">
        {[0, 1, 2, 3].map((i) => {
          const role = (["PRX · TX0", "DRX", "MIMO · TX1", "MIMO"] as const)[i];
          const jackLabel = antennaLabels?.[i]?.trim() || "";
          const rsrp = mimo.rsrp[i];
          const tone = metricTone("rsrp", rsrp);
          const active = rsrp != null;
          return (
            <div key={i}>
              <div className="flex items-baseline justify-between gap-2">
                <span className="flex flex-wrap items-center gap-1.5 text-[13px] font-bold text-ink">
                  <span>RX{i}</span>
                  <span className="rounded-md border border-line bg-sunk px-1.5 py-0.5 font-mono text-[10.5px] font-semibold tracking-tight text-ink-2">
                    {role}
                  </span>
                  {jackLabel && (
                    <span className="rounded-md bg-ember-soft px-1.5 py-0.5 text-[10.5px] font-semibold text-ember-ink">
                      {jackLabel}
                    </span>
                  )}
                  <span className="ml-0.5 text-[12px] font-medium text-muted">{active ? (mimo.sinr[i] != null ? `SINR ${mimo.sinr[i]} dB` : "") : "no signal"}</span>
                </span>
                <span className={cn("text-[14px] font-bold qm-tabular shrink-0", active ? "text-ink" : "text-muted")}>
                  {active ? `${rsrp} dBm` : NO_DATA}
                </span>
              </div>
              <Meter
                className="mt-1.5"
                pct={active ? signalPercent("rsrp", rsrp) : 0}
                tone={tone}
              />
            </div>
          );
        })}
      </div>
    </Panel>
  );
});

/* ───────────────────────── Pulse Metrics Row ───────────────────────── */

const LatencyTile = React.memo(function LatencyTile() {
  const ping = useWsStore((s) => s.ping);
  const pingHistory = useWsStore((s) => s.pingHistory);
  const verdict = useLinkVerdict();
  // A failed probe has no latency: the series carries a gap there, not a zero.
  const pingSeries = useMemo(() => pingHistory.slice(-60).map((p) => (p.ok && p.latency > 0 ? p.latency : null)), [pingHistory]);
  const failed = ping != null && !ping.ok;
  const loss = verdict.lossPct;

  return (
    <Panel className="flex flex-col">
      <div className="flex items-center justify-between gap-2">
        <span className="qm-eyebrow flex items-center gap-1.5">
          <Timer className="h-3.5 w-3.5" /> Latency
        </span>
        {ping?.host && <span className="truncate text-[11.5px] text-muted">{ping.host}</span>}
      </div>
      <div className="mt-2 flex items-baseline gap-1 qm-tabular">
        {failed ? (
          <span className="qm-display text-[1.6rem] leading-none text-crimson-ink">No reply</span>
        ) : (
          <>
            <span className="qm-display text-[2rem] leading-none text-ink">{ping && ping.latency > 0 ? Math.round(ping.latency) : NO_DATA}</span>
            {ping && ping.latency > 0 && <span className="text-[12px] font-semibold text-muted">ms</span>}
          </>
        )}
      </div>
      <div className={cn("mt-1 text-[11.5px] qm-tabular", loss != null && loss > 0 ? "font-semibold text-saffron-ink" : "text-muted")}>
        {loss == null ? "No recent probes" : `${loss}% loss, last 10 probes`}
      </div>
      <Sparkline values={pingSeries} color="var(--qm-ember)" height={38} className="mt-auto pt-3" />
    </Panel>
  );
});

const DataTodayTile = React.memo(function DataTodayTile() {
  const dataUsage = useWsStore((s) => s.dataUsage);
  const usageSummary = useWsStore((s) => s.usageSummary);
  const rxTotalBytes = useWsStore((s) => s.traffic.rxTotalBytes);
  const txTotalBytes = useWsStore((s) => s.traffic.txTotalBytes);

  const usage = useMemo(() => {
    const u = usageSummary ?? dataUsage?.usageSummary;
    if (u) {
      return { today: u.todayRx + u.todayTx, month: u.monthRx + u.monthTx, todayRx: u.todayRx, todayTx: u.todayTx };
    }
    const d = dataUsage?.daily?.[dataUsage.daily.length - 1];
    const m = dataUsage?.monthly?.[dataUsage.monthly.length - 1];
    return {
      today: d ? d.rxBytes + d.txBytes : rxTotalBytes + txTotalBytes,
      month: m ? m.rxBytes + m.txBytes : 0,
      todayRx: d?.rxBytes ?? rxTotalBytes,
      todayTx: d?.txBytes ?? txTotalBytes,
    };
  }, [usageSummary, dataUsage, rxTotalBytes, txTotalBytes]);

  return (
    <Panel>
      <span className="qm-eyebrow flex items-center gap-1.5">
        <HardDrive className="h-3.5 w-3.5" /> Data today
      </span>
      <div className="mt-2 qm-display text-[2rem] leading-none text-ink qm-tabular">{formatBytes(usage.today, 1)}</div>
      <div className="mt-3 flex h-2 overflow-hidden rounded-full bg-line">
        <div className="bg-jade" style={{ flexGrow: usage.todayRx || 1 }} />
        <div className="bg-berry" style={{ flexGrow: usage.todayTx || 0 }} />
      </div>
      <div className="mt-2 text-[12px] text-muted qm-tabular">
        Month {usage.month > 0 ? formatBytes(usage.month, 1) : "—"} ·{" "}
        <a href={hrefFor("/network", "usage")} className="font-bold text-ember-ink hover:underline">
          History
        </a>
      </div>
    </Panel>
  );
});

const LastSpeedtestTile = React.memo(function LastSpeedtestTile() {
  const lastRun = useWsStore((s) => s.speedtestHistory[0] ?? null);
  return (
    <Panel>
      <span className="qm-eyebrow flex items-center gap-1.5">
        <Zap className="h-3.5 w-3.5" /> Last speedtest
      </span>
      {lastRun ? (
        <>
          <div className="mt-2 flex items-baseline gap-3 qm-tabular">
            <span className="qm-display text-[2rem] leading-none text-ink">{Math.round(lastRun.downloadMbps)}</span>
            <span className="text-[12px] font-semibold text-muted">↓ Mbps</span>
            <span className="ml-auto text-[15px] font-bold text-berry-ink">↑ {Math.round(lastRun.uploadMbps)}</span>
          </div>
          <div className="mt-3 flex items-center gap-2 text-[12px] text-muted qm-tabular">
            <Badge variant={lastRun.bufferbloatGrade?.startsWith("A") ? "success" : lastRun.bufferbloatGrade?.startsWith("B") ? "sage" : "warning"}>
              Grade {lastRun.bufferbloatGrade || "—"}
            </Badge>
            {lastRun.pingMs} ms idle
          </div>
        </>
      ) : (
        <div className="mt-3 text-[13px] text-muted">No runs yet.</div>
      )}
    </Panel>
  );
});

const UptimeTile = React.memo(function UptimeTile() {
  const sessionUptime = useWsStore((s) => s.sessionUptime);
  const deviceUptime = useWsStore((s) => s.deviceUptime);
  return (
    <Panel>
      <span className="qm-eyebrow flex items-center gap-1.5">
        <Clock className="h-3.5 w-3.5" /> Uptime
      </span>
      <div className="mt-2 qm-display text-[1.6rem] leading-none text-ink qm-tabular">
        {sessionUptime?.uptimeFormatted ?? sessionUptime?.uptime_formatted ?? "—"}
      </div>
      <div className="mt-1 text-[12px] text-muted">WAN session</div>
      <div className="mt-3 flex items-center justify-between text-[12.5px] qm-tabular">
        <span className="text-muted">Gateway</span>
        <span className="font-bold text-ink">{deviceUptime?.uptimeFormatted ?? deviceUptime?.uptime_formatted ?? "—"}</span>
      </div>
    </Panel>
  );
});

/* ───────────────────────── Recent Events & Signal History ───────────────────────── */

const RecentEventsPanel = React.memo(function RecentEventsPanel() {
  const recentEvents = useObsStore((s) => s.recent);
  const failover = useObsStore((s) => s.failover);

  return (
    <Panel>
      <PanelTitle
        title="Recent events"
        hint={
          failover?.active
            ? "Carrying failover traffic: scheduled reboots, lock schedules and LinkWatch resets wait"
            : failover?.lastEpisode
              ? `Standby · last failover ended ${new Date(failover.lastEpisode.endedAt * 1000).toLocaleString()}`
              : "Handovers, carrier changes, recoveries and failover, newest first"
        }
        action={
          <a href={hrefFor("/diagnostics", "events")} className="inline-flex items-center gap-1 whitespace-nowrap text-[12.5px] font-bold text-ember-ink hover:underline">
            All events <ChevronRight className="h-3.5 w-3.5" />
          </a>
        }
      />
      {recentEvents.length > 0 ? (
        <div className="grid gap-x-8 lg:grid-cols-2">
          {[recentEvents.slice(0, 3), recentEvents.slice(3, 6)].map((col, i) => (
            <div key={i} className="min-w-0">
              {col.map((e) => (
                <EventRow key={e.id} event={e} />
              ))}
            </div>
          ))}
        </div>
      ) : (
        <div className="rounded-2xl bg-sunk px-4 py-6 text-center text-[13px] text-muted">No events recorded yet.</div>
      )}
    </Panel>
  );
});

const SIGNAL_CHART_EVENT_TYPES = new Set([
  "handover",
  "band_change",
  "ca_change",
  "rat_change",
  "quecwatch_recovery",
  "failover_start",
  "failover_end",
]);

function toEpochMs(ts: number): number {
  return ts < 1e12 ? ts * 1000 : ts;
}

const SignalHistoryPanel = React.memo(function SignalHistoryPanel() {
  const [sigMetric, setSigMetric] = useState<"rsrp" | "sinr" | "rsrq">("rsrp");
  const signalHistory = useWsStore((s) => s.signalHistory);
  const rsrqHistory = useWsStore((s) => s.rsrqHistory);
  const recentEvents = useObsStore((s) => s.recent);

  const points = sigMetric === "rsrp" ? signalHistory.rsrp : sigMetric === "sinr" ? signalHistory.sinr : rsrqHistory;
  const series = useMemo(
    () => [
      {
        label: sigMetric.toUpperCase(),
        values: points.map((p) => p.value),
        stroke: sigMetric === "rsrp" ? "var(--qm-ember)" : sigMetric === "sinr" ? "var(--qm-jade)" : "var(--qm-saffron)",
        fillStart: sigMetric === "rsrp" ? "var(--qm-ember)" : sigMetric === "sinr" ? "var(--qm-jade)" : "var(--qm-saffron)",
        unit: sigMetric === "rsrp" ? " dBm" : " dB",
      },
    ],
    [points, sigMetric]
  );
  const labels = useMemo(() => points.map((p) => p.label), [points]);

  const markers = useMemo<ChartMarker[]>(() => {
    if (points.length < 2 || recentEvents.length === 0) return [];
    const ptMs = points.map((p) => toEpochMs(p.ts));
    const minMs = ptMs[0];
    const maxMs = ptMs[ptMs.length - 1];
    const padMs = 60_000;
    const out: ChartMarker[] = [];
    for (const ev of recentEvents) {
      if (!SIGNAL_CHART_EVENT_TYPES.has(ev.type)) continue;
      const evMs = toEpochMs(ev.ts);
      if (evMs < minMs - padMs || evMs > maxMs + padMs) continue;
      let bestIdx = 0;
      let bestDiff = Math.abs(ptMs[0] - evMs);
      for (let i = 1; i < ptMs.length; i++) {
        const diff = Math.abs(ptMs[i] - evMs);
        if (diff < bestDiff) {
          bestDiff = diff;
          bestIdx = i;
        }
      }
      const tone: ChartMarker["tone"] =
        ev.severity === "critical" || ev.type === "quecwatch_recovery"
          ? "danger"
          : ev.severity === "warning" || ev.type === "failover_start"
            ? "warn"
            : "info";
      out.push({
        index: bestIdx,
        label: ev.title || eventLabel(ev.type),
        tone,
      });
    }
    return out;
  }, [points, recentEvents]);

  return (
    <Panel>
      <PanelTitle
        title="Signal history (3h)"
        hint="1-minute sampled link trend across all active receive chains"
        action={
          <div className="inline-flex rounded-full bg-sunk p-0.5 border border-line">
            {(["rsrp", "sinr", "rsrq"] as const).map((m) => (
              <button
                key={m}
                type="button"
                onClick={() => setSigMetric(m)}
                className={cn(
                  "cursor-pointer rounded-full px-2.5 py-1 text-[11px] font-bold uppercase transition-colors",
                  sigMetric === m ? "bg-ember text-on-ember" : "text-ink-2 hover:text-ink"
                )}
              >
                {m}
              </button>
            ))}
          </div>
        }
      />
      <InteractiveAreaChart
        series={series}
        labels={labels}
        markers={markers}
        height={175}
        emptyLabel="Waiting for 1-minute signal samples…"
      />
    </Panel>
  );
});

/* ───────────────────────── Addressing + Appliance ───────────────────────── */

const AddressingPanel = React.memo(function AddressingPanel() {
  const bearer = useWsStore((s) => s.modem?.bearers?.[0] ?? null);
  const publicIp = useWsStore((s) => s.modem?.publicIp ?? null);

  const isClat = Boolean(bearer?.ipv4?.startsWith("192.0.0."));
  const session = useLinkVerdict().session;
  const dnsList = Array.from(
    new Set([bearer?.ipv4Dns1, bearer?.ipv4Dns2, bearer?.ipv6Dns1, bearer?.ipv6Dns2].filter((x): x is string => Boolean(x)))
  );

  return (
    <Panel className="lg:col-span-7">
      <PanelTitle
        title="Addressing"
        hint={bearer ? `${bearer.apn || "APN"} · ${bearer.ipType}${isClat ? " · 464XLAT" : ""}` : "No data bearer yet"}
        action={
          <Badge variant={session.tone === "jade" ? "success" : session.tone === "crimson" ? "danger" : "neutral"} dot>
            {session.value}
          </Badge>
        }
      />
      <KV label="Public IP" value={publicIp} copy={publicIp} />
      <KV label={isClat ? "CLAT IPv4" : "IPv4"} value={bearer?.ipv4 ?? null} copy={bearer?.ipv4 ?? null} mono />
      {bearer?.ipv4Gateway && <KV label="IPv4 gateway" value={bearer.ipv4Gateway} copy={bearer.ipv4Gateway} mono />}
      <KV label="IPv6" value={bearer?.ipv6 ?? null} copy={bearer?.ipv6 ?? null} mono />
      <KV label="IPv6 gateway" value={bearer?.ipv6Gateway ?? null} copy={bearer?.ipv6Gateway ?? null} mono />
      <KV label="DNS" value={dnsList.join(", ") || null} copy={dnsList[0] ?? null} mono />
    </Panel>
  );
});

const AppliancePanel = React.memo(function AppliancePanel() {
  const model = useWsStore((s) => s.modem?.identity?.model || "");
  const thermals = useWsStore((s) => s.modem?.thermals);
  const lanIface = useWsStore((s) => s.traffic.lanIface);
  const ethSpeed = useWsStore((s) => s.internals?.ethSpeed ?? "");
  const memory = useWsStore((s) => s.memory);
  const useF = useWsStore((s) => s.settings?.temperatureUnit === "fahrenheit");

  const memPct = memory ? Math.round(memory.percent) : 0;
  const hottest = useMemo(() => {
    const list = thermals ?? [];
    if (list.length === 0) return null;
    return list.reduce((max, cur) => (cur.celsius > max.celsius ? cur : max), list[0]);
  }, [thermals]);
  const fmtTemp = (c: number) => formatTemp(c, useF ? "fahrenheit" : "celsius");

  return (
    <Panel className="lg:col-span-5">
      <PanelTitle
        title="Appliance"
        hint={[model, `${lanIface} ${ethSpeed}`.trim()].filter(Boolean).join(" · ")}
        action={
          <a href={hrefFor("/system", "hardware")} className="inline-flex items-center gap-1 text-[12.5px] font-bold text-ember-ink hover:underline">
            System <ChevronRight className="h-3.5 w-3.5" />
          </a>
        }
      />
      <div className="space-y-4">
        <div>
          <div className="flex items-baseline justify-between text-[13px] qm-tabular">
            <span className="font-semibold text-ink">Memory</span>
            <span className="text-muted">
              {memory ? `${Math.round(memory.used / 1048576)} / ${Math.round(memory.total / 1048576)} MiB` : "—"}
            </span>
          </div>
          <Meter className="mt-1.5" pct={memPct} tone={memPct > 85 ? "crimson" : memPct > 70 ? "saffron" : "ember"} />
        </div>
        <div className="grid grid-cols-2 gap-3">
          <div className="rounded-2xl bg-sunk p-3.5 min-w-0">
            <div className="qm-eyebrow flex items-center gap-1.5">
              <Globe className="h-3 w-3" /> LAN link
            </div>
            <div className="mt-1.5 text-[15px] font-bold text-ink qm-tabular truncate">{ethSpeed || "—"}</div>
          </div>
          <div className="rounded-2xl bg-sunk p-3.5 min-w-0">
            <div className="qm-eyebrow flex items-center gap-1.5">
              <Thermometer className="h-3 w-3" /> Hottest die
            </div>
            <div className={cn("mt-1.5 text-[15px] font-bold qm-tabular truncate", hottest ? heatInk(hottest.celsius) : "text-ink")}>
              {hottest ? fmtTemp(hottest.celsius) : "—"}
            </div>
            {hottest && <div className="mt-0.5 text-[11px] font-mono text-muted truncate">{hottest.sensor}</div>}
          </div>
        </div>
      </div>
    </Panel>
  );
});

/* ───────────────────────── Page Shell ───────────────────────── */

export function OverviewPage() {
  const hydrated = useWsStore((s) => s.hydrated);
  const hasServing = useWsStore((s) => s.modem?.serving != null);

  if (!hydrated && !hasServing) {
    return (
      <div className="space-y-6">
        <Skeleton className="h-[340px]" />
        <div className="grid gap-5 lg:grid-cols-12">
          <Skeleton className="h-56 lg:col-span-8" />
          <Skeleton className="h-56 lg:col-span-4" />
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6 qm-stagger">
      {/* ── Hero: verdict + dial + live flow ─────────────────────────── */}
      <section className="qm-card relative overflow-hidden p-0">
        <HeroBloomOrb />
        <div className="relative grid lg:grid-cols-12">
          <HeroSignalDial />
          <HeroVerdictAndActions />
        </div>
      </section>

      {/* ── System health & self-healing pulse strip ─────────────────── */}
      <HealthPulseStrip />

      {/* ── Spectrum ribbon + antennas ───────────────────────────────── */}
      <div className="grid gap-5 lg:grid-cols-12">
        <SpectrumPanel />
        <AntennasPanel />
      </div>

      {/* ── Pulse strip ──────────────────────────────────────────────── */}
      <div className="grid gap-5 sm:grid-cols-2 xl:grid-cols-4">
        <LatencyTile />
        <DataTodayTile />
        <LastSpeedtestTile />
        <UptimeTile />
      </div>

      {/* ── Recent events ────────────────────────────────────────────── */}
      <RecentEventsPanel />

      {/* ── Signal history (3h) ──────────────────────────────────────── */}
      <SignalHistoryPanel />

      {/* ── Addressing + appliance ───────────────────────────────────── */}
      <div className="grid gap-5 lg:grid-cols-12">
        <AddressingPanel />
        <AppliancePanel />
      </div>
    </div>
  );
}
