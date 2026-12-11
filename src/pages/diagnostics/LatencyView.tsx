import { useMemo, useState } from "react";
import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch } from "../../lib/api";
import { useDraft } from "../../lib/draft";
import { cn } from "../../lib/utils";
import { useWsStore } from "../../stores/ws-store";
import { useObsStore } from "../../stores/obs-store";
import { useToastStore } from "../../stores/toast-store";
import type { PingPoint } from "../../types/cellcore";
import { Button, Card, CardHeader, Field, Input, LoadError, QueryErrors, SegmentedTabs, Skeleton, StatTile, StateWord, Switch } from "../../components/ui";
import { LineChart, type ChartMarker } from "../../components/Charts";
import { eventLabel } from "../../components/obs";
import { DASH, errMsg, type HeaderFn, type Tone } from "./shared";
import { formatClock } from "../../lib/format";

const CHART_EVENT_TYPES = new Set([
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

type LatWindow = "realtime" | "hourly" | "twelvehour" | "daily";

interface LatencyResp {
  window: string;
  data: PingPoint[];
  config: { enabled: boolean; host: string; interval: number; keepAlive: boolean };
}

function rttMeta(p: PingPoint | undefined): { tone: Tone; label: string } {
  if (!p) return { tone: "muted", label: "Waiting for samples" };
  if (!p.ok || !Number.isFinite(p.latency)) return { tone: "bad", label: "No reply" };
  if (p.latency < 60) return { tone: "good", label: "Fast" };
  if (p.latency < 120) return { tone: "good", label: "Good" };
  if (p.latency < 250) return { tone: "warn", label: "Slow" };
  return { tone: "bad", label: "Very slow" };
}

export function LatencyView({ header }: { header: HeaderFn }) {
  const qc = useQueryClient();
  const push = useToastStore((s) => s.push);
  const [latWindow, setLatWindow] = useState<LatWindow>("realtime");
  const [busy, setBusy] = useState(false);
  const pingHistory = useWsStore((s) => s.pingHistory);
  const recentEvents = useObsStore((s) => s.recent);

  const latencyQuery = useQuery({
    queryKey: ["diag-latency", latWindow],
    queryFn: () => apiFetch<LatencyResp>(`/api/v1/diagnostics/latency?window=${latWindow}`),
    refetchInterval: latWindow !== "realtime" ? 15000 : false,
    // Another window keeps the previous chart on screen (dimmed) until its points arrive.
    placeholderData: keepPreviousData,
  });
  const chartDimmed = latWindow !== "realtime" && latencyQuery.isPlaceholderData;

  const cfg = latencyQuery.data?.config;
  // Draft: a refetch never overwrites the host being typed.
  const [pingHostInput, setPingHostInput, hostD] = useDraft(cfg?.host || null, "8.8.8.8");

  const displayedPingPoints = useMemo(() => {
    if (latWindow === "realtime") return pingHistory;
    return latencyQuery.data?.data ?? [];
  }, [latWindow, pingHistory, latencyQuery.data]);

  const latencyMarkers = useMemo<ChartMarker[]>(() => {
    if (displayedPingPoints.length < 2 || recentEvents.length === 0) return [];
    const ptMs = displayedPingPoints.map((p) => toEpochMs(p.ts));
    const minMs = ptMs[0];
    const maxMs = ptMs[ptMs.length - 1];
    const padMs = latWindow === "realtime" ? 15_000 : 60_000;
    const out: ChartMarker[] = [];
    for (const ev of recentEvents) {
      if (!CHART_EVENT_TYPES.has(ev.type)) continue;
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
  }, [displayedPingPoints, recentEvents, latWindow]);

  const summary = useMemo(() => {
    if (displayedPingPoints.length === 0) return null;
    const ok = displayedPingPoints.filter((p) => p.ok && Number.isFinite(p.latency)).map((p) => p.latency).sort((a, b) => a - b);
    const lost = displayedPingPoints.map((p) => (p.ok ? Number(p.packetLoss ?? p.packet_loss ?? 0) : 100));
    const at = (q: number) => (ok.length ? Math.round(ok[Math.min(ok.length - 1, Math.floor(q * ok.length))]) : null);
    return {
      best: ok.length ? Math.round(ok[0]) : null,
      median: at(0.5),
      p95: at(0.95),
      worst: ok.length ? Math.round(ok[ok.length - 1]) : null,
      loss: Math.round((lost.reduce((a, b) => a + b, 0) / lost.length) * 10) / 10,
      count: displayedPingPoints.length,
    };
  }, [displayedPingPoints]);

  // Lost pings break the line, and each one is marked on the axis.
  const chartSeries = useMemo(
    () => [{ label: "Round trip", values: displayedPingPoints.map((p) => (p.ok && Number.isFinite(p.latency) ? p.latency : null)), unit: "ms" }],
    [displayedPingPoints]
  );
  const chartLabels = useMemo(
    () => displayedPingPoints.map((p) => p.timestamp?.slice(11, 19) || formatClock(toEpochMs(p.ts), true)),
    [displayedPingPoints]
  );
  const chartTicks = useMemo(() => {
    const n = chartLabels.length;
    if (n < 2) return undefined;
    const hm = (s: string) => s.slice(0, 5);
    return [hm(chartLabels[0]), hm(chartLabels[Math.floor((n - 1) / 2)]), hm(chartLabels[n - 1])];
  }, [chartLabels]);
  const lostMarks = useMemo(() => {
    const n = displayedPingPoints.length;
    if (n < 2) return [];
    const out: number[] = [];
    displayedPingPoints.forEach((p, i) => {
      if (!p.ok) out.push((i / (n - 1)) * 100);
    });
    return out;
  }, [displayedPingPoints]);

  async function updateLatencyCfg(patch: { enabled?: boolean; host?: string; interval?: number; keepAlive?: boolean }) {
    setBusy(true);
    try {
      await apiFetch("/api/v1/diagnostics/latency", {
        method: "POST",
        body: JSON.stringify(patch),
      });
      await qc.invalidateQueries({ queryKey: ["diag-latency"] });
      if (patch.host !== undefined) hostD.reset();
      push("Latency probe settings saved", "success");
    } catch (e) {
      push("Update failed", "error", errMsg(e, "Update failed"));
    } finally {
      setBusy(false);
    }
  }

  const last = pingHistory[pingHistory.length - 1];
  const answered = Boolean(last && last.ok && Number.isFinite(last.latency));
  const now = rttMeta(last);
  const strip = pingHistory.slice(-60);
  const stripLost = strip.filter((p) => !p.ok).length;
  const probeOn = Boolean(cfg?.enabled ?? true);
  const host = last?.host ?? cfg?.host;
  const windowLabel = latWindow === "realtime" ? "Live" : latWindow === "hourly" ? "Last hour" : latWindow === "twelvehour" ? "Last 12 hours" : "Last 24 hours";
  const msOr = (v: number | null | undefined) => (v == null ? DASH : `${v} ms`);

  return (
    <>
      {header(
        cfg ? (
          <StateWord tone={probeOn ? "good" : "muted"} hollow={!probeOn}>
            {probeOn ? "Probe on" : "Probe paused"}
          </StateWord>
        ) : null
      )}

      <Card>
        <div className="flex flex-wrap items-end justify-between gap-x-6 gap-y-4">
          <div className="min-w-0">
            <div className="qm-sec-h !mb-2">
              <h2 className="qm-eyebrow">Round trip now</h2>
              {host && <span className="qm-fig text-xs text-muted">{host}</span>}
            </div>
            <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
              <span className="flex items-baseline gap-1.5">
                <span className={cn("qm-fig qm-fig-xl", !answered && "text-muted")}>
                  {answered ? Math.round(last.latency) : DASH}
                </span>
                {answered && <span className="qm-unit">ms</span>}
              </span>
              <StateWord tone={now.tone} hollow={!last}>
                {now.label}
              </StateWord>
            </div>
            <p className="mt-2 text-xs text-muted">
              {strip.length > 0 ? (
                <>
                  <span className="qm-fig text-ink-2">{stripLost}</span> of the last <span className="qm-fig text-ink-2">{strip.length}</span> pings lost.
                </>
              ) : probeOn ? (
                "Waiting for the first reply."
              ) : (
                "Turn the probe on to measure latency."
              )}
              {cfg && <> One ping every {cfg.interval} s.</>}
            </p>
          </div>
          <SegmentedTabs
            ariaLabel="Time range"
            value={latWindow}
            onChange={setLatWindow}
            options={[
              { id: "realtime", label: "Live" },
              { id: "hourly", label: "1 h" },
              { id: "twelvehour", label: "12 h" },
              { id: "daily", label: "24 h" },
            ]}
          />
        </div>
        <div className={cn("mt-5 transition-opacity", chartDimmed && "opacity-60")} aria-busy={chartDimmed || undefined}>
          {latWindow !== "realtime" && <QueryErrors queries={[["latency history", latencyQuery]]} />}
          <LineChart
            series={chartSeries}
            labels={chartLabels}
            xTicks={chartTicks}
            markers={latencyMarkers}
            min={0}
            height={200}
            emptyLabel={latWindow !== "realtime" && latencyQuery.isLoading ? "Loading…" : "No pings in this range yet."}
            ariaLabel={`Ping round-trip time, ${windowLabel.toLowerCase()}`}
          />
          {lostMarks.length > 0 && (
            <div className="mt-1 flex items-center gap-2 text-xs text-muted">
              <div className="relative h-2 flex-1" aria-hidden>
                {lostMarks.map((x, i) => (
                  <i key={i} className="absolute top-0 h-2 w-px bg-bad" style={{ left: `${x}%` }} />
                ))}
              </div>
              <span className="shrink-0">
                <span className="qm-fig text-ink-2">{lostMarks.length}</span> lost
              </span>
            </div>
          )}
          <div className="mt-4 grid grid-cols-2 gap-x-6 gap-y-4 sm:grid-cols-4">
            <StatTile label="Median" value={msOr(summary?.median)} sub={summary ? `${summary.count} pings` : undefined} />
            <StatTile label="95th percentile" value={msOr(summary?.p95)} sub="19 in 20 replies are faster" />
            <StatTile label="Best / worst" value={summary?.best != null ? `${summary.best} / ${summary.worst} ms` : DASH} />
            <StatTile
              label="Lost"
              value={summary ? `${summary.loss}%` : DASH}
              sub={summary && summary.loss >= 5 ? <StateWord tone="bad">Heavy loss</StateWord> : summary && summary.loss > 0 ? <StateWord tone="warn">Some loss</StateWord> : undefined}
            />
          </div>
        </div>
      </Card>

      {/* ── Settings ── */}
      <Card>
        <CardHeader title="Probe settings" />
        {!cfg ? (
          latencyQuery.isError ? (
            <LoadError title="Couldn't load the probe settings" error={latencyQuery.error} onRetry={() => void latencyQuery.refetch()} />
          ) : (
            <div className="space-y-3" aria-busy="true" aria-label="Loading">
              <Skeleton className="h-9 w-full" />
              <Skeleton className="h-9 w-full" />
            </div>
          )
        ) : (
        <>
        <Field label="Measure latency" hint="Sends one small ping at a time. Uses a few megabytes a month." >
          <Switch ariaLabel="Measure latency" checked={probeOn} onChange={(v) => updateLatencyCfg({ enabled: v })} disabled={busy} />
        </Field>
        <Field label="Host to ping" hint="An address that always answers, such as a public DNS server." htmlFor="lat-host" edited={hostD.dirty}>
          <form
            className="flex flex-wrap gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              void updateLatencyCfg({ host: pingHostInput });
            }}
          >
            <Input id="lat-host" value={pingHostInput} onChange={(e) => setPingHostInput(e.target.value)} placeholder="8.8.8.8" className="font-mono" autoCapitalize="off" spellCheck={false} />
            <Button type="submit" variant="secondary" disabled={busy || !hostD.dirty}>
              Apply
            </Button>
          </form>
        </Field>
        <Field
          label="Keep extra carriers active"
          hint="Sends a ping every second so the network does not release your additional 5G carriers when the link goes quiet. Costs a little data and battery on the tower side, nothing on yours."
        >
          <Switch ariaLabel="Keep extra carriers active" checked={Boolean(cfg?.keepAlive)} onChange={(v) => updateLatencyCfg({ keepAlive: v })} disabled={busy} />
        </Field>
        </>
        )}
      </Card>
    </>
  );
}
