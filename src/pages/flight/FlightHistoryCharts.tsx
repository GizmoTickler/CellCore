import React, { useEffect, useMemo, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { StatusPill, StudioCard } from "@/components/shell/OrbitalPrimitives";
import { getDataUsage, getLatency } from "@/lib/api";
import { formatBytes, NO_DATA } from "@/lib/format";
import type { DailyUsageEntry, DataUsageState, PingPoint } from "@/types/cellcore";

type LatencyWindow = "realtime" | "hourly" | "twelvehour" | "daily";

interface LatencyResp {
  window?: string;
  data?: PingPoint[];
  config?: {
    enabled?: boolean;
    host?: string;
    interval?: number;
    keepAlive?: boolean;
  };
}

interface DataUsageResp extends Partial<DataUsageState> {
  dataUsage?: Partial<DataUsageState>;
}

const WINDOWS: Array<{ id: LatencyWindow; label: string }> = [
  { id: "realtime", label: "Live" },
  { id: "hourly", label: "1h" },
  { id: "twelvehour", label: "12h" },
  { id: "daily", label: "24h" },
];

function useElementWidth(ref: React.RefObject<HTMLDivElement | null>, fallback = 480): number {
  const [width, setWidth] = useState(fallback);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const update = () => {
      const w = Math.floor(el.getBoundingClientRect().width);
      if (w > 40) setWidth(w);
    };
    update();
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, [ref]);
  return width;
}

function shortDateLabel(iso: string): string {
  const parts = iso.split("-");
  return parts.length === 3 ? `${parts[1]}-${parts[2]}` : iso;
}

function WanLatencyChart() {
  const [win, setWin] = useState<LatencyWindow>("realtime");
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const wrapRef = useRef<HTMLDivElement>(null);
  const width = useElementWidth(wrapRef, 460);
  const height = 172;

  const latencyQ = useQuery({
    queryKey: ["flight-latency", win],
    queryFn: () => getLatency<LatencyResp>(`?window=${win}`),
    refetchInterval: win === "realtime" ? 15_000 : 60_000,
  });

  // Everything the gateway kept for the window: a shorter piece would not be the time it is named after.
  const points = useMemo(() => latencyQ.data?.data ?? [], [latencyQ.data?.data]);
  const cfg = latencyQ.data?.config;

  const stats = useMemo(() => {
    if (points.length === 0) return { avgMs: null, jitterMs: null, lossPct: null, maxMs: 60 };
    const okRtts = points
      .filter((p) => p.ok && Number.isFinite(p.latency) && p.latency > 0)
      .map((p) => p.latency);
    const avgMs = okRtts.length > 0 ? okRtts.reduce((a, b) => a + b, 0) / okRtts.length : null;
    let jitterSum = 0;
    for (let i = 1; i < okRtts.length; i++) jitterSum += Math.abs(okRtts[i] - okRtts[i - 1]);
    const jitterMs = okRtts.length > 1 ? jitterSum / (okRtts.length - 1) : 0;
    const lossSum = points.reduce((acc, p) => {
      const raw = p.packetLoss ?? p.packet_loss;
      if (typeof raw === "number" && Number.isFinite(raw)) return acc + raw;
      return acc + (p.ok ? 0 : 100);
    }, 0);
    const lossPct = lossSum / points.length;
    const peak = okRtts.length > 0 ? Math.max(...okRtts) : 40;
    return { avgMs, jitterMs, lossPct, maxMs: Math.max(40, Math.ceil(peak * 1.2)) };
  }, [points]);

  const pad = { top: 12, right: 10, bottom: 22, left: 38 };
  const plotW = Math.max(40, width - pad.left - pad.right);
  const plotH = Math.max(40, height - pad.top - pad.bottom);

  const { linePath, areaPath, lossMarks, coords, ticks } = useMemo(() => {
    const yOf = (ms: number) => pad.top + plotH - Math.min(1, Math.max(0, ms / stats.maxMs)) * plotH;
    const pts = points.map((p, i) => {
      const x = pad.left + (points.length <= 1 ? plotW / 2 : (i / (points.length - 1)) * plotW);
      const val = p.ok && Number.isFinite(p.latency) ? Math.max(0, p.latency) : 0;
      const loss = p.packetLoss ?? p.packet_loss ?? (p.ok ? 0 : 100);
      return { x, y: yOf(val), ok: p.ok, loss, p };
    });
    const okPts = pts.filter((pt) => pt.ok && pt.p.latency > 0);
    const line = okPts.map((pt, i) => `${i === 0 ? "M" : "L"}${pt.x.toFixed(1)},${pt.y.toFixed(1)}`).join(" ");
    const area =
      okPts.length >= 2
        ? `${line} L${okPts[okPts.length - 1].x.toFixed(1)},${(pad.top + plotH).toFixed(1)} L${okPts[0].x.toFixed(1)},${(pad.top + plotH).toFixed(1)} Z`
        : "";
    const marks = pts.filter((pt) => !pt.ok || pt.loss > 0);
    const yTicks = [0, 0.5, 1].map((frac) => ({
      val: Math.round(stats.maxMs * frac),
      y: pad.top + plotH * (1 - frac),
    }));
    return { linePath: line, areaPath: area, lossMarks: marks, coords: pts, ticks: yTicks };
  }, [points, stats.maxMs, plotW, plotH, pad.left, pad.top]);

  const focused = hoverIdx != null && coords[hoverIdx] ? coords[hoverIdx] : coords[coords.length - 1] ?? null;

  return (
    <StudioCard
      title="WAN Latency, Jitter & Loss"
      subtitle={cfg?.host ? `Continuous ICMP monitor · target ${cfg.host}` : "Continuous WAN ICMP RTT, jitter, and packet loss history"}
      badge={
        <StatusPill tone={stats.lossPct != null && stats.lossPct > 2 ? "warn" : cfg?.enabled === false ? "neutral" : "good"} dot mono>
          {stats.avgMs != null ? `${stats.avgMs.toFixed(1)} ms` : cfg?.enabled === false ? "Monitor Off" : "Waiting"}
        </StatusPill>
      }
      action={
        <div className="og-seg" role="radiogroup" aria-label="Latency chart window">
          {WINDOWS.map((w) => (
            <button
              key={w.id}
              type="button"
              role="radio"
              aria-checked={win === w.id}
              onClick={() => {
                setWin(w.id);
                setHoverIdx(null);
              }}
            >
              {w.label}
            </button>
          ))}
        </div>
      }
    >
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-[11px]">
        <div className="flex flex-wrap items-center gap-2.5 tabular font-mono text-ink-2">
          <span>Avg <strong className="text-ink">{stats.avgMs != null ? `${stats.avgMs.toFixed(1)} ms` : NO_DATA}</strong></span>
          <span>Jitter <strong className="text-ink">{stats.jitterMs != null ? `${stats.jitterMs.toFixed(1)} ms` : NO_DATA}</strong></span>
          <span>
            Loss{" "}
            <strong className={stats.lossPct != null && stats.lossPct > 0 ? "text-warn-ink" : "text-good-ink"}>
              {stats.lossPct != null ? `${stats.lossPct.toFixed(1)}%` : NO_DATA}
            </strong>
          </span>
        </div>
        {focused && (
          <span className="tabular font-mono text-muted">
            {focused.p.timestamp ? focused.p.timestamp.slice(-8) : "latest"} ·{" "}
            {focused.ok ? `${focused.p.latency.toFixed(1)} ms` : "timeout"}
          </span>
        )}
      </div>

      {points.length === 0 ? (
        <div className="flex h-[172px] items-center justify-center rounded-xl border border-dashed border-rule bg-raised/40 px-4 text-center text-xs text-muted">
          {cfg?.enabled === false
            ? "The latency monitor is off. Turn it on under Link Monitors in the console below to record latency, jitter and loss."
            : "Collecting WAN latency samples…"}
        </div>
      ) : (
        <div ref={wrapRef} className="w-full" style={{ height }}>
          <svg
            width={width}
            height={height}
            viewBox={`0 0 ${width} ${height}`}
            className="block w-full"
            role="img"
            aria-label={`WAN latency history chart. Average ${stats.avgMs?.toFixed(1) ?? "unknown"} milliseconds, jitter ${stats.jitterMs?.toFixed(1) ?? "0"} milliseconds, packet loss ${stats.lossPct?.toFixed(1) ?? "0"} percent`}
            onMouseLeave={() => setHoverIdx(null)}
            onMouseMove={(e) => {
              if (coords.length === 0) return;
              const rect = e.currentTarget.getBoundingClientRect();
              const relX = e.clientX - rect.left - pad.left;
              const idx = Math.round((relX / plotW) * (coords.length - 1));
              setHoverIdx(Math.max(0, Math.min(coords.length - 1, idx)));
            }}
          >
            <defs>
              <linearGradient id="og-lat-fill" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="var(--og-accent)" stopOpacity="0.24" />
                <stop offset="100%" stopColor="var(--og-accent)" stopOpacity="0.01" />
              </linearGradient>
            </defs>

            {ticks.map((t, i) => (
              <g key={i}>
                <line x1={pad.left} y1={t.y} x2={width - pad.right} y2={t.y} stroke="var(--og-border)" strokeWidth="1" />
                <text x={pad.left - 6} y={t.y + 3.5} textAnchor="end" fill="var(--og-muted)" fontSize="10" fontFamily="var(--og-font-mono)">
                  {t.val}
                </text>
              </g>
            ))}

            {areaPath && <path d={areaPath} fill="url(#og-lat-fill)" />}
            {linePath && <path d={linePath} fill="none" stroke="var(--og-accent)" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />}
            {lossMarks.map((pt, i) => (
              <circle key={i} cx={pt.x} cy={pad.top + plotH - 4} r="3.5" fill="var(--og-bad)" />
            ))}
            {hoverIdx != null && coords[hoverIdx] && (
              <g>
                <line x1={coords[hoverIdx].x} y1={pad.top} x2={coords[hoverIdx].x} y2={pad.top + plotH} stroke="var(--og-border-strong)" strokeDasharray="3 3" />
                <circle cx={coords[hoverIdx].x} cy={coords[hoverIdx].y} r="3.5" fill="var(--og-accent)" stroke="var(--og-bg)" strokeWidth="1.5" />
              </g>
            )}

            <text x={pad.left} y={height - 5} fill="var(--og-muted)" fontSize="10" fontFamily="var(--og-font-mono)">
              {points[0]?.timestamp?.slice(-8) ?? "start"}
            </text>
            <text x={width - pad.right} y={height - 5} textAnchor="end" fill="var(--og-muted)" fontSize="10" fontFamily="var(--og-font-mono)">
              RTT (ms)
            </text>
          </svg>
        </div>
      )}
    </StudioCard>
  );
}

function DailyUsageChart() {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const wrapRef = useRef<HTMLDivElement>(null);
  const width = useElementWidth(wrapRef, 460);
  const height = 172;

  const usageQ = useQuery({
    queryKey: ["flight-data-usage-daily"],
    queryFn: () => getDataUsage<DataUsageResp>(),
    refetchInterval: 60_000,
  });

  const daily: DailyUsageEntry[] = useMemo(() => {
    const raw = usageQ.data?.daily ?? usageQ.data?.dataUsage?.daily ?? [];
    return [...raw]
      .filter((d) => typeof d.date === "string")
      .sort((a, b) => a.date.localeCompare(b.date))
      .slice(-30);
  }, [usageQ.data]);

  const stats = useMemo(() => {
    if (daily.length === 0) return { total: 0, avg: 0, peak: 0 };
    const totals = daily.map((d) => Math.max(0, (d.rxBytes || 0) + (d.txBytes || 0)));
    const total = totals.reduce((a, b) => a + b, 0);
    return { total, avg: total / daily.length, peak: Math.max(...totals, 1) };
  }, [daily]);

  const pad = { top: 12, right: 10, bottom: 22, left: 48 };
  const plotW = Math.max(40, width - pad.left - pad.right);
  const plotH = Math.max(40, height - pad.top - pad.bottom);

  const focused = hoverIdx != null && daily[hoverIdx] ? daily[hoverIdx] : daily[daily.length - 1] ?? null;
  const maxBytes = Math.max(stats.peak * 1.12, 1024 * 1024);
  const ticks = [0, 0.5, 1].map((frac) => ({
    val: maxBytes * frac,
    y: pad.top + plotH * (1 - frac),
  }));
  const step = daily.length > 0 ? plotW / daily.length : plotW;
  const barW = Math.max(4, Math.min(22, step * 0.68));
  const midIdx = daily.length > 2 ? Math.floor(daily.length / 2) : -1;

  return (
    <StudioCard
      title="Daily WAN Data Usage"
      subtitle={`Billing-cycle daily RX/TX transfer (${daily.length}d window)`}
      badge={<StatusPill tone="accent" mono>{stats.total > 0 ? formatBytes(stats.total) : "0 B"}</StatusPill>}
    >
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-[11px]">
        <div className="flex flex-wrap items-center gap-3 text-ink-2">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-accent" aria-hidden />
            RX
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-good" aria-hidden />
            TX
          </span>
          <span className="tabular font-mono">
            Avg <strong className="text-ink">{daily.length > 0 ? formatBytes(stats.avg) : NO_DATA}</strong>/d
          </span>
        </div>
        {focused && (
          <span className="tabular font-mono text-muted">
            {shortDateLabel(focused.date)} · ↓{formatBytes(focused.rxBytes)} ↑{formatBytes(focused.txBytes)}
          </span>
        )}
      </div>

      {daily.length === 0 ? (
        <div className="flex h-[172px] items-center justify-center rounded-xl border border-dashed border-rule bg-raised/40 px-4 text-center text-xs text-muted">
          No daily WAN transfer history recorded yet.
        </div>
      ) : (
        <div ref={wrapRef} className="w-full" style={{ height }}>
          <svg
            width={width}
            height={height}
            viewBox={`0 0 ${width} ${height}`}
            className="block w-full"
            role="img"
            aria-label={`Daily WAN data usage bar chart across ${daily.length} days, total ${formatBytes(stats.total)}`}
            onMouseLeave={() => setHoverIdx(null)}
          >
            {ticks.map((t, i) => (
              <g key={i}>
                <line x1={pad.left} y1={t.y} x2={width - pad.right} y2={t.y} stroke="var(--og-border)" strokeWidth="1" />
                <text x={pad.left - 6} y={t.y + 3.5} textAnchor="end" fill="var(--og-muted)" fontSize="9.5" fontFamily="var(--og-font-mono)">
                  {t.val === 0 ? "0" : formatBytes(t.val)}
                </text>
              </g>
            ))}

            {daily.map((d, i) => {
              const rx = Math.max(0, d.rxBytes || 0);
              const tx = Math.max(0, d.txBytes || 0);
              const rxH = (rx / maxBytes) * plotH;
              const txH = (tx / maxBytes) * plotH;
              const x = pad.left + i * step + (step - barW) / 2;
              const rxY = pad.top + plotH - rxH;
              const txY = rxY - txH;
              const active = hoverIdx === i;
              return (
                <g
                  key={d.date}
                  onMouseEnter={() => setHoverIdx(i)}
                  opacity={hoverIdx != null && !active ? 0.55 : 1}
                >
                  <rect x={pad.left + i * step} y={pad.top} width={step} height={plotH} fill="transparent" />
                  {rxH > 0.5 && <rect x={x} y={rxY} width={barW} height={rxH} rx="2" fill="var(--og-accent)" />}
                  {txH > 0.5 && <rect x={x} y={txY} width={barW} height={txH} rx="2" fill="var(--og-good)" />}
                </g>
              );
            })}

            <text x={pad.left} y={height - 5} fill="var(--og-muted)" fontSize="10" fontFamily="var(--og-font-mono)">
              {shortDateLabel(daily[0].date)}
            </text>
            {midIdx > 0 && (
              <text x={pad.left + plotW / 2} y={height - 5} textAnchor="middle" fill="var(--og-muted)" fontSize="10" fontFamily="var(--og-font-mono)">
                {shortDateLabel(daily[midIdx].date)}
              </text>
            )}
            <text x={width - pad.right} y={height - 5} textAnchor="end" fill="var(--og-muted)" fontSize="10" fontFamily="var(--og-font-mono)">
              {shortDateLabel(daily[daily.length - 1].date)}
            </text>
          </svg>
        </div>
      )}
    </StudioCard>
  );
}

export const FlightHistoryCharts = React.memo(function FlightHistoryCharts() {
  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
      <WanLatencyChart />
      <DailyUsageChart />
    </div>
  );
});
