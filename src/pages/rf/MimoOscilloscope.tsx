import React, { useEffect, useMemo, useRef, useState } from "react";
import { AlertTriangle } from "lucide-react";
import { StatusPill } from "@/components/shell/OrbitalPrimitives";
import { fmtSigned, NO_DATA } from "@/lib/format";
import type { MimoSignalData, SignalHistoryPoint } from "@/types/cellcore";
import {
  formatSampleTime,
  formatSpanLabel,
  loadStoredRfHistory,
  recordStoredRfSample,
  SCOPE_WINDOWS,
  selectWindowSamples,
  zipLiveHistory,
  type CombinedRfSample,
  type ScopeWindow,
} from "./rf-history";

interface Props {
  rsrpHistory: SignalHistoryPoint[];
  sinrHistory: SignalHistoryPoint[];
  rsrqHistory?: SignalHistoryPoint[];
  liveMimo: MimoSignalData | null;
  height?: number;
  compact?: boolean;
}

const CHAIN_COLORS = [
  "var(--og-accent)",
  "var(--og-good)",
  "var(--og-warn)",
  "var(--og-violet)",
] as const;

const CHAIN_LABELS = ["PRX", "DRX", "RX2", "RX3"] as const;

type ScopeMode = "rsrp" | "sinr" | "rsrq";

function getChainSeries(pt: CombinedRfSample, mode: ScopeMode): (number | null)[] {
  return mode === "rsrp" ? pt.rsrp : mode === "sinr" ? pt.sinr : pt.rsrq;
}

function buildPolyline(
  points: CombinedRfSample[],
  mode: ScopeMode,
  chainIdx: number,
  padLeft: number,
  padTop: number,
  plotW: number,
  plotH: number,
  minVal: number,
  maxVal: number
): string {
  const n = points.length;
  if (n === 0) return "";
  const segs: string[] = [];
  for (let i = 0; i < n; i++) {
    const v = getChainSeries(points[i], mode)[chainIdx];
    if (v == null || !Number.isFinite(v)) continue;
    const x = padLeft + (n <= 1 ? plotW : (i / (n - 1)) * plotW);
    const frac = Math.max(0, Math.min(1, (v - minVal) / Math.max(1, maxVal - minVal)));
    const y = padTop + plotH - frac * plotH;
    segs.push(`${segs.length === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`);
  }
  return segs.join(" ");
}

export const MimoOscilloscope = React.memo(function MimoOscilloscope({
  rsrpHistory,
  sinrHistory,
  rsrqHistory = [],
  liveMimo,
  height = 200,
  compact = false,
}: Props) {
  const wrapRef = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(640);
  const [mode, setMode] = useState<ScopeMode>("rsrp");
  const [windowId, setWindowId] = useState<ScopeWindow>("180s");
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const [storedHistory, setStoredHistory] = useState<CombinedRfSample[]>(() => loadStoredRfHistory());

  useEffect(() => {
    const el = wrapRef.current;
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
  }, []);

  const liveSamples = useMemo(
    () => zipLiveHistory(rsrpHistory, sinrHistory, rsrqHistory),
    [rsrpHistory, sinrHistory, rsrqHistory]
  );

  // Persist downsampled RF points into local rolling 24h ring without any extra backend calls.
  useEffect(() => {
    const latest = liveSamples[liveSamples.length - 1] ?? null;
    if (!latest) return;
    setStoredHistory((prev) => recordStoredRfSample(prev, latest));
  }, [liveSamples]);

  const effectiveWindow: ScopeWindow = compact ? "180s" : windowId;
  const visibleSamples = useMemo(
    () => selectWindowSamples(liveSamples, storedHistory, effectiveWindow),
    [liveSamples, storedHistory, effectiveWindow]
  );

  const clampedHover =
    hoverIdx != null && visibleSamples.length > 0
      ? Math.max(0, Math.min(visibleSamples.length - 1, hoverIdx))
      : null;
  const hoveredSample = clampedHover != null ? visibleSamples[clampedHover] : null;

  const rsrpVals = hoveredSample ? hoveredSample.rsrp : liveMimo?.rsrp ?? [];
  const sinrVals = hoveredSample ? hoveredSample.sinr : liveMimo?.sinr ?? [];
  const rsrqVals = hoveredSample ? hoveredSample.rsrq : liveMimo?.rsrq ?? [];

  const skew01 =
    rsrpVals[0] != null && rsrpVals[1] != null ? Math.abs(rsrpVals[0] - rsrpVals[1]) : null;
  const skew23 =
    rsrpVals[2] != null && rsrpVals[3] != null ? Math.abs(rsrpVals[2] - rsrpVals[3]) : null;
  const maxSkew = Math.max(skew01 ?? 0, skew23 ?? 0);
  const highSkew = (skew01 != null && skew01 > 6) || (skew23 != null && skew23 > 6);

  const pad = { top: 12, right: 10, bottom: 20, left: 44 };
  const plotW = Math.max(40, width - pad.left - pad.right);
  const plotH = Math.max(40, height - pad.top - pad.bottom);

  const { paths, minVal, maxVal, ticks, unit } = useMemo(() => {
    const lo = mode === "rsrp" ? -125 : mode === "sinr" ? -10 : -22;
    const hi = mode === "rsrp" ? -60 : mode === "sinr" ? 35 : -3;
    const built = [0, 1, 2, 3].map((idx) =>
      buildPolyline(visibleSamples, mode, idx, pad.left, pad.top, plotW, plotH, lo, hi)
    );
    const tks = [0, 0.33, 0.66, 1].map((f) => ({
      val: lo + (hi - lo) * f,
      y: pad.top + plotH * (1 - f),
    }));
    return {
      paths: built,
      minVal: lo,
      maxVal: hi,
      ticks: tks,
      unit: mode === "rsrp" ? "dBm" : "dB",
    };
  }, [mode, visibleSamples, pad.left, pad.top, plotW, plotH]);

  const activeVals = mode === "rsrp" ? rsrpVals : mode === "sinr" ? sinrVals : rsrqVals;

  function onPointerMove(ev: React.PointerEvent<SVGSVGElement>) {
    if (visibleSamples.length === 0) return;
    const rect = ev.currentTarget.getBoundingClientRect();
    const relX = ev.clientX - rect.left - pad.left;
    const ratio = Math.max(0, Math.min(1, relX / Math.max(1, plotW)));
    const idx = visibleSamples.length <= 1 ? 0 : Math.round(ratio * (visibleSamples.length - 1));
    setHoverIdx(idx);
  }

  const crosshairX =
    clampedHover != null && visibleSamples.length > 0
      ? pad.left + (visibleSamples.length <= 1 ? plotW : (clampedHover / (visibleSamples.length - 1)) * plotW)
      : null;

  const activeWindowMeta = SCOPE_WINDOWS.find((w) => w.id === effectiveWindow) ?? SCOPE_WINDOWS[0];

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex flex-wrap items-center gap-2">
          {[0, 1, 2, 3].map((i) => {
            const v = activeVals[i];
            return (
              <span key={i} className="inline-flex items-center gap-1 font-mono text-[11px] text-ink-2">
                <span
                  className="h-2 w-2 rounded-full"
                  style={{ background: CHAIN_COLORS[i] }}
                  aria-hidden
                />
                {CHAIN_LABELS[i]}: <strong className="tabular text-ink">{v != null ? fmtSigned(v) : NO_DATA}</strong>
              </span>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {highSkew && (
            <StatusPill tone="warn" mono>
              <AlertTriangle className="h-3 w-3" aria-hidden />
              Skew {maxSkew.toFixed(1)} dB (&gt;6 dB)
            </StatusPill>
          )}
          {!compact && (
            <span className="tabular font-mono text-[11px] text-muted">
              |0−1| {skew01 != null ? `${skew01.toFixed(1)}` : NO_DATA} · |2−3|{" "}
              {skew23 != null ? `${skew23.toFixed(1)}` : NO_DATA} dB
            </span>
          )}
          {!compact && (
            <div className="inline-flex rounded-lg border border-rule bg-raised p-0.5" role="group" aria-label="Signal history time window">
              {SCOPE_WINDOWS.map((w) => (
                <button
                  key={w.id}
                  type="button"
                  onClick={() => {
                    setWindowId(w.id);
                    setHoverIdx(null);
                  }}
                  className={
                    effectiveWindow === w.id
                      ? "rounded-md bg-accent px-2 py-0.5 text-[11px] font-semibold text-on-accent"
                      : "rounded-md px-2 py-0.5 text-[11px] font-medium text-muted hover:text-ink"
                  }
                >
                  {w.id === "180s" ? "180s Live (1s)" : w.short}
                </button>
              ))}
            </div>
          )}
          <div className="inline-flex rounded-lg border border-rule bg-raised p-0.5" role="group" aria-label="RF trace metric">
            {(["rsrp", "sinr", "rsrq"] as const).map((m) => (
              <button
                key={m}
                type="button"
                onClick={() => setMode(m)}
                className={
                  mode === m
                    ? "rounded-md bg-accent px-2 py-0.5 text-[11px] font-semibold text-on-accent"
                    : "rounded-md px-2 py-0.5 text-[11px] font-medium text-muted hover:text-ink"
                }
              >
                {m.toUpperCase()}
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Fixed-height crosshair inspection strip (zero layout shift on hover) */}
      {!compact && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-rule bg-raised/60 px-2.5 py-1 font-mono text-[11px] text-ink-2">
          <span className="tabular font-semibold text-ink">
            {hoveredSample
              ? `@ ${formatSampleTime(hoveredSample.ts, effectiveWindow)}`
              : "Hover trace to inspect 4-chain RSRP / SINR / RSRQ"}
          </span>
          <div className="flex flex-wrap items-center gap-3">
            {CHAIN_LABELS.map((lbl, i) => (
              <span key={lbl} className="tabular">
                <span className="inline-flex items-center gap-1 font-semibold text-ink">
                  <span className="h-1.5 w-1.5 rounded-full" style={{ background: CHAIN_COLORS[i] }} aria-hidden />
                  {lbl}
                </span>{" "}
                {rsrpVals[i] != null ? fmtSigned(rsrpVals[i]) : NO_DATA}/
                {sinrVals[i] != null ? fmtSigned(sinrVals[i]) : NO_DATA}/
                {rsrqVals[i] != null ? fmtSigned(rsrqVals[i]) : NO_DATA}
              </span>
            ))}
          </div>
        </div>
      )}

      <div ref={wrapRef} className="w-full" style={{ height }}>
        <svg
          data-testid="mimo-oscilloscope"
          width={width}
          height={height}
          viewBox={`0 0 ${width} ${height}`}
          className="block w-full touch-none select-none"
          role="img"
          aria-label={`4-chain MIMO ${mode.toUpperCase()} oscilloscope (${activeWindowMeta.label}, ${minVal} to ${maxVal} ${unit})`}
          onPointerMove={onPointerMove}
          onPointerLeave={() => setHoverIdx(null)}
        >
          {ticks.map((t, i) => (
            <g key={i}>
              <line
                x1={pad.left}
                y1={t.y}
                x2={width - pad.right}
                y2={t.y}
                stroke="var(--og-border)"
                strokeWidth="1"
              />
              <text
                x={pad.left - 6}
                y={t.y + 3.5}
                textAnchor="end"
                fill="var(--og-muted)"
                fontSize="10"
                fontFamily="var(--og-font-mono)"
                className="tabular"
              >
                {Math.round(t.val)}
              </text>
            </g>
          ))}

          {paths.map(
            (d, i) =>
              d && (
                <path
                  key={i}
                  d={d}
                  fill="none"
                  stroke={CHAIN_COLORS[i]}
                  strokeWidth="1.8"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              )
          )}

          {crosshairX != null && hoveredSample && (
            <g>
              <line
                x1={crosshairX}
                y1={pad.top}
                x2={crosshairX}
                y2={pad.top + plotH}
                stroke="var(--og-ink)"
                strokeOpacity="0.45"
                strokeWidth="1"
                strokeDasharray="3 3"
              />
              {[0, 1, 2, 3].map((i) => {
                const v = getChainSeries(hoveredSample, mode)[i];
                if (v == null || !Number.isFinite(v)) return null;
                const frac = Math.max(0, Math.min(1, (v - minVal) / Math.max(1, maxVal - minVal)));
                const cy = pad.top + plotH - frac * plotH;
                return (
                  <circle
                    key={i}
                    cx={crosshairX}
                    cy={cy}
                    r="3.5"
                    fill={CHAIN_COLORS[i]}
                    stroke="var(--og-surface-solid)"
                    strokeWidth="1.5"
                  />
                );
              })}
            </g>
          )}

          <text
            x={pad.left}
            y={height - 4}
            fill="var(--og-muted)"
            fontSize="10"
            fontFamily="var(--og-font-mono)"
          >
            {activeWindowMeta.label} · {visibleSamples.length} pts ({formatSpanLabel(visibleSamples)}) · PRX/DRX/RX2/RX3 ({unit})
          </text>
        </svg>
      </div>
    </div>
  );
});
