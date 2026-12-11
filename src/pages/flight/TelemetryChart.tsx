import React, { useEffect, useMemo, useRef, useState } from "react";
import { formatMbps } from "@/lib/format";
import type { TrafficHistoryPoint } from "@/types/cellcore";

interface Props {
  history: TrafficHistoryPoint[];
  dlPhyCeilingMbps: number | null;
  height?: number;
}

interface Pt {
  x: number;
  y: number;
}

/** Monotone cubic Hermite spline (Fritsch-Carlson) for smooth, overshoot-free telemetry curves. */
function monotonePath(pts: Pt[]): string {
  if (pts.length === 0) return "";
  if (pts.length === 1) return `M${pts[0].x.toFixed(1)},${pts[0].y.toFixed(1)}`;
  const n = pts.length;
  const dx: number[] = [];
  const dy: number[] = [];
  const m: number[] = [];
  for (let i = 0; i < n - 1; i++) {
    dx.push(Math.max(1e-6, pts[i + 1].x - pts[i].x));
    dy.push(pts[i + 1].y - pts[i].y);
    m.push(dy[i] / dx[i]);
  }
  const tangents = new Array<number>(n);
  tangents[0] = m[0];
  tangents[n - 1] = m[n - 2];
  for (let i = 1; i < n - 1; i++) {
    if (m[i - 1] * m[i] <= 0) {
      tangents[i] = 0;
    } else {
      const w1 = dx[i - 1] + 2 * dx[i];
      const w2 = 2 * dx[i - 1] + dx[i];
      tangents[i] = (w1 + w2) / (w1 / m[i - 1] + w2 / m[i]);
    }
  }
  let d = `M${pts[0].x.toFixed(1)},${pts[0].y.toFixed(1)}`;
  for (let i = 0; i < n - 1; i++) {
    const h = dx[i] / 3;
    const cp1x = pts[i].x + h;
    const cp1y = pts[i].y + tangents[i] * h;
    const cp2x = pts[i + 1].x - h;
    const cp2y = pts[i + 1].y - tangents[i + 1] * h;
    d += ` C${cp1x.toFixed(1)},${cp1y.toFixed(1)} ${cp2x.toFixed(1)},${cp2y.toFixed(1)} ${pts[i + 1].x.toFixed(1)},${pts[i + 1].y.toFixed(1)}`;
  }
  return d;
}

export const TelemetryChart = React.memo(function TelemetryChart({
  history,
  dlPhyCeilingMbps,
  height = 210,
}: Props) {
  const wrapRef = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(640);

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

  const pad = { top: 14, right: 12, bottom: 24, left: 46 };
  const plotW = Math.max(40, width - pad.left - pad.right);
  const plotH = Math.max(40, height - pad.top - pad.bottom);

  const { rxLine, rxArea, txLine, maxMbps, ceilingY, ticks, latestRx, latestTx } = useMemo(() => {
    const slice = history.slice(-60);
    const rxVals = slice.map((p) => Math.max(0, p.rxBps / 1_000_000));
    const txVals = slice.map((p) => Math.max(0, p.txBps / 1_000_000));
    const peakData = Math.max(10, ...rxVals, ...txVals);
    const ceiling = dlPhyCeilingMbps != null && dlPhyCeilingMbps > 0 ? dlPhyCeilingMbps : null;
    const maxVal = Math.max(peakData * 1.15, ceiling ? ceiling * 1.12 : 20);
    const yOf = (mbps: number) => pad.top + plotH - Math.min(1, Math.max(0, mbps / maxVal)) * plotH;

    const rxPts: Pt[] = slice.map((_, idx) => ({
      x: pad.left + (slice.length <= 1 ? plotW : (idx / (slice.length - 1)) * plotW),
      y: yOf(rxVals[idx]),
    }));
    const txPts: Pt[] = slice.map((_, idx) => ({
      x: pad.left + (slice.length <= 1 ? plotW : (idx / (slice.length - 1)) * plotW),
      y: yOf(txVals[idx]),
    }));

    const rPath = monotonePath(rxPts);
    const tPath = monotonePath(txPts);
    const rArea =
      rxPts.length >= 2
        ? `${rPath} L${rxPts[rxPts.length - 1].x.toFixed(1)},${(pad.top + plotH).toFixed(1)} L${rxPts[0].x.toFixed(1)},${(pad.top + plotH).toFixed(1)} Z`
        : "";

    const yTicks = [0, 0.25, 0.5, 0.75, 1].map((frac) => ({
      val: maxVal * frac,
      y: pad.top + plotH * (1 - frac),
    }));

    return {
      rxLine: rPath,
      rxArea: rArea,
      txLine: tPath,
      maxMbps: maxVal,
      ceilingY: ceiling != null ? yOf(ceiling) : null,
      ticks: yTicks,
      latestRx: rxVals.length > 0 ? rxVals[rxVals.length - 1] : 0,
      latestTx: txVals.length > 0 ? txVals[txVals.length - 1] : 0,
    };
  }, [history, dlPhyCeilingMbps, plotW, plotH, pad.left, pad.top]);

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex flex-wrap items-center gap-3">
          <span className="inline-flex items-center gap-1.5 text-ink">
            <span className="h-2 w-2 rounded-full bg-accent" aria-hidden />
            DL <strong className="tabular font-semibold">{formatMbps(latestRx)} Mbps</strong>
          </span>
          <span className="inline-flex items-center gap-1.5 text-ink-2">
            <span className="h-2 w-2 rounded-full bg-good" aria-hidden />
            UL <strong className="tabular font-semibold">{formatMbps(latestTx)} Mbps</strong>
          </span>
        </div>
        {dlPhyCeilingMbps != null && dlPhyCeilingMbps > 0 && (
          <span className="tabular inline-flex items-center gap-1.5 font-mono text-[11px] text-warn-ink">
            <span className="inline-block h-0 w-3 border-t-2 border-dashed border-warn" aria-hidden />
            PHY Ceiling {Math.round(dlPhyCeilingMbps)} Mbps
          </span>
        )}
      </div>

      <div ref={wrapRef} className="w-full" style={{ height }}>
        <svg
          data-testid="telemetry-chart"
          width={width}
          height={height}
          viewBox={`0 0 ${width} ${height}`}
          className="block w-full"
          role="img"
          aria-label={`Live throughput telemetry chart. Current download ${formatMbps(latestRx)} Mbps, upload ${formatMbps(latestTx)} Mbps`}
        >
          <defs>
            <linearGradient id="og-rx-fill" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="var(--og-accent)" stopOpacity="0.28" />
              <stop offset="100%" stopColor="var(--og-accent)" stopOpacity="0.01" />
            </linearGradient>
          </defs>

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
                {maxMbps >= 100 ? Math.round(t.val) : t.val.toFixed(0)}
              </text>
            </g>
          ))}

          {ceilingY != null && (
            <g>
              <line
                x1={pad.left}
                y1={ceilingY}
                x2={width - pad.right}
                y2={ceilingY}
                stroke="var(--og-warn)"
                strokeWidth="1.5"
                strokeDasharray="6 4"
              />
              <text
                x={width - pad.right - 4}
                y={Math.max(pad.top + 10, ceilingY - 4)}
                textAnchor="end"
                fill="var(--og-warn-ink)"
                fontSize="10"
                fontFamily="var(--og-font-mono)"
                className="tabular"
              >
                DL PHY {Math.round(dlPhyCeilingMbps ?? 0)} Mbps
              </text>
            </g>
          )}

          {rxArea && <path d={rxArea} fill="url(#og-rx-fill)" />}
          {txLine && <path d={txLine} fill="none" stroke="var(--og-good)" strokeWidth="1.75" strokeLinecap="round" />}
          {rxLine && <path d={rxLine} fill="none" stroke="var(--og-accent)" strokeWidth="2.25" strokeLinecap="round" />}

          <text
            x={pad.left}
            y={height - 6}
            fill="var(--og-muted)"
            fontSize="10"
            fontFamily="var(--og-font-mono)"
          >
            60s window
          </text>
          <text
            x={width - pad.right}
            y={height - 6}
            textAnchor="end"
            fill="var(--og-muted)"
            fontSize="10"
            fontFamily="var(--og-font-mono)"
          >
            now (Mbps)
          </text>
        </svg>
      </div>
    </div>
  );
});
