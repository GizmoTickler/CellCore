import React, { useEffect, useRef, useState } from "react";
import { ChartFrame } from "../../../components/Charts";
import { fmtSigned } from "../../../lib/format.ts";
import { TRACE_WINDOW_MS, type TracePoint } from "./model";

function useWidth(): [React.RefObject<HTMLDivElement | null>, number] {
  const ref = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(0);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    setWidth(el.clientWidth);
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver((entries) => {
      const w = Math.round(entries[0].contentRect.width);
      setWidth((prev) => (prev === w ? prev : w));
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  return [ref, width];
}

/**
 * The last minute of the reading being aimed, by time. The ink line is the reading; the dotted
 * accent line is the best so far, and the shaded band under it is "within 3 dB of best", the
 * zone worth holding in. The newest sample and the best one are marked.
 */
export const AimTrace = React.memo(function AimTrace({
  points,
  peak,
  title,
  height = 140,
}: {
  points: TracePoint[];
  /** Peak-hold for the target, from the gateway. */
  peak: number | null;
  title: string;
  height?: number;
}) {
  const [ref, width] = useWidth();
  const last = points[points.length - 1];
  let body: React.ReactNode = null;
  if (points.length >= 2 && width >= 40) {
    const left = 34;
    const right = 10;
    const top = 16;
    const bottom = 22;
    const w = width - left - right;
    const h = height - top - bottom;
    const values = points.map((p) => p.v);
    const hiVal = Math.max(...values, peak ?? -Infinity);
    const loVal = Math.min(...values, peak != null ? peak - 3 : Infinity);
    const y1 = Math.ceil(hiVal + 1);
    const y0 = Math.min(Math.floor(loVal - 1), y1 - 6);
    const t1 = last.t;
    const t0 = t1 - TRACE_WINDOW_MS;
    const x = (t: number) => left + Math.max(0, (t - t0) / TRACE_WINDOW_MS) * w;
    const y = (v: number) => top + h - ((v - y0) / (y1 - y0)) * h;
    const d = points.map((p, i) => `${i === 0 ? "M" : "L"}${x(p.t).toFixed(1)} ${y(p.v).toFixed(1)}`).join("");
    const grid = [y0, y0 + (y1 - y0) / 2, y1];
    let best = points[0];
    for (const p of points) if (p.v >= best.v) best = p;
    const bandTop = peak != null ? y(peak) : 0;
    const bandBottom = peak != null ? Math.min(top + h, y(peak - 3)) : 0;
    body = (
      <svg className="qm-chart" width={width} height={height} viewBox={`0 0 ${width} ${height}`} role="img" aria-label={`${title}: last 60 seconds of RSRP, now ${fmtSigned(last.v)} dBm${peak != null ? `, best ${fmtSigned(peak)} dBm` : ""}`}>
        {peak != null && (
          <>
            <rect x={left} y={bandTop} width={w} height={Math.max(0, bandBottom - bandTop)} style={{ fill: "var(--qm-accent-soft)" }} />
            <text x={left + 6} y={Math.min(bandBottom - 5, bandTop + 14)} style={{ fill: "var(--qm-accent-ink)" }}>
              within 3 dB of best
            </text>
          </>
        )}
        {grid.map((g) => (
          <g key={g}>
            <line className="grid" x1={left} x2={left + w} y1={y(g)} y2={y(g)} />
            <text x={left - 8} y={y(g) + 4} textAnchor="end">
              {fmtSigned(Math.round(g))}
            </text>
          </g>
        ))}
        {peak != null && <line x1={left} x2={left + w} y1={bandTop} y2={bandTop} style={{ stroke: "var(--qm-accent)", strokeWidth: 1.5, strokeDasharray: "2 4" }} />}
        <path className="ink" d={d} />
        <circle className="pk" cx={x(best.t)} cy={y(best.v)} r={3.5} />
        {best !== last && (
          <text className="val" x={x(best.t) + (x(best.t) > left + w * 0.8 ? -8 : 8)} y={y(best.v) - 7} textAnchor={x(best.t) > left + w * 0.8 ? "end" : "start"}>
            best {fmtSigned(best.v)}
          </text>
        )}
        <circle cx={x(last.t)} cy={y(last.v)} r={4} style={{ fill: "var(--qm-ink)", stroke: "var(--qm-paper)", strokeWidth: 2 }} />
        {["60 s ago", "30 s", "now"].map((label, i) => (
          <text key={label} x={left + (i / 2) * w} y={height - 4} textAnchor={i === 0 ? "start" : i === 2 ? "end" : "middle"}>
            {label}
          </text>
        ))}
      </svg>
    );
  }
  return (
    <ChartFrame
      title="Last 60 seconds"
      meta={
        <>
          {title} · RSRP dBm
        </>
      }
    >
      <div ref={ref} style={{ height }} className="flex items-center text-xs text-muted">
        {body ?? "Waiting for samples. The trace starts with the first readings from the modem."}
      </div>
    </ChartFrame>
  );
});
