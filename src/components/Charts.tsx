import React, { useEffect, useMemo, useRef, useState } from "react";
import { sig3 } from "../lib/format.ts";
import { cn } from "../lib/utils";

/**
 * Charts are plain SVG sized to their container. They redraw when their data or width changes
 * and at no other time: no canvas, no animation loop. Series 1 is the accent line over a faint
 * area, series 2 a dashed neutral line. Colours come from the tokens, never from a prop.
 */

export interface ChartSeries {
  label: string;
  values: Array<number | null | undefined>;
  unit?: string;
}

export interface ChartMarker {
  index: number;
  label: string;
  tone?: "info" | "warn" | "danger";
}

/** Heading, optional meta and legend around a chart, so every chart is framed the same way. */
export function ChartFrame({
  title,
  meta,
  legend,
  children,
  className,
}: {
  title?: React.ReactNode;
  meta?: React.ReactNode;
  /** Series names in order; drawn with the matching line sample. */
  legend?: string[];
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <figure className={cn("min-w-0", className)}>
      {(title || meta || legend) && (
        <figcaption className="qm-sec-h flex-wrap">
          {title && <span className="qm-eyebrow">{title}</span>}
          {legend?.map((name, i) => (
            <span key={name} className="inline-flex items-center gap-1.5 text-xs text-muted">
              <LegendSwatch index={i} />
              {name}
            </span>
          ))}
          {meta && <span className="qm-meta">{meta}</span>}
        </figcaption>
      )}
      {children}
    </figure>
  );
}

/** The line sample that names a series: solid accent for the first, dashed neutral for the second. */
export function LegendSwatch({ index = 0 }: { index?: number }) {
  return <i aria-hidden className={cn("inline-block h-0 w-3.5 border-t-2", index === 0 ? "border-accent" : "border-dashed border-series-2")} />;
}

function useWidth<T extends HTMLElement>(): [React.RefObject<T | null>, number] {
  const ref = useRef<T>(null);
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
 * Round axis ticks for a range: steps of 1, 2 or 5 times a power of ten, three to five lines,
 * starting and ending on a tick so the axis never reads 167 / 333 / 500.
 */
export function niceTicks(lo: number, hi: number, target = 4): number[] {
  if (!(hi > lo)) hi = lo + 1;
  const raw = (hi - lo) / Math.max(1, target - 1);
  const pow = 10 ** Math.floor(Math.log10(raw));
  const n = raw / pow;
  const step = (n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10) * pow;
  const first = Math.floor(lo / step + 1e-9) * step;
  const out: number[] = [];
  for (let v = first; v < hi + step - 1e-9; v += step) out.push(Math.round(v / step) * step);
  return out;
}

function linePath(values: Array<number | null | undefined>, x: (i: number) => number, y: (v: number) => number): string {
  let d = "";
  let pen = false;
  values.forEach((v, i) => {
    if (v == null || !Number.isFinite(v)) {
      pen = false;
      return;
    }
    d += `${pen ? "L" : "M"}${x(i).toFixed(1)} ${y(v).toFixed(1)}`;
    pen = true;
  });
  return d;
}

export interface LineChartProps {
  /** One or two series on a shared axis. */
  series: ChartSeries[];
  /** One label per sample, shown in the tooltip. */
  labels?: string[];
  /** Labels under the x axis, evenly spread from first to last sample. */
  xTicks?: string[];
  markers?: ChartMarker[];
  height?: number;
  min?: number;
  max?: number;
  /** Annotate the highest point of series 1 with its value. */
  peak?: boolean;
  emptyLabel?: string;
  /** What the chart shows, for assistive tech. */
  ariaLabel?: string;
  className?: string;
}

/**
 * Line chart with a value axis, an optional peak annotation and a crosshair read-out on hover
 * or touch. Missing samples break the line; they are never drawn as zero.
 */
export const LineChart = React.memo(function LineChart({
  series,
  labels,
  xTicks,
  markers,
  height = 180,
  min,
  max,
  peak = false,
  emptyLabel = "No samples yet",
  ariaLabel,
  className,
}: LineChartProps) {
  const [ref, width] = useWidth<HTMLDivElement>();
  const [hover, setHover] = useState<number | null>(null);
  const count = Math.max(0, ...series.map((s) => s.values.length));

  const geo = useMemo(() => {
    const nums = series.flatMap((s) => s.values.filter((v): v is number => v != null && Number.isFinite(v)));
    if (nums.length === 0 || count < 2 || width < 40) return null;
    const lo = min ?? Math.min(...nums);
    const hi = max ?? Math.max(...nums);
    // The axis runs between round ticks; a fixed min or max is kept as given.
    const grid = niceTicks(lo, hi > lo ? hi : lo + 1).filter((g) => (min == null || g >= min) && (max == null || g <= max));
    const y0 = min ?? grid[0];
    const y1 = max ?? grid[grid.length - 1];
    const left = 34;
    const right = 6;
    const top = peak || markers?.length ? 16 : 6;
    const bottom = xTicks ? 22 : 6;
    const w = width - left - right;
    const h = height - top - bottom;
    const x = (i: number) => left + (count === 1 ? 0 : (i / (count - 1)) * w);
    const y = (v: number) => top + h - ((v - y0) / (y1 - y0 || 1)) * h;
    let pk: { i: number; v: number } | null = null;
    if (peak) {
      series[0].values.forEach((v, i) => {
        if (v != null && Number.isFinite(v) && (pk == null || v > pk.v)) pk = { i, v };
      });
    }
    return { x, y, left, right, top, h, w, grid, y0, pk: pk as { i: number; v: number } | null };
  }, [series, count, width, height, min, max, peak, xTicks, markers]);

  if (!geo) {
    return (
      <div ref={ref} className={cn("flex items-center text-xs text-muted", className)} style={{ height }}>
        {count < 2 ? emptyLabel : null}
      </div>
    );
  }

  const { x, y, left, top, h, w, grid, y0, pk } = geo;
  const s1 = linePath(series[0].values, x, y);
  const firstIdx = series[0].values.findIndex((v) => v != null && Number.isFinite(v));
  let lastIdx = -1;
  series[0].values.forEach((v, i) => {
    if (v != null && Number.isFinite(v)) lastIdx = i;
  });
  const area = s1 && firstIdx >= 0 && !s1.slice(1).includes("M") ? `${s1}L${x(lastIdx).toFixed(1)} ${y(y0).toFixed(1)}L${x(firstIdx).toFixed(1)} ${y(y0).toFixed(1)}Z` : "";
  const tick = (v: number) => (Number.isInteger(v) ? String(v).replace("-", "\u2212") : sig3(v).replace("-", "\u2212"));
  // Marker labels are written above the plot; one that would run into the previous is left out.
  let labelEnd = -Infinity;

  const onMove = (e: React.PointerEvent) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const rel = (e.clientX - rect.left - left) / (w || 1);
    setHover(Math.max(0, Math.min(count - 1, Math.round(rel * (count - 1)))));
  };

  return (
    <div ref={ref} className={cn("relative", className)}>
      <svg
        className="qm-chart touch-pan-y"
        width={width}
        height={height}
        viewBox={`0 0 ${width} ${height}`}
        role="img"
        aria-label={ariaLabel ?? series.map((s) => s.label).join(" and ")}
        onPointerMove={onMove}
        onPointerDown={onMove}
        onPointerLeave={() => setHover(null)}
      >
        {grid.map((g, i) => (
          <g key={i}>
            <line className="grid" x1={left} x2={left + w} y1={y(g)} y2={y(g)} />
            <text x={left - 8} y={y(g) + 4} textAnchor="end">
              {tick(g)}
            </text>
          </g>
        ))}
        {markers?.map((m) => {
          if (m.index < 0 || m.index >= count) return null;
          const mx = x(m.index);
          const end = mx > left + w * 0.7;
          const est = m.label.length * 6.6 + 8;
          const from = end ? mx - est : mx;
          const show = from > labelEnd && !(pk && Math.abs(x(pk.i) - mx) < est);
          if (show) labelEnd = from + est;
          return (
            <g key={`${m.index}-${m.label}`}>
              <line className="mark" x1={mx} x2={mx} y1={top} y2={top + h}>
                <title>{m.label}</title>
              </line>
              {show && (
                <text x={mx + (end ? -4 : 4)} y={11} textAnchor={end ? "end" : "start"}>
                  {m.label}
                </text>
              )}
            </g>
          );
        })}
        {area && <path className="s1-area" d={area} />}
        {series[1] && <path className="s2" d={linePath(series[1].values, x, y)} />}
        <path className="s1" d={s1} />
        {pk && (
          <g>
            <circle className="pk" cx={x(pk.i)} cy={y(pk.v)} r={3.5} />
            <text className="val" x={x(pk.i) + (pk.i > count * 0.8 ? -8 : 8)} y={y(pk.v) + 1} textAnchor={pk.i > count * 0.8 ? "end" : "start"}>
              {sig3(pk.v)}
              {series[0].unit ? ` ${series[0].unit}` : ""}
            </text>
          </g>
        )}
        {xTicks?.map((t, i) => (
          <text key={`${t}-${i}`} x={left + (xTicks.length === 1 ? 0 : (i / (xTicks.length - 1)) * w)} y={height - 4} textAnchor={i === 0 ? "start" : i === xTicks.length - 1 ? "end" : "middle"}>
            {t}
          </text>
        ))}
        {hover != null && <line className="cross" x1={x(hover)} x2={x(hover)} y1={top} y2={top + h} />}
      </svg>
      {hover != null && (
        <div
          className="qm-pop pointer-events-none absolute top-0 z-10 px-2 py-1.5 text-xs"
          style={x(hover) > width / 2 ? { right: width - x(hover) + 8 } : { left: x(hover) + 8 }}
        >
          {labels?.[hover] && <div className="text-muted">{labels[hover]}</div>}
          {markers?.filter((m) => m.index === hover).map((m) => (
            <div key={m.label} className="text-warn-ink">
              {m.label}
            </div>
          ))}
          {series.map((s, i) => {
            const v = s.values[hover];
            return (
              <div key={s.label} className="flex items-center gap-1.5 whitespace-nowrap">
                <LegendSwatch index={i} />
                <span className="text-ink-2">{s.label}</span>
                <span className="qm-fig ml-auto pl-2 text-ink">
                  {v == null || !Number.isFinite(v) ? "—" : sig3(v)}
                  {s.unit ? ` ${s.unit}` : ""}
                </span>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
});

/**
 * Bars for a short run of totals (days of data use). The last bar is "now" and is drawn in ink;
 * the largest bar is annotated with its value (`annotate` formats it); `divider` draws a dotted
 * line before that index (a billing cycle boundary). A bar takes at most 60% of its slot.
 */
const bx0 = (i: number, slot: number, bw: number) => i * slot + (slot - bw) / 2;

export const BarChart = React.memo(function BarChart({
  values,
  height = 110,
  startLabel,
  endLabel,
  annotate,
  divider,
  dividerLabel,
  ariaLabel,
  className,
}: {
  values: number[];
  height?: number;
  startLabel?: string;
  endLabel?: string;
  /** Text for the largest bar, from its value. */
  annotate?: (value: number) => string;
  divider?: number | null;
  dividerLabel?: string;
  ariaLabel: string;
  className?: string;
}) {
  const [ref, width] = useWidth<HTMLDivElement>();
  const n = values.length;
  if (n === 0 || width < 40) return <div ref={ref} className={className} style={{ height }} />;
  const top = 16;
  const bottom = 20;
  const h = height - top - bottom;
  const max = Math.max(...values, 1);
  const slot = width / n;
  const bw = Math.max(2, Math.min(22, slot * 0.6));
  const pk = values.reduce((best, v, i) => (v > values[best] ? i : best), 0);
  const pkText = annotate && values[pk] > 0 ? annotate(values[pk]) : "";
  const pkX = bx0(pk, slot, bw) + bw / 2;
  const pkHalf = pkText.length * 3.4;
  const bx = (i: number) => bx0(i, slot, bw);
  const bh = (v: number) => Math.max(v > 0 ? 2 : 0, (v / max) * h);
  return (
    <div ref={ref} className={className}>
      <svg className="qm-chart" width={width} height={height} viewBox={`0 0 ${width} ${height}`} role="img" aria-label={ariaLabel}>
        {values.map((v, i) => (
          <rect key={i} className="bar" data-now={i === n - 1 ? "" : undefined} x={bx(i)} y={top + h - bh(v)} width={bw} height={bh(v)} rx={1} />
        ))}
        {divider != null && divider > 0 && divider < n && <line className="cross" x1={divider * slot} x2={divider * slot} y1={top - 6} y2={top + h} />}
        {pkText && (
          <text className="val" x={Math.max(pkHalf, Math.min(width - pkHalf, pkX))} y={top + h - bh(values[pk]) - 6} textAnchor="middle">
            {pkText}
          </text>
        )}
        {startLabel && (
          <text x={0} y={height - 4}>
            {startLabel}
          </text>
        )}
        {dividerLabel && divider != null && divider > 0 && divider < n && (
          <text x={Math.min(width - 60, Math.max(60, divider * slot))} y={height - 4} textAnchor="middle">
            {dividerLabel}
          </text>
        )}
        {endLabel && (
          <text x={width} y={height - 4} textAnchor="end">
            {endLabel}
          </text>
        )}
      </svg>
    </div>
  );
});
