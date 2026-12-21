import React, { useEffect, useMemo, useRef, useState } from "react";
import { formatMbps } from "@/lib/format";
import type { SpeedtestSample } from "@/types/cellcore";

const HEIGHT = 120;
const PAD = { top: 10, right: 10, bottom: 18, left: 40 };
const COLOR: Record<string, string> = { download: "var(--og-accent)", upload: "var(--og-good)" };
const NAME: Record<string, string> = { download: "Download", upload: "Upload" };

/** Throughput over one run. Each phase is its own named line; hover or arrow keys read a sample. */
export const SpeedtestTrace = React.memo(function SpeedtestTrace({ samples }: { samples: SpeedtestSample[] }) {
  const ref = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(600);
  const [focus, setFocus] = useState<number | null>(null);
  const shown = samples.length >= 2;

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const ro = new ResizeObserver(([entry]) => {
      if (entry.contentRect.width > 40) setWidth(Math.floor(entry.contentRect.width));
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, [shown]);

  const plotW = width - PAD.left - PAD.right;
  const plotH = HEIGHT - PAD.top - PAD.bottom;
  const { pts, lines, max } = useMemo(() => {
    const top = Math.max(10, ...samples.map((s) => s.mbps)) * 1.12;
    const t0 = samples[0]?.ts ?? 0;
    const span = Math.max(1, (samples[samples.length - 1]?.ts ?? 1) - t0);
    const points = samples.map((s) => ({ s, x: PAD.left + ((s.ts - t0) / span) * plotW, y: PAD.top + plotH * (1 - s.mbps / top) }));
    const phases = [...new Set(samples.map((s) => s.phase))];
    return {
      max: top,
      pts: points,
      lines: phases.map((phase) => {
        const own = points.filter((p) => p.s.phase === phase);
        return { phase, x: own[0].x, d: own.map((p, i) => `${i ? "L" : "M"}${p.x.toFixed(1)},${p.y.toFixed(1)}`).join("") };
      }),
    };
  }, [samples, plotW, plotH]);

  if (!shown) return null;
  const f = focus != null ? pts[Math.min(focus, pts.length - 1)] : null;

  return (
    <div>
      <div className="tabular flex h-4 items-center gap-3 text-[11px] text-ink-2">
        {lines.map((l) => (
          <span key={l.phase} className="inline-flex items-center gap-1.5">
            <span aria-hidden className="h-0.5 w-3 rounded-full" style={{ background: COLOR[l.phase] ?? "var(--og-muted)" }} />
            {NAME[l.phase] ?? l.phase}
          </span>
        ))}
        {f && (
          <span className="ml-auto font-mono" aria-live="polite">
            {formatMbps(f.s.mbps)} Mbps{f.s.latencyIqm != null ? ` · ${f.s.latencyIqm.toFixed(0)} ms` : ""}
          </span>
        )}
      </div>
      <div ref={ref} style={{ height: HEIGHT }}>
        <svg
          width={width}
          height={HEIGHT}
          role="img"
          tabIndex={0}
          aria-label={`Throughput during the run, ${lines.map((l) => NAME[l.phase] ?? l.phase).join(" then ")}. Arrow keys read samples.`}
          onKeyDown={(e) => {
            if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
            e.preventDefault();
            setFocus((i) => Math.max(0, Math.min(pts.length - 1, (i ?? pts.length - 1) + (e.key === "ArrowRight" ? 1 : -1))));
          }}
          onBlur={() => setFocus(null)}
          onPointerLeave={() => setFocus(null)}
          onPointerMove={(e) => {
            const x = e.clientX - e.currentTarget.getBoundingClientRect().left;
            setFocus(pts.reduce((best, p, i) => (Math.abs(p.x - x) < Math.abs(pts[best].x - x) ? i : best), 0));
          }}
          className="block"
        >
          {[0, 0.5, 1].map((frac) => {
            const y = PAD.top + plotH * (1 - frac);
            return (
              <g key={frac}>
                <line x1={PAD.left} x2={width - PAD.right} y1={y} y2={y} stroke="var(--og-border)" />
                <text x={PAD.left - 6} y={y + 3.5} textAnchor="end" fill="var(--og-muted)" fontSize="10" fontFamily="var(--og-font-mono)">
                  {Math.round(max * frac)}
                </text>
              </g>
            );
          })}
          {lines.map((l) => (
            <path key={l.phase} d={l.d} fill="none" stroke={COLOR[l.phase] ?? "var(--og-muted)"} strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" />
          ))}
          {f && (
            <>
              <line x1={f.x} x2={f.x} y1={PAD.top} y2={PAD.top + plotH} stroke="var(--og-border-strong)" />
              <circle cx={f.x} cy={f.y} r="4" fill={COLOR[f.s.phase] ?? "var(--og-muted)"} stroke="var(--og-bg)" strokeWidth="2" />
            </>
          )}
          <text x={width - PAD.right} y={HEIGHT - 4} textAnchor="end" fill="var(--og-muted)" fontSize="10">
            Mbps
          </text>
        </svg>
      </div>
    </div>
  );
});
