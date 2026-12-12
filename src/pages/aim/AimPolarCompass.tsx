import React, { useEffect, useRef, useState } from "react";
import { cardinalFromDeg } from "@/lib/rf";

export interface AzimuthSample {
  id: string;
  deg: number;
  score: number;
  rsrp: number | null;
  sinr: number | null;
}

interface Props {
  headingDeg: number;
  peakDeg: number | null;
  targetBearingDeg: number | null;
  samples: AzimuthSample[];
  compact?: boolean;
}

function polarToCartesian(cx: number, cy: number, r: number, deg: number): { x: number; y: number } {
  const rad = ((deg - 90) * Math.PI) / 180;
  return { x: cx + r * Math.cos(rad), y: cy + r * Math.sin(rad) };
}

export const AimPolarCompass = React.memo(function AimPolarCompass({
  headingDeg,
  peakDeg,
  targetBearingDeg,
  samples,
  compact = false,
}: Props) {
  const wrapRef = useRef<HTMLDivElement>(null);
  const [boxWidth, setBoxWidth] = useState(320);

  useEffect(() => {
    const el = wrapRef.current;
    if (!el) return;
    const update = () => {
      const w = Math.floor(el.getBoundingClientRect().width);
      if (w > 40) setBoxWidth(w);
    };
    update();
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const height = compact ? 156 : 236;
  const cx = boxWidth / 2;
  const cy = height / 2;
  const r = Math.max(44, Math.min(cx, cy) - 22);
  const headingPt = polarToCartesian(cx, cy, r * 0.92, headingDeg);
  const peakPt = peakDeg != null ? polarToCartesian(cx, cy, r * 0.96, peakDeg) : null;
  const targetPt = targetBearingDeg != null ? polarToCartesian(cx, cy, r * 0.98, targetBearingDeg) : null;

  return (
    <div ref={wrapRef} className="w-full" style={{ height }}>
      <svg
        data-testid="aim-polar-compass"
        width={boxWidth}
        height={height}
        viewBox={`0 0 ${boxWidth} ${height}`}
        className="block w-full"
        role="img"
        aria-label={`Polar aim compass. Heading ${Math.round(headingDeg)} degrees ${cardinalFromDeg(headingDeg)}${
          targetBearingDeg != null ? `, target tower ${Math.round(targetBearingDeg)} degrees` : ""
        }`}
      >
        {/* Concentric range rings */}
        {[0.33, 0.66, 1].map((frac) => (
          <circle
            key={frac}
            cx={cx}
            cy={cy}
            r={r * frac}
            fill="none"
            stroke="var(--og-border)"
            strokeWidth={frac === 1 ? "1.5" : "1"}
            strokeDasharray={frac === 1 ? undefined : "3 3"}
          />
        ))}

        {/* Crosshairs */}
        <line x1={cx - r} y1={cy} x2={cx + r} y2={cy} stroke="var(--og-border)" strokeWidth="1" />
        <line x1={cx} y1={cy - r} x2={cx} y2={cy + r} stroke="var(--og-border)" strokeWidth="1" />

        {/* Cardinal labels */}
        {(
          [
            ["N", 0],
            ["E", 90],
            ["S", 180],
            ["W", 270],
          ] as const
        ).map(([lbl, deg]) => {
          const p = polarToCartesian(cx, cy, r + 13, deg);
          return (
            <text
              key={lbl}
              x={p.x}
              y={p.y + 3.5}
              textAnchor="middle"
              fill={lbl === "N" ? "var(--og-accent)" : "var(--og-muted)"}
              fontSize="11"
              fontWeight="700"
              fontFamily="var(--og-font-mono)"
            >
              {lbl}
            </text>
          );
        })}

        {/* Sightline target tower bearing */}
        {targetPt && (
          <g>
            <line
              x1={cx}
              y1={cy}
              x2={targetPt.x}
              y2={targetPt.y}
              stroke="var(--og-warn)"
              strokeWidth="1.8"
              strokeDasharray="5 3"
            />
            <circle cx={targetPt.x} cy={targetPt.y} r="4.5" fill="var(--og-warn)" />
          </g>
        )}

        {/* Marked azimuth samples */}
        {samples.map((s) => {
          const dist = Math.max(0.2, Math.min(1, s.score / 100));
          const pt = polarToCartesian(cx, cy, r * dist, s.deg);
          const color = s.score >= 70 ? "var(--og-good)" : s.score >= 45 ? "var(--og-accent)" : "var(--og-muted)";
          return <circle key={s.id} cx={pt.x} cy={pt.y} r="4.5" fill={color} stroke="var(--og-surface-solid)" strokeWidth="1.5" />;
        })}

        {/* Peak bearing ray */}
        {peakPt && (
          <line
            x1={cx}
            y1={cy}
            x2={peakPt.x}
            y2={peakPt.y}
            stroke="var(--og-good)"
            strokeWidth="2"
            strokeLinecap="round"
          />
        )}

        {/* Active heading needle */}
        <line
          x1={cx}
          y1={cy}
          x2={headingPt.x}
          y2={headingPt.y}
          stroke="var(--og-accent)"
          strokeWidth="2.5"
          strokeLinecap="round"
        />
        <circle cx={headingPt.x} cy={headingPt.y} r="4" fill="var(--og-accent)" />
        <circle cx={cx} cy={cy} r="3.5" fill="var(--og-ink)" />

        {/* Top-right target bearing readout */}
        {targetBearingDeg != null && (
          <text
            x={boxWidth - 10}
            y="14"
            textAnchor="end"
            fill="var(--og-warn-ink)"
            fontSize="10.5"
            fontWeight="600"
            fontFamily="var(--og-font-mono)"
            className="tabular"
          >
            TGT {Math.round(targetBearingDeg)}° {cardinalFromDeg(targetBearingDeg)}
          </text>
        )}

        {/* Bottom-left readout */}
        <text x="10" y={height - 6} fill="var(--og-ink)" fontSize="11" fontWeight="600" fontFamily="var(--og-font-mono)" className="tabular">
          HDG {Math.round(headingDeg)}° {cardinalFromDeg(headingDeg)}
        </text>
        <text
          x={boxWidth - 10}
          y={height - 6}
          textAnchor="end"
          fill="var(--og-good-ink)"
          fontSize="11"
          fontWeight="600"
          fontFamily="var(--og-font-mono)"
          className="tabular"
        >
          {peakDeg != null ? `PEAK ${Math.round(peakDeg)}°` : `${samples.length} pts`}
        </text>
      </svg>
    </div>
  );
});
