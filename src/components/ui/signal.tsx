import React from "react";
import { fmtSigned } from "../../lib/format.ts";
import { SIGNAL_BANDS, SIGNAL_RANGE, TIER_LABEL, metricTone, overallTier, signalBars, tierOf, type SignalMetric } from "../../lib/signal.ts";
import { cn } from "../../lib/utils";
import { Term } from "./overlay";
import { StateWord, type BadgeVariant } from "./status";
import { toTone, type Tone } from "./tone";

export type SignalQuality = { label: string; tone: "jade" | "ember" | "saffron" | "crimson" | "muted"; badge: BadgeVariant };

/** Overall link quality as a labelled tone. Thresholds come from lib/signal.ts (worse of RSRP and SINR). */
export function signalQuality(rsrp: number | null | undefined, sinr?: number | null): SignalQuality {
  const tier = overallTier(rsrp, sinr);
  if (tier == null) return { label: "No signal", tone: "muted", badge: "neutral" };
  if (tier === "weak") return { label: TIER_LABEL[tier], tone: "crimson", badge: "danger" };
  if (tier === "fair") return { label: TIER_LABEL[tier], tone: "saffron", badge: "warning" };
  return { label: TIER_LABEL[tier], tone: "jade", badge: "success" };
}

/** Four-bar signal glyph for tight places. Bars follow the shared tier table. */
export function SignalBars({ rsrp, sinr, className }: { rsrp: number | null | undefined; sinr?: number | null; className?: string }) {
  const level = signalBars(rsrp, sinr);
  const q = signalQuality(rsrp, sinr);
  return (
    <span className={cn("inline-flex h-3.5 items-end gap-[2px]", className)} role="img" aria-label={level === 0 ? "No signal" : `Signal ${q.label.toLowerCase()}, ${level} of 4 bars`}>
      {[1, 2, 3, 4].map((b) => (
        <span key={b} className={cn("w-[3px] rounded-[1px]", b <= level ? "bg-ink" : "bg-rule-strong")} style={{ height: `${25 + b * 18.75}%` }} />
      ))}
    </span>
  );
}

const METRIC: Record<SignalMetric, { label: string; what: string }> = {
  rsrp: { label: "RSRP", what: "signal strength" },
  sinr: { label: "SINR", what: "signal to noise" },
  rsrq: { label: "RSRQ", what: "signal quality" },
};

function fraction(metric: SignalMetric, value: number | null | undefined): number {
  if (value == null || !Number.isFinite(value)) return 0;
  const { min, max } = SIGNAL_RANGE[metric];
  return Math.max(0, Math.min(1, (value - min) / (max - min)));
}

/** A figure with a tight true minus sign, or the no-data dash. */
export function Figure({ value, decimals = 0 }: { value: number | null | undefined; decimals?: number }) {
  const text = fmtSigned(value, { decimals });
  if (text.startsWith("−")) {
    return (
      <>
        <span className="qm-neg">{"−"}</span>
        {text.slice(1)}
      </>
    );
  }
  return <>{text}</>;
}

/**
 * The instrument scale for one signal metric: a track over the metric's full range, filled to
 * the reading in its tier colour, cut at the tier thresholds, with a needle at the reading and an
 * optional peak-hold mark. Thresholds and range come from lib/signal.ts.
 */
export function Scale({
  metric,
  value,
  peak,
  size = "sm",
  ticks = true,
  className,
}: {
  metric: SignalMetric;
  value: number | null | undefined;
  peak?: number | null;
  size?: "sm" | "lg";
  ticks?: boolean;
  className?: string;
}) {
  const { min, max, unit } = SIGNAL_RANGE[metric];
  const has = value != null && Number.isFinite(value);
  const tier = tierOf(metric, value);
  const tone = toTone(metricTone(metric, value));
  const bounds = SIGNAL_BANDS[metric].map((b) => b.min);
  const pos = (n: number) => `${((n - min) / (max - min)) * 100}%`;
  const marks = [min, ...[...bounds].reverse(), max];
  return (
    <div
      className={cn("qm-scale", !ticks && "!pb-0", className)}
      data-tone={tone}
      data-size={size}
      role="meter"
      aria-label={METRIC[metric].label}
      aria-valuemin={min}
      aria-valuemax={max}
      aria-valuenow={has ? Math.max(min, Math.min(max, value)) : undefined}
      aria-valuetext={has ? `${value} ${unit}${tier ? `, ${TIER_LABEL[tier]}` : ""}` : "No reading"}
      style={{ "--v": fraction(metric, value) } as React.CSSProperties}
    >
      <div className="qm-scale-track">
        <div className="qm-scale-fill" />
        {bounds.map((b) => (
          <i key={b} className="qm-scale-cut" style={{ left: pos(b) }} />
        ))}
        {has && (
          <div className="qm-scale-mark">
            <i className="qm-scale-needle" />
          </div>
        )}
        {peak != null && Number.isFinite(peak) && (
          <div className="qm-scale-mark" style={{ "--v": fraction(metric, peak) } as React.CSSProperties}>
            <i className="qm-scale-peak" />
          </div>
        )}
      </div>
      {ticks && (
        <div className="qm-scale-ticks" aria-hidden>
          {marks.map((m) => (
            <span key={m} style={{ left: pos(m) }}>
              {fmtSigned(m)}
            </span>
          ))}
        </div>
      )}
    </div>
  );
}

/**
 * A signal reading: the figure, its unit, the tier as a word, and the scale.
 * `xl` is the hero of a page, `2xl` the Antenna Aim readout, `md` a supporting metric.
 */
export function Readout({
  metric,
  value,
  size = "md",
  peak,
  trend,
  className,
}: {
  metric: SignalMetric;
  value: number | null | undefined;
  size?: "md" | "xl" | "2xl";
  /** Peak-hold value, drawn as a mark on the scale and named under the tier. */
  peak?: number | null;
  /** A short line under the tier, e.g. "+3 dB in 10 s". */
  trend?: React.ReactNode;
  className?: string;
}) {
  const { unit } = SIGNAL_RANGE[metric];
  const tier = tierOf(metric, value);
  const tone: Tone = toTone(metricTone(metric, value));
  const state = <StateWord tone={tone}>{tier ? TIER_LABEL[tier] : "No reading"}</StateWord>;
  if (size === "md") {
    return (
      <div className={className}>
        <div className="mb-1.5 flex items-baseline gap-2">
          <span className="text-xs font-[550] text-ink-2">
            <Term k={metric}>{METRIC[metric].label}</Term>
          </span>
          <span className="ml-auto text-xs">{state}</span>
        </div>
        <div className="qm-fig qm-fig-md">
          <Figure value={value} />
          <span className="qm-unit ml-1 text-xs">{unit}</span>
        </div>
        <Scale metric={metric} value={value} peak={peak} className="mt-3" />
      </div>
    );
  }
  return (
    <div className={className}>
      <div className="flex items-end gap-4">
        <div className={cn("qm-fig", size === "2xl" ? "qm-fig-2xl" : "qm-fig-xl")}>
          <Figure value={value} />
          <span className={cn("qm-unit ml-2", size === "2xl" ? "text-[18px]" : "text-[15px]")}>{unit}</span>
        </div>
        <div className="ml-auto grid justify-items-end gap-0.5 pb-0.5 text-right text-xs text-muted">
          <span className={size === "2xl" ? "text-[15px]" : "text-sm"}>{state}</span>
          <span>
            <Term k={metric}>{METRIC[metric].label}</Term> · {METRIC[metric].what}
          </span>
          {peak != null && Number.isFinite(peak) && (
            <span>
              Peak <span className="qm-fig text-ink">{fmtSigned(peak)}</span>
            </span>
          )}
          {trend && <span>{trend}</span>}
        </div>
      </div>
      <Scale metric={metric} value={value} peak={peak} size="lg" className={size === "2xl" ? "mt-6" : "mt-4"} />
    </div>
  );
}

/** One antenna port as a thin bar on the RSRP range. `weak` marks the chain that lags the others. */
export function PortBar({ rsrp, weak = false, className }: { rsrp: number | null | undefined; weak?: boolean; className?: string }) {
  return (
    <div className={cn("qm-meter", className)} data-thin="" data-tone={rsrp == null ? "muted" : weak ? "warn" : "good"} style={{ "--v": fraction("rsrp", rsrp) } as React.CSSProperties} aria-hidden>
      <i />
    </div>
  );
}
