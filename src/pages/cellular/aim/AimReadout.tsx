import React from "react";
import { Readout, Scale, StateWord } from "../../../components/ui";
import { fmtSigned } from "../../../lib/format.ts";
import { TIER_LABEL } from "../../../lib/signal.ts";
import { cn } from "../../../lib/utils";
import { aimInstruction, stateOfTier, useHeldTier } from "./model";

export interface AimReading {
  /** "All antennas" or the chain being soloed. */
  target: string;
  rsrp: number | null;
  sinr: number | null;
  rsrq: number | null;
  peak: number | null;
  /** Change against ten seconds ago, in dB. */
  change: number | null;
  samples: number;
  /** Changes once per sample from the gateway. */
  sampleKey: string | number;
  /** The fast stream is running. */
  active: boolean;
  /** No frame for five seconds. */
  stale: boolean;
}

function signed(v: number | null, unit: string): React.ReactNode {
  if (v == null) return "—";
  return (
    <>
      {fmtSigned(v)}
      <span className="ml-0.5 font-sans text-2xs font-medium opacity-80">{unit}</span>
    </>
  );
}

/** The big figure: whole dB large, the tenth (when there is one) small beside it. */
function BigFigure({ value }: { value: number | null }) {
  if (value == null) return <>—</>;
  const whole = Math.trunc(Math.abs(value));
  const tenth = Math.round((Math.abs(value) - whole) * 10);
  const carry = tenth === 10;
  return (
    <>
      {value < 0 && <span className="qm-neg">−</span>}
      {carry ? whole + 1 : whole}
      {!Number.isInteger(value) && <span className="text-[0.36em] tracking-normal">.{carry ? 0 : tenth}</span>}
    </>
  );
}

/**
 * The phone readout: a full-bleed block in the colour of the link state, the figure in the
 * on-colour, and one sentence that says what to do. Readable at arm's length, in daylight.
 * It is the only filled colour field in the product.
 */
export const AimBlock = React.memo(function AimBlock({ r }: { r: AimReading }) {
  const tier = useHeldTier(r.rsrp, r.sinr, r.sampleKey);
  const state = r.stale ? null : stateOfTier(tier);
  const word = r.stale ? "Stale" : !r.active && r.rsrp == null ? "Starting" : tier ? TIER_LABEL[tier] : "No reading";
  return (
    <div
      className={cn("-mx-4 -mt-4 px-4 pb-4 pt-3.5", !state && "bg-fill text-ink")}
      style={state ? { background: `var(--qm-state-${state})`, color: `var(--qm-on-state-${state})` } : undefined}
      role="status"
      aria-live="off"
      aria-label={`${r.target}: ${r.rsrp != null ? `${fmtSigned(r.rsrp)} dBm` : "no reading"}, ${word}`}
    >
      <div className="flex items-baseline justify-between gap-3 text-xs font-bold uppercase tracking-[0.08em]">
        <span className="truncate font-semibold">RSRP · {r.target}</span>
        <span className="shrink-0">{word}</span>
      </div>
      <div className="qm-fig qm-fig-2xl mt-3 flex items-baseline whitespace-nowrap">
        <BigFigure value={r.rsrp} />
        <span className="ml-2 font-sans text-lg font-semibold tracking-normal">dBm</span>
      </div>
      <p className="mt-3 min-h-[44px] text-md font-semibold leading-[22px]">{r.stale ? "No reading from the gateway. Check the connection to it." : aimInstruction(r.rsrp, r.peak, r.samples)}</p>
      <dl className="mt-3 grid grid-cols-4 gap-2 border-t pt-3" style={{ borderColor: "color-mix(in srgb, currentColor 30%, transparent)" }}>
        {(
          [
            ["SINR", signed(r.sinr, "dB")],
            ["RSRQ", signed(r.rsrq, "dB")],
            ["Best", r.peak != null ? fmtSigned(Math.round(r.peak * 10) / 10) : "—"],
            ["10 s", r.change != null ? fmtSigned(r.change, { plus: true }) : "—"],
          ] as const
        ).map(([label, value]) => (
          <div key={label} className="min-w-0">
            <dt className="text-2xs font-semibold uppercase tracking-[0.06em]">{label}</dt>
            <dd className="qm-fig qm-fig-sm mt-0.5 truncate">{value}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
});

/** The RSRP scale under the phone block, on the page ground, with the peak-hold mark. */
export function AimScale({ rsrp, peak }: { rsrp: number | null; peak: number | null }) {
  return <Scale metric="rsrp" value={rsrp} peak={peak} size="lg" className="mt-4" />;
}

/** The desktop readout: flat, no colour field (a desk is not in sunlight). */
export const AimHero = React.memo(function AimHero({ r }: { r: AimReading }) {
  return (
    <div>
      <div className="mb-4 flex items-baseline gap-3">
        <span className="qm-eyebrow">Aiming {r.target.toLowerCase()}</span>
        <span className="ml-auto text-xs">
          <StateWord tone={r.stale ? "muted" : r.active ? "good" : "warn"} hollow={r.stale}>
            {r.stale ? "Stale" : r.active ? "Live, 0.4 s" : "Starting"}
          </StateWord>
        </span>
      </div>
      <Readout
        metric="rsrp"
        size="2xl"
        value={r.rsrp != null ? Math.round(r.rsrp) : null}
        peak={r.peak != null ? Math.round(r.peak * 10) / 10 : null}
        trend={r.change != null ? <span className="qm-fig text-ink-2">{fmtSigned(r.change, { plus: true })} dB in 10 s</span> : undefined}
      />
      <p className="mt-4 text-md font-semibold text-ink">{r.stale ? "No reading from the gateway. Check the connection to it." : aimInstruction(r.rsrp, r.peak, r.samples)}</p>
      <div className="mt-5 grid grid-cols-2 gap-8">
        <Readout metric="sinr" value={r.sinr != null ? Math.round(r.sinr) : null} />
        <Readout metric="rsrq" value={r.rsrq != null ? Math.round(r.rsrq) : null} />
      </div>
    </div>
  );
});
