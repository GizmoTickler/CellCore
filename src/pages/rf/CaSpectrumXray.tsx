import React from "react";
import { StatusPill } from "@/components/shell/OrbitalPrimitives";
import { fmtSigned, NO_DATA } from "@/lib/format";
import type { CarrierComponent } from "@/types/cellcore";

interface Props {
  carriers: CarrierComponent[];
  dlMcsLabel?: string | null;
  ulMcsLabel?: string | null;
  ssbBeamId?: number | null;
}

type BandTier = "low" | "mid" | "high";

const BAND_MHZ: Record<string, number> = {
  "5": 850,
  "12": 700,
  "13": 700,
  "14": 700,
  "17": 700,
  "26": 850,
  "29": 700,
  "71": 600,
  "2": 1900,
  "4": 1700,
  "7": 2600,
  "25": 1900,
  "30": 2300,
  "38": 2600,
  "41": 2500,
  "66": 1700,
  "70": 1700,
  "46": 5200,
  "48": 3550,
  "77": 3700,
  "78": 3500,
  "79": 4700,
};

function tierOfBand(band: string): BandTier {
  const num = band.replace(/^[a-zA-Z]+/, "").trim();
  const mhz = BAND_MHZ[num] ?? 2100;
  if (mhz < 1000) return "low";
  if (mhz <= 2700) return "mid";
  return "high";
}

const TIER_STYLES: Record<BandTier, { bar: string; border: string; label: string }> = {
  low: {
    bar: "bg-good-soft text-good-ink",
    border: "border-good/45",
    label: "Low <1 GHz",
  },
  mid: {
    bar: "bg-accent-soft text-accent-ink",
    border: "border-accent/45",
    label: "Mid 1–2.7 GHz",
  },
  high: {
    bar: "bg-warn-soft text-warn-ink",
    border: "border-warn/45",
    label: "High >3 GHz",
  },
};

export const CaSpectrumXray = React.memo(function CaSpectrumXray({
  carriers,
  dlMcsLabel,
  ulMcsLabel,
  ssbBeamId,
}: Props) {
  if (!carriers.length) {
    return (
      <div className="rounded-xl border border-rule bg-raised/60 p-4 text-xs text-muted">
        No active carrier aggregation components reported by the modem.
      </div>
    );
  }

  const totalBw = carriers.reduce((sum, c) => sum + Math.max(5, c.bandwidthMhz ?? 10), 0);

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex flex-wrap items-center gap-2">
          <StatusPill tone="good">Low &lt;1 GHz</StatusPill>
          <StatusPill tone="accent">Mid 1–2.7 GHz</StatusPill>
          <StatusPill tone="warn">High &gt;3 GHz</StatusPill>
        </div>
        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-ink-2">
          <span className="tabular">{carriers.length}CA · {totalBw} MHz</span>
          {dlMcsLabel && <span>DL {dlMcsLabel}</span>}
          {ulMcsLabel && <span>UL {ulMcsLabel}</span>}
          {ssbBeamId != null && <span className="tabular">SSB Beam #{ssbBeamId}</span>}
        </div>
      </div>

      {/* Proportional-width spectrum bar */}
      <div className="flex min-h-[78px] w-full flex-col gap-1.5 sm:flex-row">
        {carriers.map((c, idx) => {
          const bw = Math.max(5, c.bandwidthMhz ?? 10);
          const pct = Math.max(12, (bw / totalBw) * 100);
          const tier = tierOfBand(c.band);
          const st = TIER_STYLES[tier];
          const activated = c.role === "PCC" || c.pcellState === 2 || c.pcellState == null;
          const mimoLabel =
            c.dlMimoLayers != null
              ? `${c.dlMimoLayers}×${c.ulMimoLayers ?? 1} MIMO`
              : c.ulConfigured
                ? "DL+UL"
                : "DL";
          const slotLabel = c.role === "PCC" ? "PCC" : `SCC${idx}`;

          return (
            <div
              key={`${c.role}-${c.band}-${c.arfcn}-${idx}`}
              style={{ flexBasis: `${pct.toFixed(1)}%`, flexGrow: bw }}
              className={`min-w-0 rounded-xl border p-2.5 ${st.bar} ${st.border}`}
            >
              <div className="flex items-center justify-between gap-1">
                <span className="font-mono text-[11px] font-bold">
                  {slotLabel} · {c.band || "—"}
                </span>
                <span className="rounded-full border border-current/30 px-1.5 py-0.2 text-[10px] font-semibold">
                  {activated ? "Activated" : "Configured"}
                </span>
              </div>
              <div className="mt-1 flex flex-wrap items-baseline justify-between gap-1 text-xs">
                <span className="tabular font-semibold">
                  {c.bandwidthMhz != null ? `${c.bandwidthMhz} MHz` : NO_DATA}
                </span>
                <span className="tabular font-mono text-[11px] opacity-85">{mimoLabel}</span>
              </div>
              <div className="mt-1 flex flex-wrap items-center justify-between gap-1 font-mono text-[10px] opacity-80">
                <span className="tabular">PCI {c.pci ?? "—"}</span>
                <span className="tabular">ARFCN {c.arfcn}</span>
                {c.rsrp != null && <span className="tabular">{fmtSigned(c.rsrp)} dBm</span>}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
});
