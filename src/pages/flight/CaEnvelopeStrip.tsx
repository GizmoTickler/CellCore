import React from "react";
import { Zap } from "lucide-react";
import { StatusPill, type PillTone } from "@/components/shell/OrbitalPrimitives";
import type { CarrierComponent } from "@/types/cellcore";

interface Props {
  carriers: CarrierComponent[];
  rrcState?: string;
  configuredCarriers?: number;
  configuredBwMhz?: number;
  waking: boolean;
  onWakeProbe: () => void;
}

interface CarrierBadge {
  key: string;
  label: string;
  stateLabel: string;
  tone: PillTone;
}

function formatCarrierPill(c: CarrierComponent, sccIndex: number): CarrierBadge {
  const isPcc = c.role === "PCC";
  const roleTag = isPcc ? "PCC" : `SCC${sccIndex}`;
  const band = c.band && c.band !== "-" ? c.band : "—";
  const bw = c.bandwidthMhz != null && c.bandwidthMhz > 0 ? ` · ${Math.round(c.bandwidthMhz)} MHz` : "";
  const dir = isPcc ? " ↑↓" : c.ulConfigured ? " ↑ UL-CA" : "";

  let tone: PillTone = "good";
  let stateLabel = "Active";
  if (!isPcc && c.pcellState === 1) {
    tone = "accent";
    stateLabel = "Standby Ready";
  } else if (!isPcc && c.pcellState === 0) {
    tone = "neutral";
    stateLabel = "Idle";
  }

  return {
    key: `${roleTag}-${band}-${c.arfcn}-${c.pci ?? "x"}-${sccIndex}`,
    label: `${roleTag} ${band}${bw}${dir}`,
    stateLabel,
    tone,
  };
}

export const CaEnvelopeStrip = React.memo(function CaEnvelopeStrip({
  carriers,
  rrcState,
  configuredCarriers,
  configuredBwMhz,
  waking,
  onWakeProbe,
}: Props) {
  let sccCounter = 0;
  const pills = carriers.map((c) => {
    if (c.role !== "PCC") sccCounter += 1;
    return formatCarrierPill(c, sccCounter);
  });

  const totalBw = carriers.reduce((acc, c) => acc + (c.bandwidthMhz ?? 0), 0);
  const needsProbe = carriers.length <= 1;
  const envelopeLabel =
    carriers.length > 1
      ? `${carriers.length}CC · ${Math.round(totalBw)} MHz`
      : configuredCarriers && configuredCarriers > 1
        ? `${configuredCarriers}CA Configured${configuredBwMhz ? ` · ${Math.round(configuredBwMhz)} MHz` : ""}`
        : carriers.length === 1
          ? `1CC · ${Math.round(totalBw)} MHz`
          : "No Active Carriers";

  return (
    <div className="mt-3 rounded-xl border border-rule bg-raised/60 p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-[11px] font-semibold uppercase tracking-[0.05em] text-muted">
            Carrier Aggregation Envelope
          </span>
          <span className="tabular font-mono text-[11px] text-ink-2">{envelopeLabel}</span>
          {rrcState === "IDLE_CAMPED" && (
            <StatusPill tone="accent" mono>
              RRC Idle
            </StatusPill>
          )}
        </div>
        {needsProbe && (
          <button
            type="button"
            disabled={waking}
            onClick={onWakeProbe}
            className="og-btn og-btn-sm"
          >
            <Zap className="h-3.5 w-3.5 text-accent" aria-hidden />
            {waking ? "Probing CA…" : "Wake & Probe CA"}
          </button>
        )}
      </div>

      {pills.length > 0 ? (
        <div className="mt-2.5 flex flex-wrap gap-1.5" role="list" aria-label="Active and standby carrier components">
          {pills.map((p) => (
            <div key={p.key} role="listitem" className="inline-flex">
              <StatusPill tone={p.tone} dot mono>
                <span>{p.label}</span>
                <span className="font-normal">· {p.stateLabel}</span>
              </StatusPill>
            </div>
          ))}
        </div>
      ) : (
        <p className="mt-2 text-xs text-muted">
          No carrier aggregation components reported yet. Trigger Wake &amp; Probe CA to activate secondary carriers under RRC Connected state.
        </p>
      )}
    </div>
  );
});
