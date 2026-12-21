import React from "react";
import type { PhyCapacitySnapshot } from "@/lib/api";
import { fmtSigned, formatLinkSpeed, NO_DATA } from "@/lib/format";
import type { ModemSnapshot, SystemInternals } from "@/types/cellcore";

interface Props {
  modem: ModemSnapshot | null;
  phy: PhyCapacitySnapshot | null;
  internals: SystemInternals | null;
  /** AT channel state from the health check (`answering`, `reopening`, ...). */
  atState?: string | null;
}

function formatTaKm(meters: number | null | undefined): string {
  if (meters == null || !Number.isFinite(meters) || meters <= 0) return NO_DATA;
  return meters >= 1000 ? `${(meters / 1000).toFixed(2)} km` : `${Math.round(meters)} m`;
}

export const CellularSiliconSchematic = React.memo(function CellularSiliconSchematic({
  modem,
  phy,
  internals,
  atState,
}: Props) {
  const serving = modem?.serving ?? null;
  const taMeters = modem?.timeAdvance?.activeMeters ?? modem?.timeAdvance?.nr5gMeters ?? modem?.timeAdvance?.lteMeters ?? null;
  const pciText = serving?.pci != null ? `PCI ${serving.pci}` : "PCI —";
  const bandText = serving?.band && serving.band !== "-" ? serving.band : "No Cell";
  const taText = formatTaKm(taMeters);

  const rsrpText = serving?.rsrp != null ? `${fmtSigned(serving.rsrp)} dBm` : NO_DATA;
  const sinrText = serving?.sinr != null ? `${fmtSigned(serving.sinr)} dB` : NO_DATA;
  const mimoChains = (modem?.mimo?.rsrp ?? []).filter((v) => v != null).length;
  const modemChip = modem?.identity?.model?.trim() || "Modem";
  const mimoTitle = mimoChains >= 4 ? `${modemChip} · 4×4 MIMO` : mimoChains > 0 ? `${modemChip} · ${mimoChains}×RX` : modemChip;

  const ethSpeed = formatLinkSpeed(internals?.ethSpeed);
  const ethLabel = ethSpeed !== NO_DATA ? `${ethSpeed} Ethernet` : "Ethernet LAN";
  const qrtrSubline = atState
    ? `QRTR · AT ${atState.replace(/-/g, " ")} · ${modem?.carriers?.length ?? 0}CA`
    : `AF_QIPCRTR · ${modem?.carriers?.length ?? 0}CA`;
  const offloadText = (() => {
    switch (phy?.ipaState) {
      case "ipa_active":
        return `IPAv5.5 HW ${phy.hwOffloadPct != null ? `${Math.round(phy.hwOffloadPct)}%` : "Active"}`;
      case "ipa_dma_ready":
        return "IPAv5.5 DMA Ready";
      case "sw_flowtable":
        return "NFT Flowtable Fast-Path";
      case "sw_routed":
        return "Kernel Netfilter L3";
      default: {
        const mode =
          phy?.hwOffloadMode === "ipav5"
            ? "IPAv5.5"
            : phy?.hwOffloadMode === "sfe"
              ? "SFE"
              : phy?.hwOffloadMode
                ? phy.hwOffloadMode.toUpperCase()
                : "IPAv5.5 / SFE";
        const pct = phy?.hwOffloadPct != null ? `${Math.round(phy.hwOffloadPct)}%` : NO_DATA;
        return `${mode} Offload ${pct}`;
      }
    }
  })();
  const carriers = modem?.carriers ?? [];
  const isOnline = Boolean(serving && serving.rat && serving.rat !== "UNKNOWN");

  return (
    <div className="w-full overflow-hidden rounded-xl border border-rule bg-raised/60 p-2 sm:p-3">
      <svg
        viewBox="0 0 900 132"
        className="block h-auto w-full"
        role="img"
        aria-label="Cellular silicon datapath schematic from Serving Tower through SDX75 4x4 MIMO to 2.5GbE Upstream Edge"
      >
        <defs>
          <linearGradient id="og-pipe-rf" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stopColor="var(--og-accent)" stopOpacity="0.3" />
            <stop offset="50%" stopColor="var(--og-accent)" stopOpacity="0.9" />
            <stop offset="100%" stopColor="var(--og-good)" stopOpacity="0.85" />
          </linearGradient>
          <linearGradient id="og-pipe-eth" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stopColor="var(--og-good)" stopOpacity="0.85" />
            <stop offset="100%" stopColor="var(--og-cyan)" stopOpacity="0.9" />
          </linearGradient>
        </defs>

        {/* Link 1: Tower -> SDX75 */}
        <line
          x1="274"
          y1="66"
          x2="318"
          y2="66"
          stroke={isOnline ? "url(#og-pipe-rf)" : "var(--og-border-strong)"}
          strokeWidth="3"
          strokeDasharray={isOnline ? "6 4" : "3 5"}
          strokeLinecap="round"
        />
        <polygon
          points="316,60 326,66 316,72"
          fill={isOnline ? "var(--og-good)" : "var(--og-muted)"}
        />

        {/* Link 2: SDX75 -> Upstream Edge */}
        <line
          x1="578"
          y1="66"
          x2="622"
          y2="66"
          stroke={isOnline ? "url(#og-pipe-eth)" : "var(--og-border-strong)"}
          strokeWidth="3"
          strokeLinecap="round"
        />
        <polygon
          points="620,60 630,66 620,72"
          fill={isOnline ? "var(--og-cyan)" : "var(--og-muted)"}
        />

        {/* Node 1: Serving Tower */}
        <g transform="translate(8, 12)">
          <rect
            x="0"
            y="0"
            width="266"
            height="108"
            rx="14"
            fill="var(--og-surface-solid)"
            stroke="var(--og-border-strong)"
            strokeWidth="1.25"
          />
          <circle cx="24" cy="28" r="5" fill={isOnline ? "var(--og-accent)" : "var(--og-muted)"} />
          <text x="38" y="32" fill="var(--og-ink)" fontSize="13.5" fontWeight="600" fontFamily="var(--og-font-sans)">
            Serving Tower
          </text>
          <text
            x="18"
            y="60"
            fill="var(--og-ink-2)"
            fontSize="12.5"
            fontWeight="600"
            fontFamily="var(--og-font-mono)"
            className="tabular"
          >
            {pciText} · {bandText}
          </text>
          <text x="18" y="84" fill="var(--og-muted)" fontSize="11.5" fontFamily="var(--og-font-sans)" className="tabular">
            TA Distance: {taText} · {serving?.rat ?? NO_DATA}
          </text>
        </g>

        {/* Node 2: SDX75 4x4 MIMO */}
        <g transform="translate(328, 12)">
          <rect
            x="0"
            y="0"
            width="250"
            height="108"
            rx="14"
            fill="var(--og-surface-solid)"
            stroke={isOnline ? "var(--og-accent)" : "var(--og-border-strong)"}
            strokeWidth="1.5"
          />
          <circle cx="24" cy="28" r="5" fill={isOnline ? "var(--og-good)" : "var(--og-warn)"} />
          <text x="38" y="32" fill="var(--og-ink)" fontSize="13.5" fontWeight="600" fontFamily="var(--og-font-sans)">
            {mimoTitle}
          </text>
          <text
            x="18"
            y="60"
            fill="var(--og-ink-2)"
            fontSize="12.5"
            fontWeight="600"
            fontFamily="var(--og-font-sans)"
            className="tabular"
          >
            RSRP {rsrpText} · SINR {sinrText}
          </text>
          <text x="18" y="84" fill="var(--og-good-ink)" fontSize="11.5" fontWeight="500" fontFamily="var(--og-font-mono)">
            {qrtrSubline}
          </text>
        </g>

        {/* Node 3: Upstream Edge */}
        <g transform="translate(632, 12)">
          <rect
            x="0"
            y="0"
            width="260"
            height="108"
            rx="14"
            fill="var(--og-surface-solid)"
            stroke="var(--og-border-strong)"
            strokeWidth="1.25"
          />
          <circle cx="24" cy="28" r="5" fill="var(--og-cyan)" />
          <text x="38" y="32" fill="var(--og-ink)" fontSize="13.5" fontWeight="600" fontFamily="var(--og-font-sans)">
            Upstream Edge
          </text>
          <text x="18" y="60" fill="var(--og-ink-2)" fontSize="12.5" fontWeight="600" fontFamily="var(--og-font-mono)">
            {ethLabel}
          </text>
          <text x="18" y="84" fill="var(--og-muted)" fontSize="11.5" fontFamily="var(--og-font-sans)" className="tabular">
            {offloadText}
          </text>
        </g>
      </svg>

      {carriers.length > 0 && (
        <div className="mt-2 flex flex-wrap items-center gap-1.5 border-t border-rule pt-2 text-[11px]">
          <span className="font-semibold uppercase tracking-[0.05em] text-muted">CA Path</span>
          {(() => {
            let scc = 0;
            return carriers.map((c, idx) => {
              const isPcc = c.role === "PCC";
              if (!isPcc) scc += 1;
              const tag = isPcc ? "PCC" : `SCC${scc}`;
              const bw = c.bandwidthMhz != null && c.bandwidthMhz > 0 ? ` ${Math.round(c.bandwidthMhz)}M` : "";
              const ul = isPcc ? " ↑↓" : c.ulConfigured ? " ↑" : "";
              const standby = !isPcc && c.pcellState === 1;
              return (
                <span
                  key={`${tag}-${c.band}-${c.arfcn}-${idx}`}
                  className={
                    standby
                      ? "inline-flex items-center rounded-md border border-accent/35 bg-accent-soft px-1.5 py-0.5 font-mono text-[10px] font-semibold text-accent-ink"
                      : "inline-flex items-center rounded-md border border-good/35 bg-good-soft px-1.5 py-0.5 font-mono text-[10px] font-semibold text-good-ink"
                  }
                >
                  {tag} {c.band || "—"}
                  {bw}
                  {ul}
                </span>
              );
            });
          })()}
        </div>
      )}
    </div>
  );
});
