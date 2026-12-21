import type { PillTone } from "@/components/shell/OrbitalPrimitives";
import type { PhyCapacitySnapshot } from "@/lib/api";
import { NO_DATA } from "@/lib/format";

export function postureMeta(
  posture: string | undefined,
  band: string | undefined
): { label: string; tone: PillTone; detail: string } {
  if (posture === "idle_lte_anchor_5g_ready") {
    return {
      label: `Idle LTE ${band || "Anchor"} · 5G Wake Ready`,
      tone: "accent",
      detail: "Camped on LTE anchor while idle; NR5G carriers wake automatically under load.",
    };
  }
  if (posture === "active_5g_sa") {
    return { label: "Active 5G Standalone (SA)", tone: "good", detail: "Direct 5G NR core session active." };
  }
  if (posture === "active_5g_endc") {
    return { label: "Active 5G EN-DC (NSA)", tone: "good", detail: "LTE anchor paired with active NR5G carriers." };
  }
  if (posture === "lte_only") {
    return { label: "LTE Only", tone: "warn", detail: "Connected on LTE without active NR5G carriers." };
  }
  if (posture === "offline") {
    return { label: "Offline / Searching", tone: "bad", detail: "No active cellular data bearer." };
  }
  return {
    label: posture ? posture.replace(/_/g, " ") : "Evaluating posture",
    tone: "neutral",
    detail: "Waiting for PHY telemetry.",
  };
}

export function congestionMeta(sig: string | undefined): { label: string; tone: PillTone } {
  switch (sig) {
    case "none":
      return { label: "Clear", tone: "good" };
    case undefined:
    case "":
      return { label: "Unknown", tone: "neutral" };
    case "scc_deactivated":
      return { label: "SCC Deactivated", tone: "warn" };
    case "mimo_rank_drop":
      return { label: "MIMO Rank Drop", tone: "warn" };
    case "ul_power_limited":
      return { label: "UL Power Limited", tone: "warn" };
    case "sinr_collapse":
      return { label: "SINR Collapse", tone: "bad" };
    case "thermal_throttle":
      return { label: "Thermal Throttle", tone: "bad" };
    default:
      return { label: sig.replace(/_/g, " "), tone: "warn" };
  }
}

export function offloadMeta(
  phy: PhyCapacitySnapshot | null,
  transitPps: number
): { value: string; hint?: string; tone: PillTone } {
  if (!phy) return { value: NO_DATA, tone: "neutral" };
  switch (phy.ipaState) {
    case "ipa_active":
      return {
        value: phy.hwOffloadPct != null ? `${Math.round(phy.hwOffloadPct)}%` : "Active",
        hint: "IPAv5.5 HW",
        tone: "good",
      };
    case "ipa_dma_ready":
      return {
        value: "DMA Ready",
        hint: transitPps < 50 ? "IPAv5.5 Standby" : "IPAv5.5 L2 + Kernel NAT",
        tone: "accent",
      };
    case "sw_flowtable":
      return { value: "Fast-Path", hint: "NFT Flowtable", tone: "neutral" };
    case "sw_routed":
      return { value: "Kernel", hint: "Netfilter L3", tone: "neutral" };
    default:
      return {
        value: phy.hwOffloadPct != null ? `${Math.round(phy.hwOffloadPct)}%` : NO_DATA,
        hint: phy.hwOffloadMode?.toUpperCase(),
        tone: "neutral",
      };
  }
}

export function caTileMeta(phy: PhyCapacitySnapshot | null): { value: string; unit?: string; hint?: string } {
  if (!phy) return { value: NO_DATA };
  const cfgCarriers = phy.configuredCarriers ?? 0;
  const cfgBw = Math.round(phy.configuredBwMhz || phy.totalBwMhz);
  const actBw = Math.round(phy.totalBwMhz || phy.configuredBwMhz || 0);
  if (phy.rrcCampPosture === "offline" || (phy.activeCarriers === 0 && cfgCarriers === 0)) {
    return { value: "0CC · 0", unit: "MHz", hint: "Offline" };
  }
  if (phy.rrcState === "IDLE_CAMPED") {
    if (cfgCarriers > 1) {
      return {
        value: `${cfgCarriers}CA · ${cfgBw}`,
        unit: "MHz",
        hint: `Idle · ${phy.activeCarriers}CC PCC camped`,
      };
    }
    return {
      value: `${phy.activeCarriers}CC · ${actBw}`,
      unit: "MHz",
      hint: "Idle · RRC Standby",
    };
  }
  const carriers = Math.max(phy.activeCarriers, cfgCarriers);
  const bw = Math.round(phy.totalBwMhz >= (phy.configuredBwMhz ?? 0) ? phy.totalBwMhz : (phy.configuredBwMhz || phy.totalBwMhz));
  const ulHint =
    (phy.ulCaCarriers ?? 0) > 1
      ? `Active · ${phy.ulCaCarriers}CC UL-CA`
      : "Active · RRC Connected";
  return {
    value: `${carriers > 1 ? `${carriers}CA` : `${carriers}CC`} · ${bw}`,
    unit: "MHz",
    hint: ulHint,
  };
}

export function mimoTileMeta(phy: PhyCapacitySnapshot | null): { value: string; hint?: string } {
  if (!phy) return { value: NO_DATA };
  const rank = phy.maxMimoLayers || phy.mimoRank;
  const parts: string[] = [];
  if (phy.scheduledMimoRank != null && phy.scheduledMimoRank !== rank) {
    parts.push(`Idle Grant ${phy.scheduledMimoRank}×${phy.scheduledMimoRank}`);
  }
  if (phy.dlBlerPct != null) parts.push(`BLER ${phy.dlBlerPct.toFixed(1)}%`);
  return {
    value: `${rank}×${rank}`,
    hint: parts.length > 0 ? parts.join(" · ") : undefined,
  };
}

const BASIS: Record<string, string> = {
  scheduled_mcs: "Live modulation and MIMO grants",
  channel_sinr_cqi: "Signal quality (SINR and CQI)",
  channel_model_idle: "Channel model while the radio is idle",
  offline: "Not registered",
};

/** Where the PHY ceilings come from. Offline the daemon reports 0, which is no reading at all. */
export function ceilingMeta(phy: PhyCapacitySnapshot | null): { prefix: string; known: boolean; basis: string; confidence?: string } {
  const basis = phy?.modelBasis;
  const conf = phy?.ceilingConfidence;
  return {
    prefix: phy?.isEstimate === false ? "" : "Est. ",
    known: phy != null && basis !== "offline",
    basis: basis ? (BASIS[basis] ?? basis.replace(/_/g, " ")) : NO_DATA,
    confidence: conf && conf !== "none" ? `${conf[0].toUpperCase()}${conf.slice(1)} confidence` : undefined,
  };
}
