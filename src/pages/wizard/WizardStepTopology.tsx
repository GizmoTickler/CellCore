import { useEffect, useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Network, Radio, Router, Shield, Sliders } from "lucide-react";
import { StatusPill, StudioCard } from "@/components/shell/OrbitalPrimitives";
import { QueryErrorBanner, Switch } from "@/components/ui";
import {
  applyCellularMbn, applyCellularMode, getCellularMode, getCellularProfiles, getClatStatus,
  getDataplaneLan, getModemSecrets, getUlShaperStatus, saveCellularProfile, saveClatConfig,
  saveDataplaneLan, saveUlShaperConfig, type ClatConfig, type LanNetworkConfig, type UlShaperConfig,
} from "@/lib/api";
import { ingestRadioChange } from "@/stores/revert-store";
import { useToastStore } from "@/stores/toast-store";
import { useWsStore } from "@/stores/ws-store";
import type { MbnProfile, QuecProfileItem } from "@/types/cellcore";

type TopologyMode = "ippt" | "routed";

interface CellularProfilesResp {
  profiles?: QuecProfileItem[];
  mbnProfiles?: MbnProfile[];
  mbnAutoSel?: boolean;
}

interface ModeResp {
  modePref?: string;
}

const DEFAULT_LAN: LanNetworkConfig = {
  lanIface: "eth0", lanIp: "192.168.100.1", lanPrefix: 24, dnsServers: ["1.1.1.1", "9.9.9.9"], staticRoutes: [],
  dhcp: { enabled: true, startIp: "192.168.100.50", endIp: "192.168.100.200", leaseSecs: 43200, dnsServers: ["1.1.1.1", "9.9.9.9"], domain: "lan", reservations: [] },
  ippt: { enabled: true, mac: "auto", leaseSecs: 90 },
};
const DEFAULT_CLAT: ClatConfig = { mode: "auto", iface: "clat0", fallbackNat64Prefix: "64:ff9b::/96" };
const DEFAULT_SHAPER: UlShaperConfig = { mode: "off", iface: null, staticUlMbps: 50, minUlMbps: 5, maxUlMbps: 150, headroomFactor: 0.85, rttInflationMs: 18, ecn: true };

export function WizardStepTopology() {
  const qc = useQueryClient();
  const push = useToastStore((s) => s.push);
  const modem = useWsStore((s) => s.modem);
  const [busy, setBusy] = useState<string | null>(null);

  const lanQ = useQuery({ queryKey: ["dataplane-lan"], queryFn: getDataplaneLan, retry: false });
  const clatQ = useQuery({ queryKey: ["dataplane-clat"], queryFn: getClatStatus, retry: false });
  const shaperQ = useQuery({ queryKey: ["dataplane-shaper"], queryFn: getUlShaperStatus, retry: false });
  const profQ = useQuery({ queryKey: ["cellular-profiles"], queryFn: () => getCellularProfiles<CellularProfilesResp>(), retry: false });
  const modeQ = useQuery({ queryKey: ["cellular-mode"], queryFn: () => getCellularMode<ModeResp>(), retry: false });
  const secretsQ = useQuery({ queryKey: ["modem-secrets"], queryFn: () => getModemSecrets<{ iccid?: string }>(), retry: false });

  const [topology, setTopology] = useState<TopologyMode>("ippt");
  const [ipptMac, setIpptMac] = useState("auto");
  const [clatAuto, setClatAuto] = useState(true);
  const [phyShaper, setPhyShaper] = useState(false);

  const [mbnName, setMbnName] = useState("");
  const [apnName, setApnName] = useState("");
  const [pdpType, setPdpType] = useState("IPV4V6");
  const [netType, setNetType] = useState("LTE:NR5G");
  const [profileLabel, setProfileLabel] = useState("Primary Carrier");
  const [profileIccid, setProfileIccid] = useState("");

  useEffect(() => {
    if (lanQ.data?.config) {
      setTopology(lanQ.data.config.ippt.enabled ? "ippt" : "routed");
      setIpptMac(lanQ.data.config.ippt.mac || "auto");
    }
  }, [lanQ.data?.config]);

  useEffect(() => {
    if (clatQ.data?.config) {
      setClatAuto(clatQ.data.config.mode !== "off");
    }
  }, [clatQ.data?.config]);

  useEffect(() => {
    if (shaperQ.data?.config) {
      setPhyShaper(shaperQ.data.config.mode === "phy_coupled");
    }
  }, [shaperQ.data?.config]);

  useEffect(() => {
    const first = profQ.data?.profiles?.[0];
    if (first) {
      if (first.apn) setApnName((cur) => cur || first.apn);
      if (first.pdp_type) {
        const up = first.pdp_type.toUpperCase();
        setPdpType(up === "IPV4" ? "IP" : up === "IP" || up === "IPV6" || up === "IPV4V6" ? up : "IPV4V6");
      }
      if (first.name) setProfileLabel(first.name);
      if (first.iccid && first.iccid !== "*") setProfileIccid((cur) => cur || first.iccid);
    } else if (modem?.bearers?.[0]?.apn) {
      setApnName((cur) => cur || modem.bearers[0].apn);
    }
    const liveIccid = secretsQ.data?.iccid?.trim();
    if (liveIccid) setProfileIccid((cur) => cur || liveIccid);
    const active = profQ.data?.mbnProfiles?.find((m) => m.activated || m.selected);
    if (active?.name) setMbnName((cur) => cur || active.name);
  }, [profQ.data, modem?.bearers, secretsQ.data?.iccid]);

  useEffect(() => {
    if (modeQ.data?.modePref) setNetType(modeQ.data.modePref);
  }, [modeQ.data?.modePref]);

  const mbnProfiles = profQ.data?.mbnProfiles ?? [];
  const mbnAutoSel = Boolean(profQ.data?.mbnAutoSel);
  const rat = modem?.serving?.rat || "";
  const isNrSa = rat.toUpperCase().includes("SA") && !rat.toUpperCase().includes("NSA");
  const isNrNsa = rat.toUpperCase().includes("NSA") || rat.toUpperCase().includes("ENDC");
  const ratPillTone = isNrSa ? "good" : isNrNsa ? "accent" : rat ? "neutral" : "warn";
  const ratPillText = isNrSa ? "NR5G-SA Data-Centric" : rat ? `${rat} Active` : "Awaiting Registration";

  async function onSaveTopology() {
    setBusy("topology");
    try {
      const baseLan = lanQ.data?.config ?? DEFAULT_LAN;
      const nextLan: LanNetworkConfig = {
        ...baseLan,
        dhcp: { ...baseLan.dhcp, enabled: true },
        ippt: {
          ...baseLan.ippt,
          enabled: topology === "ippt",
          mac: topology === "ippt" ? ipptMac.trim() || "auto" : baseLan.ippt.mac || "auto",
        },
      };
      await saveDataplaneLan(nextLan);

      if (topology === "ippt") {
        const baseClat = clatQ.data?.config ?? DEFAULT_CLAT;
        await saveClatConfig({ ...baseClat, mode: clatAuto ? "auto" : "off" });
      } else {
        const baseShaper = shaperQ.data?.config ?? DEFAULT_SHAPER;
        await saveUlShaperConfig({ ...baseShaper, mode: phyShaper ? "phy_coupled" : "off" });
      }

      push(
        topology === "ippt" ? "Dynamic-MAC IP Passthrough applied" : "Routed Carrier Gateway applied",
        "success"
      );
      void qc.invalidateQueries({ queryKey: ["dataplane-lan"] });
      void qc.invalidateQueries({ queryKey: ["dataplane-clat"] });
      void qc.invalidateQueries({ queryKey: ["dataplane-shaper"] });
    } catch (e) {
      push("Edge topology update failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  async function onApplyMbn(action: "select" | "autosel") {
    if (action === "select" && !mbnName.trim()) return;
    setBusy(`mbn-${action}`);
    try {
      const res = await applyCellularMbn(
        action === "select"
          ? { action: "select", profileName: mbnName.trim(), commitConfirm: true }
          : { action: "autosel", enabled: !mbnAutoSel, commitConfirm: true }
      );
      ingestRadioChange(res);
      push(
        action === "select" ? `MBN trial started (${mbnName.trim()})` : `MBN Auto-Select ${!mbnAutoSel ? "enabled" : "disabled"}`,
        "success",
        "Confirm or revert from the amber Keep-or-Revert banner once the link settles."
      );
      void qc.invalidateQueries({ queryKey: ["cellular-profiles"] });
    } catch (e) {
      push("MBN update failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  async function onSaveApn(ev: FormEvent) {
    ev.preventDefault();
    if (!apnName.trim() || busy != null) return;
    setBusy("apn");
    try {
      const existing = profQ.data?.profiles?.[0];
      const normalizedPdp = pdpType === "IPV4" ? "IP" : pdpType;
      const cleanIccid = profileIccid.trim();
      await saveCellularProfile({
        ...(existing?.index != null ? { index: Number(existing.index) } : {}),
        name: profileLabel.trim() || apnName.trim(),
        ...(cleanIccid ? { iccid: cleanIccid } : { iccid: "" }),
        apn: apnName.trim(),
        pdpType: normalizedPdp,
        networkType: netType,
        ttl: existing?.ttl || "0",
        mbnProfile: mbnName.trim(),
      });
      let applyErr: string | null = null;
      let trialStarted = false;
      try {
        const res = await applyCellularMode({
          apn: apnName.trim(),
          pdpType: normalizedPdp,
          ...(netType ? { modePref: netType } : {}),
          commitConfirm: true,
        });
        ingestRadioChange(res);
        trialStarted = true;
      } catch (e) {
        applyErr = e instanceof Error ? e.message : String(e);
      }
      if (applyErr) {
        push(
          "APN profile saved, but live radio apply failed",
          "error",
          `${apnName.trim()} (${normalizedPdp}) stored on disk; modem apply error: ${applyErr}`
        );
      } else {
        push(
          trialStarted ? "Carrier APN & RAT trial started" : "Carrier APN profile saved",
          "success",
          trialStarted
            ? `${apnName.trim()} (${normalizedPdp}) · confirm or revert from the amber Keep-or-Revert banner.`
            : `${apnName.trim()} (${normalizedPdp})`
        );
      }
      void qc.invalidateQueries({ queryKey: ["cellular-profiles"] });
      void qc.invalidateQueries({ queryKey: ["cellular-mode"] });
      void qc.invalidateQueries({ queryKey: ["dataplane-profiles"] });
    } catch (e) {
      push("APN save failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="space-y-4">
      <StudioCard
        title="Edge Forwarding Architecture"
        subtitle="Choose how this cellular gateway hands off WAN connectivity to your network"
        badge={
          <StatusPill tone="accent" dot mono>
            {topology === "ippt" ? "Dynamic-MAC IPPT" : "Routed NAT Gateway"}
          </StatusPill>
        }
      >
        <QueryErrorBanner title="LAN / IPPT config unavailable" error={lanQ.error} onRetry={() => void lanQ.refetch()} className="mb-3" />

        <div className="grid grid-cols-1 gap-3 md:grid-cols-2" role="radiogroup" aria-label="Edge topology mode">
          <button
            type="button"
            role="radio"
            aria-checked={topology === "ippt"}
            onClick={() => setTopology("ippt")}
            className={`rounded-xl border p-4 text-left transition ${
              topology === "ippt"
                ? "border-accent bg-accent-soft/25 shadow-sm"
                : "border-rule bg-raised/60 hover:border-ink/30"
            }`}
          >
            <div className="flex items-start justify-between gap-2">
              <div className="flex items-center gap-2">
                <Network className="h-4 w-4 text-accent" aria-hidden />
                <span className="text-sm font-semibold text-ink">Plug-and-Play IP Passthrough</span>
              </div>
              {topology === "ippt" && (
                <span className="inline-flex h-5 w-5 items-center justify-center rounded-full bg-accent text-on-accent">
                  <Check className="h-3.5 w-3.5" aria-hidden />
                </span>
              )}
            </div>
            <p className="mt-1.5 text-xs text-muted">
              Hands the cellular WAN IP directly to any upstream router (UniFi, pfSense, OPNsense, MikroTik, or enterprise firewall) via auto-learned <span className="font-mono text-ink-2">Dynamic-MAC IPPT</span> with optional <span className="font-mono text-ink-2">464XLAT</span> CLAT.
            </p>
            <div className="mt-2.5 flex flex-wrap gap-1.5">
              <StatusPill tone="accent" mono>Dynamic-MAC /32</StatusPill>
              <StatusPill tone="neutral" mono>Zero Double-NAT</StatusPill>
              <StatusPill tone="neutral" mono>464XLAT Ready</StatusPill>
            </div>
          </button>

          <button
            type="button"
            role="radio"
            aria-checked={topology === "routed"}
            onClick={() => setTopology("routed")}
            className={`rounded-xl border p-4 text-left transition ${
              topology === "routed"
                ? "border-accent bg-accent-soft/25 shadow-sm"
                : "border-rule bg-raised/60 hover:border-ink/30"
            }`}
          >
            <div className="flex items-start justify-between gap-2">
              <div className="flex items-center gap-2">
                <Router className="h-4 w-4 text-accent" aria-hidden />
                <span className="text-sm font-semibold text-ink">Routed Carrier Gateway</span>
              </div>
              {topology === "routed" && (
                <span className="inline-flex h-5 w-5 items-center justify-center rounded-full bg-accent text-on-accent">
                  <Check className="h-3.5 w-3.5" aria-hidden />
                </span>
              )}
            </div>
            <p className="mt-1.5 text-xs text-muted">
              Standalone edge router with atomic <span className="font-mono text-ink-2">table inet cellcore</span> NAT, embedded RFC 2131 DHCPv4 server, and opt-in PHY-Coupled UL Smart Queue to prevent uplink bufferbloat.
            </p>
            <div className="mt-2.5 flex flex-wrap gap-1.5">
              <StatusPill tone="accent" mono>nftables NAT</StatusPill>
              <StatusPill tone="neutral" mono>Embedded DHCPv4</StatusPill>
              <StatusPill tone="neutral" mono>PHY-Coupled UL QoS</StatusPill>
            </div>
          </button>
        </div>

        <div className="mt-3 flex flex-col gap-3 rounded-xl border border-rule bg-raised/60 p-3 text-xs sm:flex-row sm:items-center sm:justify-between">
          {topology === "ippt" ? (
            <div className="grid flex-1 grid-cols-1 gap-3 sm:grid-cols-2">
              <label className="space-y-1">
                <span className="text-muted">
                  Upstream Router MAC {lanQ.data?.ipptStatus?.learnedMac ? `(Learned: ${lanQ.data.ipptStatus.learnedMac})` : ""}
                </span>
                <input
                  value={ipptMac}
                  onChange={(e) => setIpptMac(e.target.value)}
                  placeholder="auto or aa:bb:cc:dd:ee:ff"
                  className="og-input font-mono"
                />
              </label>
              <div className="flex items-center">
                <Switch
                  checked={clatAuto}
                  onChange={setClatAuto}
                  label="Auto 464XLAT CLAT"
                  description="Synthesizes IPv4 over IPv6-only 5G SA carriers"
                />
              </div>
            </div>
          ) : (
            <div className="grid flex-1 grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1">
                <div className="font-semibold text-ink">Embedded LAN &amp; DHCPv4</div>
                <p className="font-mono text-[11px] text-muted">
                  {(lanQ.data?.config.lanIp ?? DEFAULT_LAN.lanIp)}/{lanQ.data?.config.lanPrefix ?? 24} · Pool{" "}
                  {lanQ.data?.config.dhcp.startIp ?? DEFAULT_LAN.dhcp.startIp}–{lanQ.data?.config.dhcp.endIp ?? DEFAULT_LAN.dhcp.endIp}
                </p>
              </div>
              <div className="flex items-center">
                <Switch
                  checked={phyShaper}
                  onChange={setPhyShaper}
                  label="Opt-In PHY-Coupled UL Smart Queue"
                  description="Tracks real-time 5G UL ceiling to keep interactive RTT low"
                />
              </div>
            </div>
          )}

          <button
            type="button"
            disabled={busy != null}
            onClick={() => void onSaveTopology()}
            className="og-btn og-btn-primary og-btn-sm shrink-0 self-end sm:self-center"
          >
            <Shield className="h-3.5 w-3.5" aria-hidden />
            {busy === "topology" ? "Applying…" : "Apply Edge Topology"}
          </button>
        </div>
      </StudioCard>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <StudioCard
          title="Carrier MBN Profile (QMI_PDC)"
          subtitle="Matches carrier IMS, CA combos & 5G SA attach policy with Keep-or-Revert safety"
          badge={
            <StatusPill tone={mbnAutoSel ? "good" : "neutral"} dot mono>
              AutoSel: {mbnAutoSel ? "ON" : "MANUAL"}
            </StatusPill>
          }
        >
          <div className="space-y-3 text-xs">
            {mbnProfiles.length > 0 ? (
              <label className="block space-y-1">
                <span className="text-muted">Detected Modem MBN Profiles ({mbnProfiles.length})</span>
                <select value={mbnName} onChange={(e) => setMbnName(e.target.value)} className="og-input font-mono">
                  <option value="">Select carrier MBN…</option>
                  {mbnProfiles.map((m) => (
                    <option key={`${m.index}-${m.name}`} value={m.name}>
                      {m.name}{m.activated ? " (Active)" : m.selected ? " (Selected)" : ""}
                    </option>
                  ))}
                </select>
              </label>
            ) : (
              <label className="block space-y-1">
                <span className="text-muted">MBN Profile Name</span>
                <input
                  value={mbnName}
                  onChange={(e) => setMbnName(e.target.value)}
                  placeholder="ROW_Commercial"
                  className="og-input font-mono"
                />
              </label>
            )}

            <div className="flex flex-wrap items-center justify-between gap-2">
              <button
                type="button"
                disabled={busy != null}
                onClick={() => void onApplyMbn("autosel")}
                className="og-btn og-btn-sm"
              >
                {busy === "mbn-autosel" ? "Updating…" : mbnAutoSel ? "Disable Auto-Select" : "Enable Auto-Select"}
              </button>
              <button
                type="button"
                disabled={busy != null || !mbnName.trim()}
                onClick={() => void onApplyMbn("select")}
                className="og-btn og-btn-primary og-btn-sm"
              >
                <Sliders className="h-3.5 w-3.5" aria-hidden />
                {busy === "mbn-select" ? "Starting Trial…" : "Apply MBN (Keep-or-Revert)"}
              </button>
            </div>
            <p className="text-muted">
              MBN changes trigger a guarded modem reload and automatically roll back unless confirmed from the Keep-or-Revert banner.
            </p>
          </div>
        </StudioCard>

        <StudioCard
          title="APN Profile & 5G SA Verification (QMI_WDS)"
          subtitle="Configure carrier APN, dual-stack IPv4v6 bearer & preferred RAT"
          badge={
            <StatusPill tone={ratPillTone} dot mono>
              {ratPillText}
            </StatusPill>
          }
        >
          <form onSubmit={onSaveApn} className="space-y-2.5 text-xs">
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              <label className="space-y-1">
                <span className="text-muted">APN Name</span>
                <input
                  value={apnName}
                  onChange={(e) => setApnName(e.target.value)}
                  placeholder="internet"
                  className="og-input font-mono"
                />
              </label>
              <label className="space-y-1">
                <span className="text-muted">PDP Type</span>
                <select value={pdpType} onChange={(e) => setPdpType(e.target.value)} className="og-input font-mono">
                  <option value="IPV4V6">IPv4v6 (Dual-Stack)</option>
                  <option value="IP">IPv4 Only</option>
                  <option value="IPV6">IPv6 Only</option>
                </select>
              </label>
            </div>
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              <label className="space-y-1">
                <span className="text-muted">Preferred RAT</span>
                <select value={netType} onChange={(e) => setNetType(e.target.value)} className="og-input font-mono">
                  <option value="LTE:NR5G">LTE + 5G (Recommended)</option>
                  <option value="NR5G">5G NR5G-SA Only</option>
                  <option value="AUTO">AUTO</option>
                  <option value="LTE">LTE Only</option>
                </select>
              </label>
              <label className="space-y-1">
                <span className="text-muted">Profile Label</span>
                <input value={profileLabel} onChange={(e) => setProfileLabel(e.target.value)} placeholder="Primary Carrier" className="og-input" />
              </label>
            </div>
            <label className="block space-y-1">
              <span className="text-muted">SIM ICCID (optional — leave blank for default profile)</span>
              <input value={profileIccid} onChange={(e) => setProfileIccid(e.target.value)} placeholder={secretsQ.data?.iccid || "10–20 digit ICCID or blank for all SIMs"} className="og-input font-mono" />
            </label>
            <div className="flex items-center justify-between gap-2 pt-1">
              <span className="inline-flex items-center gap-1.5 text-muted">
                <Radio className="h-3.5 w-3.5 text-accent" aria-hidden />
                {modem?.serving?.rat ? `Serving: ${modem.serving.rat}` : "Waiting for serving cell"}
              </span>
              <button
                type="submit"
                disabled={busy != null || !apnName.trim()}
                className="og-btn og-btn-primary og-btn-sm shrink-0"
              >
                {busy === "apn" ? "Saving…" : "Save APN Profile"}
              </button>
            </div>
          </form>
        </StudioCard>
      </div>
    </div>
  );
}
