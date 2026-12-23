import { useEffect, useRef, useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Network, Radio, Router, Shield, Sliders } from "lucide-react";
import { StatusPill, StudioCard } from "@/components/shell/OrbitalPrimitives";
import { QueryErrorBanner, Switch } from "@/components/ui";
import {
  applyCellularMode, getCellularMode, getCellularProfiles, getClatStatus,
  getDataplaneLan, getModemSecrets, getUlShaperStatus, saveClatConfig,
  saveDataplaneLan, saveUlShaperConfig, type ClatConfig, type LanNetworkConfig, type UlShaperConfig,
  getDataplaneStatus,
  saveDataplaneConfig,
} from "@/lib/api";
import { ingestRadioChange } from "@/stores/revert-store";
import { useToastStore } from "@/stores/toast-store";
import { useWsStore } from "@/stores/ws-store";
import {
  applyMbnTrial, canonicalPdp, PDP_OPTIONS, profileFields, RAT_OPTIONS, saveProfileFields, type CellularProfilesView,
} from "../dataplane/cellular-actions";
import { withStored } from "../dataplane/form";

type TopologyMode = "ippt" | "routed";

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
  const profQ = useQuery({ queryKey: ["cellular-profiles"], queryFn: () => getCellularProfiles<CellularProfilesView>(), retry: false });
  const modeQ = useQuery({ queryKey: ["cellular-mode"], queryFn: () => getCellularMode<ModeResp>(), retry: false });
  const dpQ = useQuery({ queryKey: ["dataplane-status"], queryFn: () => getDataplaneStatus<{ config?: { mode?: string } }>(), retry: false });
  const needsNative = dpQ.data?.config?.mode === "coexist";
  const secretsQ = useQuery({ queryKey: ["modem-secrets"], queryFn: () => getModemSecrets<{ iccid?: string }>(), retry: false });

  const [topology, setTopology] = useState<TopologyMode>("ippt");
  const [ipptMac, setIpptMac] = useState("auto");
  const [clatAuto, setClatAuto] = useState(true);
  const [phyShaper, setPhyShaper] = useState(false);

  const [mbnName, setMbnName] = useState("");
  const [mbnPicked, setMbnPicked] = useState(false);
  const [apnName, setApnName] = useState("");
  const [pdpType, setPdpType] = useState("IPV4V6");
  const [netType, setNetType] = useState("LTE:NR5G");
  const [profileLabel, setProfileLabel] = useState("Primary Carrier");
  const [profileIccid, setProfileIccid] = useState("");

  // Each part of the form is filled from the gateway once. A later refetch must not undo a choice.
  const seeded = useRef(new Set<string>());
  const seedOnce = (key: string, fill: () => void) => {
    if (seeded.current.has(key)) return;
    seeded.current.add(key);
    fill();
  };

  useEffect(() => {
    const ippt = lanQ.data?.config?.ippt;
    if (ippt) seedOnce("lan", () => { setTopology(ippt.enabled ? "ippt" : "routed"); setIpptMac(ippt.mac || "auto"); });
  }, [lanQ.data?.config]);

  useEffect(() => {
    const mode = clatQ.data?.config?.mode;
    if (mode) seedOnce("clat", () => setClatAuto(mode !== "off"));
  }, [clatQ.data?.config]);

  useEffect(() => {
    const mode = shaperQ.data?.config?.mode;
    if (mode) seedOnce("shaper", () => setPhyShaper(mode === "phy_coupled"));
  }, [shaperQ.data?.config]);

  useEffect(() => {
    if (!profQ.data) return;
    const first = profQ.data.profiles?.[0];
    if (first) {
      seedOnce("profile", () => {
        const f = profileFields(first);
        setApnName((cur) => cur || f.apn);
        setPdpType(canonicalPdp(first.pdp_type));
        if (f.name) setProfileLabel(f.name);
        setProfileIccid((cur) => cur || f.iccid);
        setMbnName((cur) => cur || f.mbnProfile);
      });
    } else {
      const liveApn = modem?.bearers?.[0]?.apn;
      if (liveApn) seedOnce("apn", () => setApnName((cur) => cur || liveApn));
      const liveIccid = secretsQ.data?.iccid?.trim();
      if (liveIccid) seedOnce("iccid", () => setProfileIccid((cur) => cur || liveIccid));
    }
    const active = profQ.data.mbnProfiles?.find((m) => m.activated || m.selected);
    if (active?.name) seedOnce("mbn", () => setMbnName((cur) => cur || active.name));
  }, [profQ.data, modem?.bearers, secretsQ.data?.iccid]);

  useEffect(() => {
    const mode = modeQ.data?.modePref;
    if (mode) seedOnce("mode", () => setNetType(mode));
  }, [modeQ.data?.modePref]);

  const mbnProfiles = profQ.data?.mbnProfiles ?? [];
  const mbnAutoSel = Boolean(profQ.data?.mbnAutoSel);
  const rat = modem?.serving?.rat || "";
  const isNrSa = rat.toUpperCase().includes("SA") && !rat.toUpperCase().includes("NSA");
  const isNrNsa = rat.toUpperCase().includes("NSA") || rat.toUpperCase().includes("ENDC");
  const ratPillTone = isNrSa ? "good" : isNrNsa ? "accent" : rat ? "neutral" : "warn";
  const ratPillText = isNrSa ? "5G standalone" : rat ? rat : "Waiting for the network";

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
        // The modem firmware cannot hand its own address over; the session has to be CellCore's.
        if (needsNative) await saveDataplaneConfig({ mode: "native" });
      } else {
        const baseClat = clatQ.data?.config ?? DEFAULT_CLAT;
        await saveClatConfig({ ...baseClat, mode: clatAuto ? "auto" : "off" });
        const baseShaper = shaperQ.data?.config ?? DEFAULT_SHAPER;
        await saveUlShaperConfig({ ...baseShaper, mode: phyShaper ? "phy_coupled" : "off" });
      }

      push(
        topology === "ippt" ? "IP passthrough applied" : "Routed gateway applied",
        "success"
      );
      void qc.invalidateQueries({ queryKey: ["dataplane-lan"] });
      void qc.invalidateQueries({ queryKey: ["dataplane-clat"] });
      void qc.invalidateQueries({ queryKey: ["dataplane-shaper"] });
      void qc.invalidateQueries({ queryKey: ["dataplane-status"] });
    } catch (e) {
      push("Network layout change failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  async function onApplyMbn(action: "select" | "autosel") {
    if (action === "select" && !mbnName.trim()) return;
    setBusy(`mbn-${action}`);
    try {
      const note = await applyMbnTrial(action === "select" ? { action, profileName: mbnName.trim() } : { action, enabled: !mbnAutoSel });
      push(note.title, note.tone ?? "success", note.detail);
      void qc.invalidateQueries({ queryKey: ["cellular-profiles"] });
    } catch (e) {
      push("Carrier profile change failed", "error", e instanceof Error ? e.message : String(e));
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
      // Everything the stored profile holds goes back with it: the daemon replaces the whole record.
      const warnings = await saveProfileFields(
        { ...profileFields(existing), name: profileLabel.trim() || apnName.trim(), iccid: profileIccid.trim(), apn: apnName.trim(), pdpType, networkType: netType, ...(!existing || mbnPicked ? { mbnProfile: mbnName.trim() } : {}) },
        existing
      );
      if (warnings.length) push("Profile saved with notes", "info", warnings.join(" "));
      let applyErr: string | null = null;
      let trialStarted = false;
      try {
        const res = await applyCellularMode({
          apn: apnName.trim(),
          pdpType,
          ...(netType ? { modePref: netType } : {}),
          commitConfirm: true,
        });
        ingestRadioChange(res);
        trialStarted = Boolean(res.pendingRevert);
      } catch (e) {
        applyErr = e instanceof Error ? e.message : String(e);
      }
      if (applyErr) {
        push(
          "APN profile saved, but live radio apply failed",
          "error",
          `${apnName.trim()} (${pdpType}) stored on disk; modem apply error: ${applyErr}`
        );
      } else {
        push(
          trialStarted ? "APN saved, network type on trial" : "Carrier APN profile saved",
          "success",
          trialStarted
            ? `${apnName.trim()} (${pdpType}) is in use and stays. Keep or revert the network type from the banner.`
            : `${apnName.trim()} (${pdpType})`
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
        title="Network layout"
        subtitle="How this gateway passes the cellular connection to your network"
        badge={
          <StatusPill tone="accent" dot mono>
            {topology === "ippt" ? "IP passthrough" : "Routed gateway"}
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
                <span className="text-sm font-semibold text-ink">IP passthrough</span>
              </div>
              {topology === "ippt" && (
                <span className="inline-flex h-5 w-5 items-center justify-center rounded-full bg-accent text-on-accent">
                  <Check className="h-3.5 w-3.5" aria-hidden />
                </span>
              )}
            </div>
            <p className="mt-1.5 text-xs text-muted">
              Hands the cellular WAN IP directly to any upstream router (UniFi, pfSense, OPNsense, MikroTik, or enterprise firewall). Needs a carrier that gives an IPv4 address; with an IPv6-only carrier choose Routed gateway.
            </p>
            <div className="mt-2.5 flex flex-wrap gap-1.5">
              <StatusPill tone="accent" mono>Learns your router</StatusPill>
              <StatusPill tone="neutral" mono>No double NAT</StatusPill>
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
                <span className="text-sm font-semibold text-ink">Routed gateway</span>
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
              <StatusPill tone="accent" mono>NAT firewall</StatusPill>
              <StatusPill tone="neutral" mono>DHCP server</StatusPill>
              <StatusPill tone="neutral" mono>Upload queue</StatusPill>
              <StatusPill tone="neutral" mono>IPv6-only carriers</StatusPill>
            </div>
          </button>
        </div>

        <div className="mt-3 flex flex-col gap-3 rounded-xl border border-rule bg-raised/60 p-3 text-xs sm:flex-row sm:items-center sm:justify-between">
          {topology === "ippt" ? (
            <div className="grid flex-1 grid-cols-1 gap-3 sm:grid-cols-2">
              <label className="space-y-1">
                <span className="text-muted">
                  Router MAC address {lanQ.data?.ipptStatus?.learnedMac ? `(learned: ${lanQ.data.ipptStatus.learnedMac})` : ""}
                </span>
                <input
                  value={ipptMac}
                  onChange={(e) => setIpptMac(e.target.value)}
                  placeholder="auto or aa:bb:cc:dd:ee:ff"
                  className="og-input font-mono"
                />
              </label>
              {needsNative && (
                <p className="self-center text-warn-ink">
                  The modem firmware runs the data session now. Passthrough needs CellCore to run it, so applying switches that over and reconnects.
                </p>
              )}
            </div>
          ) : (
            <div className="grid flex-1 grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1">
                <div className="font-semibold text-ink">LAN and DHCP</div>
                <p className="font-mono text-[11px] text-muted">
                  {(lanQ.data?.config.lanIp ?? DEFAULT_LAN.lanIp)}/{lanQ.data?.config.lanPrefix ?? 24} · Pool{" "}
                  {lanQ.data?.config.dhcp.startIp ?? DEFAULT_LAN.dhcp.startIp}–{lanQ.data?.config.dhcp.endIp ?? DEFAULT_LAN.dhcp.endIp}
                </p>
              </div>
              <div className="space-y-2">
                <Switch
                  checked={clatAuto}
                  onChange={setClatAuto}
                  label="Translate IPv4 when needed"
                  description="Carries IPv4 when the carrier gives only IPv6"
                />
                <Switch
                  checked={phyShaper}
                  onChange={setPhyShaper}
                  label="Upload queue follows the radio"
                  description="Keeps calls and games responsive during uploads"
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
            {busy === "topology" ? "Applying…" : "Apply layout"}
          </button>
        </div>
      </StudioCard>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <StudioCard
          title="Carrier profile (MBN)"
          subtitle="Voice, band combinations and attach rules for your carrier"
          badge={
            <StatusPill tone={mbnAutoSel ? "good" : "neutral"} dot mono>
              {!profQ.data ? "—" : mbnAutoSel ? "Chosen by SIM" : "Chosen by hand"}
            </StatusPill>
          }
        >
          <div className="space-y-3 text-xs">
            {mbnProfiles.length > 0 ? (
              <label className="block space-y-1">
                <span className="text-muted">Profiles in the modem ({mbnProfiles.length})</span>
                <select value={mbnName} onChange={(e) => { setMbnName(e.target.value); setMbnPicked(true); }} className="og-input font-mono">
                  <option value="">Choose a profile</option>
                  {mbnProfiles.map((m) => (
                    <option key={`${m.index}-${m.name}`} value={m.name}>
                      {m.name}{m.activated ? " (in use)" : m.selected ? " (selected)" : ""}
                    </option>
                  ))}
                </select>
              </label>
            ) : (
              <label className="block space-y-1">
                <span className="text-muted">Carrier profile name</span>
                <input
                  value={mbnName}
                  onChange={(e) => { setMbnName(e.target.value); setMbnPicked(true); }}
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
                {busy === "mbn-autosel" ? "Updating…" : mbnAutoSel ? "Turn off automatic" : "Turn on automatic"}
              </button>
              <button
                type="button"
                disabled={busy != null || !mbnName.trim()}
                onClick={() => void onApplyMbn("select")}
                className="og-btn og-btn-primary og-btn-sm"
              >
                <Sliders className="h-3.5 w-3.5" aria-hidden />
                {busy === "mbn-select" ? "Starting…" : "Use this profile"}
              </button>
            </div>
            <p className="text-muted">
              A change restarts the modem and is reverted unless you keep it from the banner.
            </p>
          </div>
        </StudioCard>

        <StudioCard
          title="APN"
          subtitle="The access point your carrier gave you"
          badge={
            <StatusPill tone={ratPillTone} dot mono>
              {ratPillText}
            </StatusPill>
          }
        >
          <form onSubmit={onSaveApn} className="space-y-2.5 text-xs">
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              <label className="space-y-1">
                <span className="text-muted">APN</span>
                <input
                  value={apnName}
                  onChange={(e) => setApnName(e.target.value)}
                  placeholder="internet"
                  className="og-input font-mono"
                />
              </label>
              <label className="space-y-1">
                <span className="text-muted">IP type</span>
                <select value={pdpType} onChange={(e) => setPdpType(e.target.value)} className="og-input font-mono">
                  {PDP_OPTIONS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
                </select>
              </label>
            </div>
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              <label className="space-y-1">
                <span className="text-muted">Network type</span>
                <select value={netType} onChange={(e) => setNetType(e.target.value)} className="og-input font-mono">
                  {withStored(RAT_OPTIONS, netType).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
                </select>
              </label>
              <label className="space-y-1">
                <span className="text-muted">Profile name</span>
                <input value={profileLabel} onChange={(e) => setProfileLabel(e.target.value)} placeholder="Primary Carrier" className="og-input" />
              </label>
            </div>
            <label className="block space-y-1">
              <span className="text-muted">SIM ICCID (optional, empty for any SIM)</span>
              <input value={profileIccid} onChange={(e) => setProfileIccid(e.target.value)} placeholder={secretsQ.data?.iccid || "10 to 20 digits"} className="og-input font-mono" />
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
                {busy === "apn" ? "Saving…" : "Save APN"}
              </button>
            </div>
          </form>
        </StudioCard>
      </div>
    </div>
  );
}
