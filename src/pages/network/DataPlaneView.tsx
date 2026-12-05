import React, { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch } from "../../lib/api";
import { disruptiveFetch, isCancelled } from "../../lib/disruptive";
import { resetAll, useDraft } from "../../lib/draft";
import { fmtSigned } from "../../lib/format.ts";
import { formatBinaryBytes } from "../../lib/utils";
import { Button, Callout, Card, CardHeader, Cols, DataTable, EmptyState, Field, Input, KV, KVGrid, LoadError, Select, Skeleton, StateWord, Switch, Tag, type Column } from "../../components/ui";
import { FailoverWarning } from "../../components/obs";
import { useObsStore } from "../../stores/obs-store";
import { useToastStore } from "../../stores/toast-store";
import { useWsStore } from "../../stores/ws-store";
import { errText, useGuarded } from "../admin/shared";
import { Actions, ApplyNote, ChoiceList } from "./shared";
import { Verdict } from "./VpnParts";

const KEY_STATUS = ["dataplane", "status"];
const KEY_PROFILES = ["dataplane", "profiles"];

interface QrtrServiceEndpoint {
  service: number;
  name: string;
  version: number;
  instance: number;
  node: number;
  port: number;
}

interface NetlinkLink {
  ifindex: number;
  name: string;
  up: boolean;
  lowerUp: boolean;
  mtu: number;
  kind: string | null;
  rmnetMuxId: number | null;
  masterIndex: number | null;
}

interface NetlinkAddr {
  ifindex: number;
  family: number;
  address: string;
  prefixLen: number;
  scope: number;
}

interface WdsFamilySnapshot {
  state: string;
  handle: number | null;
  pktStatus: { status: string; reconfigRequired: boolean; ipFamily: number | null } | null;
  runtime: {
    ipv4Addr: string | null;
    ipv4Gateway: string | null;
    ipv4Dns1: string | null;
    ipv6Addr: string | null;
    ipv6PrefixLen: number | null;
    mtu: number | null;
  } | null;
  lastError: string | null;
}

interface DataplaneStatusResp {
  status: string;
  config: {
    mode: "coexist" | "native";
    iface: string;
    muxId: number;
    epType: number;
    epIfaceId: number;
    profileIndex: number;
    ipFamily: "ipv4" | "ipv6" | "ipv4v6";
    routeTable: number;
    ippt: boolean;
    ipptMac: string | null;
    ipptDevType: string;
    ipptSkipNat: boolean;
    ipptVlan: number;
    manageDns: boolean;
    ipv6PrefixSharing: boolean;
    preserveIpaOffload: boolean;
    kernelTuning: "default" | "high-throughput";
    sfeFastpath?: boolean;
  };
  snapshot: {
    updatedAt: number;
    mode: "coexist" | "native";
    supervisorState: string;
    sfeLoaded?: boolean;
    qrtr: {
      available: boolean;
      localNode: number | null;
      modemNode: number;
      ssrCount: number;
      lastSsrEpoch: number | null;
      services: QrtrServiceEndpoint[];
      error: string | null;
    };
    deviceRev: string | null;
    operatingMode: string | null;
    uim: {
      numSlots: number;
      slots: Array<{ slot: number; cardState: string; pin1State: string; appType: string; appState: string }>;
    } | null;
    nasSys: {
      registered: boolean;
      rat: string;
      endcAvailable: boolean | null;
      ltePsAttached: boolean;
      nr5gPsAttached: boolean;
    } | null;
    nasSignal: {
      lteRsrpDbm: number | null;
      nr5gRsrpDbm: number | null;
      nr5gRsrqDb: number | null;
      nr5gSnrDb: number | null;
    } | null;
    wdaFormat: {
      linkProtocol: number | null;
      ulAggProtocol: number | null;
      dlAggProtocol: number | null;
      dlMaxDatagrams: number | null;
      dlMaxSize: number | null;
      flowControl?: number | null;
    } | null;
    wdsV4: WdsFamilySnapshot;
    wdsV6: WdsFamilySnapshot;
    links: NetlinkLink[];
    addrs: NetlinkAddr[];
    kernel: {
      tcpCongestionControl: string;
      tcpAvailableCongestionControl: string[];
      defaultQdisc: string;
      rmemMax: number | null;
      wmemMax: number | null;
      tcpRmem: string;
      tcpWmem: string;
      netdevMaxBacklog: number | null;
      netdevBudget: number | null;
      tcpSlowStartAfterIdle: number | null;
      tcpMtuProbing: number | null;
      rpsSockFlowEntries: number | null;
      tcpFastopen: number | null;
      conntrackMax: number | null;
      conntrackCount: number | null;
      cpuGovernor: string | null;
      cpuCurFreqMhz: number | null;
      cpuMaxFreqMhz: number | null;
      rpsMaps: Record<string, string>;
      xpsMaps: Record<string, string>;
      ipaDevPresent: boolean;
      ipacmRunning: boolean;
      qcmapRunning: boolean;
      netmgrdRunning: boolean;
      ipaOffload: {
        hwType: string | null;
        clkRateMhz: number | null;
        clockScalingEnabled: boolean | null;
        nominalMbps: number | null;
        turboMbps: number | null;
        napiChainEnabled: boolean | null;
        ethOffloadDriver: string | null;
        ethHwpRxPackets: number | null;
        ethExpRxPackets: number | null;
        ethHwpTxPackets: number | null;
        ethExpTxPackets: number | null;
        ethHardwareOffloadPct: number | null;
      };
      activeTuning: "default" | "high-throughput";
      tuningWarnings: string[];
    };
    appliedDns: string[];
    activeIpptMac: string | null;
    ipaIpptActive: boolean;
    ipaV6SharingPrefix: string | null;
    ipaCliPresent: boolean;
    indicationsReceived: number;
    reconnectAttempts: number;
    netlinkUpdates: number;
    lastIndication: string | null;
    warnings: string[];
  };
}

interface ProfilesResp {
  status: string;
  source: string | null;
  profiles: Array<{
    index: number;
    name: string;
    pdpType: string | null;
    apn: string;
    username: string;
    auth: string | null;
    hasPassword: boolean;
    cid: number | null;
  }>;
}

function linkProtLabel(p: number | null | undefined): string {
  if (p === 2) return "Raw-IP";
  if (p === 1) return "802.3";
  return p != null ? `proto(${p})` : "—";
}

function aggLabel(p: number | null | undefined): string {
  if (p === 9) return "QMAPv5";
  if (p === 8) return "QMAPv4";
  if (p === 5) return "QMAPv1";
  if (p === 0) return "None";
  return p != null ? `agg(${p})` : "—";
}

function verdict(s: DataplaneStatusResp["snapshot"]) {
  if (!s.qrtr.available) {
    return {
      title: "Modem bus unavailable",
      body: s.qrtr.error ?? "The kernel's link to the modem processor (QRTR) is not available here, so this view has nothing to read.",
      tone: "warn" as const,
    };
  }
  if (s.mode === "native") {
    const ok = s.supervisorState === "native-connected";
    return {
      title: ok ? "Native, connected" : s.supervisorState,
      body: "The gateway service runs the cellular data session itself. Hardware forwarding stays on.",
      tone: ok ? ("good" as const) : ("warn" as const),
    };
  }
  return {
    title: "Observing",
    body: "The modem's own software runs the data session. The gateway service watches the modem and the network interfaces alongside it and changes nothing.",
    tone: "good" as const,
  };
}

function splitBitrate(bps: number | null | undefined): { value: number; decimals: number; unit: string } {
  const v = bps != null && Number.isFinite(bps) && bps > 0 ? bps : 0;
  if (v >= 1_000_000_000) return { value: v / 1_000_000_000, decimals: 2, unit: "Gbps" };
  if (v >= 100_000_000) return { value: v / 1_000_000, decimals: 0, unit: "Mbps" };
  if (v >= 1_000_000) return { value: v / 1_000_000, decimals: 1, unit: "Mbps" };
  if (v >= 1_000) return { value: v / 1_000, decimals: 0, unit: "kbps" };
  return { value: Math.round(v), decimals: 0, unit: "bps" };
}

type Snapshot = DataplaneStatusResp["snapshot"];
const DASH = "—";

function Rate({ bps }: { bps: number | null | undefined }) {
  const r = splitBitrate(bps);
  return (
    <>
      {r.value.toFixed(r.decimals)} <span className="qm-unit">{r.unit}</span>
    </>
  );
}

/** One stage of the path: its name, a state, a headline and a few facts. */
function Stage({ name, state, headline, children }: { name: string; state: React.ReactNode; headline: React.ReactNode; children: React.ReactNode }) {
  return (
    <div className="min-w-0 border-rule py-4 first:pt-0 last:pb-0 max-lg:border-b max-lg:last:border-b-0 lg:border-l lg:py-0 lg:pl-6 lg:first:border-l-0 lg:first:pl-0">
      <div className="flex items-center justify-between gap-2">
        <h3 className="qm-eyebrow">{name}</h3>
        {state}
      </div>
      <div className="mt-2 truncate text-md font-semibold text-ink">{headline}</div>
      <KVGrid flush className="mt-2">
        {children}
      </KVGrid>
    </div>
  );
}

/**
 * The path a packet takes, as three stages left to right: cellular link, modem, LAN. Only the
 * two rate figures change at 1 Hz; nothing is animated.
 */
const PathSection = React.memo(function PathSection({ config, snapshot: s }: { config: DataplaneStatusResp["config"]; snapshot: Snapshot }) {
  const traffic = useWsStore((st) => st.traffic);
  const modem = useWsStore((st) => st.modem);
  const internals = useWsStore((st) => st.internals);
  const failoverActive = useObsStore((st) => Boolean(st.failover?.active));

  const managedLink = s.links.find((l) => l.name === config.iface) ?? s.links.find((l) => /^rmnet_data\d+$/.test(l.name) && l.up) ?? null;
  const managedAddrs = managedLink ? s.addrs.filter((a) => a.ifindex === managedLink.ifindex) : [];
  const hasLinkV4 = managedAddrs.some((a) => a.family === 2 && a.scope < 254);
  const hasLinkV6 = managedAddrs.some((a) => a.family === 10 && a.scope === 0);

  const wdsV4Connected = s.wdsV4.state.toLowerCase() === "connected" || s.wdsV4.pktStatus?.status?.toLowerCase() === "connected";
  const wdsV6Connected = s.wdsV6.state.toLowerCase() === "connected" || s.wdsV6.pktStatus?.status?.toLowerCase() === "connected";
  const v4Usable = wdsV4Connected || Boolean(s.wdsV4.runtime?.ipv4Addr) || hasLinkV4 || Boolean(modem?.bearers.some((b) => Boolean(b.ipv4)));
  const v6Usable = wdsV6Connected || Boolean(s.wdsV6.runtime?.ipv6Addr) || hasLinkV6 || Boolean(modem?.bearers.some((b) => Boolean(b.ipv6)));

  const linkDown =
    !s.qrtr.available ||
    (s.nasSys != null && !s.nasSys.registered) ||
    (managedLink != null && !managedLink.up) ||
    (!v4Usable && !v6Usable && config.mode === "native" && s.supervisorState !== "native-connected");

  const rat = modem?.serving?.rat || s.nasSys?.rat || "Cellular";
  const band = modem?.serving?.band || (s.nasSys?.nr5gPsAttached ? "NR5G" : "");
  const caCount = modem?.carriers?.length ?? 0;
  const rsrp = modem?.serving?.rsrp ?? s.nasSignal?.nr5gRsrpDbm ?? s.nasSignal?.lteRsrpDbm ?? null;
  const sinr = modem?.serving?.sinr ?? s.nasSignal?.nr5gSnrDb ?? null;

  const ifaceLabel = config.iface || traffic.primaryIface || "rmnet_data0";
  const ipaActive = s.kernel.ipaDevPresent && s.kernel.ipacmRunning;
  const ipaPct = s.kernel.ipaOffload.ethHardwareOffloadPct;

  const lanIface = traffic.lanIface || "eth0";
  const lanDown = traffic.lanState?.toLowerCase() === "down";
  // "2500Mb/s" from the driver reads as "2.5 Gb/s", the same way the LAN view and the shell show it.
  const ethRaw = internals?.ethSpeed?.trim() || "";
  const ethMbps = Number(ethRaw.replace(/[^0-9.]/g, ""));
  const ethSpeed = !ethRaw ? "" : Number.isFinite(ethMbps) && ethMbps >= 1000 ? `${Math.round(ethMbps / 100) / 10} Gb/s` : Number.isFinite(ethMbps) && ethMbps > 0 ? `${ethMbps} Mb/s` : ethRaw;
  const cfRunning = Boolean(internals?.cloudflaredRunning);
  const cfHa = internals?.cloudflaredHaConnections ?? null;

  return (
    <Card>
      <CardHeader
        title="Path"
        subtitle="From the tower to your devices, left to right."
        meta={<StateWord tone={linkDown ? "bad" : failoverActive ? "warn" : "good"}>{linkDown ? "Link down" : failoverActive ? "Carrying failover traffic" : "Passing traffic"}</StateWord>}
      />
      <div className="grid lg:grid-cols-3 lg:gap-6">
        <Stage name="Cellular link" state={<StateWord tone={linkDown ? "bad" : "good"}>{linkDown ? "Down" : "Up"}</StateWord>} headline={[rat, band, caCount > 1 ? `${caCount} carriers` : ""].filter(Boolean).join(" · ")}>
          <KV label="Signal strength (RSRP)">{rsrp != null ? `${fmtSigned(rsrp)} dBm` : DASH}</KV>
          <KV label="Noise margin (SINR)">{sinr != null ? `${fmtSigned(sinr)} dB` : DASH}</KV>
        </Stage>
        <Stage name="Modem" state={<StateWord tone={v4Usable || v6Usable ? "good" : "muted"}>{v4Usable && v6Usable ? "IPv4 and IPv6" : v4Usable ? "IPv4 only" : v6Usable ? "IPv6 only" : "No address"}</StateWord>} headline={config.mode === "native" ? "Run by the gateway service" : "Run by the modem software"}>
          <KV label="Interface">{ifaceLabel}</KV>
          <KV label="Hardware forwarding" text>
            <StateWord tone={ipaActive ? "good" : "warn"}>{ipaActive ? (ipaPct != null ? `On · ${ipaPct}% of packets` : "On") : "Off"}</StateWord>
          </KV>
        </Stage>
        <Stage name="LAN" state={<StateWord tone={lanDown ? "bad" : "good"}>{lanDown ? "Down" : "Up"}</StateWord>} headline={[lanIface, ethSpeed].filter(Boolean).join(" · ")}>
          <KV label="Download now">
            <Rate bps={traffic.rxBps} />
          </KV>
          <KV label="Upload now">
            <Rate bps={traffic.txBps} />
          </KV>
          {(cfRunning || s.ipaIpptActive) && (
            <KV label="Also carrying" text>
              {[cfRunning ? `Cloudflare tunnel${cfHa != null ? `, ${cfHa} links` : ""}` : "", s.ipaIpptActive ? "IP passthrough" : ""].filter(Boolean).join(" · ")}
            </KV>
          )}
        </Stage>
      </div>
    </Card>
  );
});

const LINK_COLUMNS = (addrs: NetlinkAddr[]): Array<Column<NetlinkLink>> => [
  {
    id: "name",
    header: "Interface",
    cell: (l) => (
      <span className="inline-flex items-center gap-2">
        <span className="qm-fig qm-fig-cell font-semibold">{l.name}</span>
        {l.kind && <Tag>{l.kind}</Tag>}
      </span>
    ),
  },
  { id: "state", header: "State", cell: (l) => <StateWord tone={l.up ? "good" : "muted"} hollow={!l.up}>{l.up ? (l.lowerUp ? "Up" : "Up, no carrier") : "Down"}</StateWord> },
  { id: "mux", header: "Mux", num: true, align: "right", priority: 2, cell: (l) => l.rmnetMuxId ?? DASH },
  { id: "mtu", header: "MTU", num: true, align: "right", priority: 2, cell: (l) => l.mtu },
  {
    id: "addr",
    header: "Addresses",
    num: true,
    wrap: true,
    priority: 2,
    cell: (l) => {
      const list = addrs.filter((a) => a.ifindex === l.ifindex && a.scope < 254);
      return list.length ? list.map((a) => `${a.address}/${a.prefixLen}`).join(", ") : DASH;
    },
  },
];

type Profile = ProfilesResp["profiles"][number];
const PROFILE_COLUMNS: Array<Column<Profile>> = [
  { id: "index", header: "#", num: true, width: "40px", cell: (p) => p.index },
  { id: "apn", header: "APN", cell: (p) => <span className="font-[550]">{p.apn || "(empty)"}</span> },
  { id: "name", header: "Name", priority: 2, cell: (p) => (p.name && p.name !== p.apn ? p.name : DASH) },
  { id: "pdp", header: "Type", align: "right", cell: (p) => (p.pdpType ? <Tag>{p.pdpType}</Tag> : DASH) },
  { id: "auth", header: "Sign-in", align: "right", priority: 2, cell: (p) => p.auth ?? "None" },
];

const MODE_OPTIONS = [
  {
    id: "coexist",
    title: "Observe (coexist)",
    body: "The safe default. The modem's own software keeps running the connection while the gateway service watches the modem and the interfaces.",
  },
  {
    id: "native",
    title: "Native",
    body: "The gateway service stops the modem's connection software and brings up the IPv4 and IPv6 data session itself. Hardware forwarding stays on.",
  },
] as const;

function OnOff({ on, yes = "Running", no = "Stopped", warnWhenOff = false }: { on: boolean; yes?: string; no?: string; warnWhenOff?: boolean }) {
  return (
    <StateWord tone={on ? "good" : warnWhenOff ? "warn" : "muted"} hollow={!on && !warnWhenOff}>
      {on ? yes : no}
    </StateWord>
  );
}

export function DataPlaneView() {
  const toast = useToastStore((s) => s.push);
  const qc = useQueryClient();
  const guard = useGuarded();
  const [busy, setBusy] = useState<string | null>(null);
  const [showVendorSvcs, setShowVendorSvcs] = useState(false);

  const q = useQuery({
    queryKey: KEY_STATUS,
    queryFn: () => apiFetch<DataplaneStatusResp>("/api/v1/dataplane/status"),
    refetchInterval: 15000,
  });

  const cfg = q.data?.config;
  const [ifaceDraft, setIfaceDraft, ifaceD] = useDraft(cfg?.iface ?? null, "rmnet_data0");
  const [manageDnsDraft, setManageDnsDraft, manageDnsD] = useDraft(cfg?.manageDns ?? null, true);
  const [v6ShareDraft, setV6ShareDraft, v6ShareD] = useDraft(cfg?.ipv6PrefixSharing ?? null, true);
  const [ipptDraft, setIpptDraft, ipptD] = useDraft(cfg?.ippt ?? null, false);
  const [ipptMacDraft, setIpptMacDraft, ipptMacD] = useDraft(cfg ? cfg.ipptMac ?? "" : null, "");
  const [ipptDevDraft, setIpptDevDraft, ipptDevD] = useDraft(cfg?.ipptDevType || null, "eth0");
  const [ipptSkipNatDraft, setIpptSkipNatDraft, ipptSkipNatD] = useDraft(cfg?.ipptSkipNat ?? null, true);

  const pq = useQuery({
    queryKey: KEY_PROFILES,
    queryFn: () => apiFetch<ProfilesResp>("/api/v1/dataplane/profiles"),
    refetchInterval: 30000,
  });

  const refresh = async () => {
    await Promise.all([qc.invalidateQueries({ queryKey: KEY_STATUS }), qc.invalidateQueries({ queryKey: KEY_PROFILES })]);
  };

  async function saveBearerSettings() {
    setBusy("bearer");
    try {
      await apiFetch("/api/v1/dataplane/config", {
        method: "POST",
        body: JSON.stringify({
          iface: ifaceDraft,
          manageDns: manageDnsDraft,
          ipv6PrefixSharing: v6ShareDraft,
          ippt: ipptDraft,
          ipptMac: ipptMacDraft.trim(),
          ipptDevType: ipptDevDraft,
          ipptSkipNat: ipptSkipNatDraft,
        }),
      });
      resetAll(ifaceD, manageDnsD, v6ShareD, ipptD, ipptMacD, ipptDevD, ipptSkipNatD);
      toast("Bearer & IPPT settings saved", "success");
      await refresh();
    } catch (e) {
      if (!isCancelled(e)) toast("Could not save bearer settings", "error", errText(e));
    } finally {
      setBusy(null);
    }
  }

  async function triggerReconnect() {
    setBusy("reconnect");
    try {
      const isNative = q.data?.config.mode === "native";
      if (isNative) {
        await disruptiveFetch("data plane reconnect", "/api/v1/dataplane/reconnect", { method: "POST", body: "{}" });
      } else {
        await apiFetch("/api/v1/dataplane/reconnect", { method: "POST", body: "{}" });
      }
      toast(isNative ? "Data plane reconnect triggered" : "Data plane probe triggered", "success");
      await refresh();
    } catch (e) {
      if (!isCancelled(e)) toast("Probe failed", "error", errText(e));
    } finally {
      setBusy(null);
    }
  }

  function applyMode(nextMode: "coexist" | "native") {
    if (!q.data || nextMode === q.data.config.mode) return;
    const isNative = nextMode === "native";
    guard.run({
      title: isNative ? "Switch to native mode?" : "Return to observe mode?",
      body: isNative ? (
        <div className="space-y-2 text-sm text-ink-2">
          <FailoverWarning action="Switching to Native mode" />
          <p>The gateway service stops the modem's connection software (QCMAP and netmgrd) and runs the IPv4 and IPv6 data session itself.</p>
          <p>Hardware forwarding (Qualcomm IPA) stays on.</p>
        </div>
      ) : (
        <div className="space-y-2 text-sm text-ink-2">
          <FailoverWarning action="Switching back to Coexist mode" />
          <p>Hands the connection back to the modem's own software (QCMAP and netmgrd). The gateway service goes back to watching only.</p>
        </div>
      ),
      tone: isNative ? "danger" : "primary",
      confirmLabel: isNative ? "Switch to native" : "Switch to observe",
      action: (confirm) =>
        disruptiveFetch(
          "data plane mode switch",
          "/api/v1/dataplane/config",
          {
            method: "POST",
            body: JSON.stringify(confirm ? { mode: nextMode, confirm } : { mode: nextMode }),
          },
          { confirmed: true }
        ),
      onDone: () => void refresh(),
      success: `Data plane mode: ${nextMode}`,
    });
  }

  function applyTuning(nextProfile: "default" | "high-throughput") {
    if (!q.data || nextProfile === q.data.config.kernelTuning) return;
    const ht = nextProfile === "high-throughput";
    guard.run({
      title: ht ? "Apply the high-throughput profile?" : "Restore the default kernel settings?",
      body: ht ? (
        <div className="space-y-2 text-sm text-ink-2">
          <p>Larger socket buffers (16 MiB), the fq_codel queue, TCP Fast Open, a bigger connection table, packet steering across the CPU cores and the performance CPU governor.</p>
          <p>The current values are saved first, so Restore defaults puts them back.</p>
        </div>
      ) : (
        <p className="text-sm text-ink-2">Puts back the kernel settings that were saved before the profile was applied.</p>
      ),
      tone: "primary",
      confirmLabel: "Apply",
      action: () =>
        apiFetch("/api/v1/dataplane/config", {
          method: "POST",
          body: JSON.stringify({ kernelTuning: nextProfile }),
        }),
      onDone: () => void refresh(),
      success: ht ? "High-throughput profile applied" : "Default kernel settings restored",
    });
  }

  async function toggleSfeFastpath(next: boolean) {
    setBusy("sfe");
    try {
      await disruptiveFetch("SFE fastpath toggle", "/api/v1/dataplane/config", {
        method: "POST",
        body: JSON.stringify({ sfeFastpath: next }),
      });
      toast(next ? "Qualcomm SFE fastpath enabled" : "Qualcomm SFE fastpath disabled", "success");
      await refresh();
    } catch (e) {
      if (!isCancelled(e)) toast("SFE fastpath update failed", "error", errText(e));
    } finally {
      setBusy(null);
    }
  }

  if (q.error && !q.data) return <LoadError className="mt-6" title="Couldn't load the data path" error={q.error} onRetry={() => void q.refetch()} />;
  if (!q.data)
    return (
      <div className="space-y-4 py-6" aria-busy="true">
        <Skeleton className="h-4 w-24" />
        <Skeleton className="h-28 w-full" />
        <Skeleton className="h-40 w-full" />
      </div>
    );

  const { config, snapshot: s } = q.data;
  const v = verdict(s);
  const k = s.kernel;
  const modemSvcs = s.qrtr.services.filter((x) => x.node === s.qrtr.modemNode);
  const knownSvcs = modemSvcs.filter((x) => x.name !== "UNKNOWN");
  const vendorSvcs = modemSvcs.filter((x) => x.name === "UNKNOWN");
  const rmnetByName = new Map(s.links.filter((l) => /^rmnet_data\d+$/.test(l.name)).map((l) => [l.name, l]));
  const ifaceOptions = Array.from(new Set([...rmnetByName.keys(), config.iface || "rmnet_data0", "rmnet_data0"])).sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
  const bearerDirty = ifaceD.dirty || manageDnsD.dirty || v6ShareD.dirty || ipptD.dirty || ipptMacD.dirty || ipptDevD.dirty || ipptSkipNatD.dirty;
  const htOn = k.activeTuning === "high-throughput";

  return (
    <div>
      <PathSection config={config} snapshot={s} />

      <Cols>
        <section>
          <CardHeader
            title="Control"
            action={
              <Button size="sm" variant="secondary" loading={busy === "reconnect"} disabled={busy !== null} onClick={() => void triggerReconnect()}>
                {config.mode === "native" ? "Reconnect" : "Read again"}
              </Button>
            }
          />
          <Verdict tone={v.tone} title={v.title}>
            {v.body}
          </Verdict>
          {s.warnings.map((w) => (
            <Callout key={w} tone="warn" className="mt-3">
              {w}
            </Callout>
          ))}
          <KVGrid className="mt-4">
            <KV label="Link to the modem processor" text>
              <OnOff on={s.qrtr.available} yes="Connected" no="Unavailable" warnWhenOff />
            </KV>
            <KV label="Modem services found">{modemSvcs.length}</KV>
            <KV label="Modem restarts seen">{s.qrtr.ssrCount}</KV>
            <KV label="Registration" text>
              {s.nasSys ? (s.nasSys.registered ? `${s.nasSys.rat}, attached` : `Not attached (${s.nasSys.rat})`) : DASH}
            </KV>
            <KV label="Packet format">{s.wdaFormat ? `${linkProtLabel(s.wdaFormat.linkProtocol)} · ${aggLabel(s.wdaFormat.dlAggProtocol)}` : DASH}</KV>
            <KV label="Modem firmware">{s.deviceRev ?? DASH}</KV>
            <KV label="Modem state" text>
              {s.operatingMode ?? DASH}
            </KV>
            <KV label="Updates received">
              {s.indicationsReceived.toLocaleString()} modem · {s.netlinkUpdates.toLocaleString()} kernel
            </KV>
          </KVGrid>
          {modemSvcs.length > 0 && (
            <div className="mt-3 flex flex-wrap items-center gap-1.5">
              {knownSvcs.map((svc) => (
                <Tag key={`${svc.service}-${svc.port}`}>{svc.name}</Tag>
              ))}
              {showVendorSvcs && vendorSvcs.map((svc) => <Tag key={`${svc.service}-${svc.port}`}>0x{svc.service.toString(16)}</Tag>)}
              {vendorSvcs.length > 0 && (
                <button type="button" aria-expanded={showVendorSvcs} onClick={() => setShowVendorSvcs((x) => !x)} className="qm-link qm-hit text-xs">
                  {showVendorSvcs ? "Hide vendor services" : `Show ${vendorSvcs.length} vendor services`}
                </button>
              )}
            </div>
          )}
        </section>

        <section>
          <CardHeader title="Hardware forwarding" subtitle="The modem chip moves packets itself (Qualcomm IPA), without the CPU touching each one." />
          <KVGrid flush>
            <KV label="Forwarding device" text>
              <OnOff on={k.ipaDevPresent} yes="Present" no="Missing" warnWhenOff />
            </KV>
            <KV label="Forwarding manager (ipacm)" text>
              <OnOff on={k.ipacmRunning} warnWhenOff />
            </KV>
            <KV label="Modem connection software" text>
              <OnOff on={k.qcmapRunning || k.netmgrdRunning} />
            </KV>
            {(k.ipaOffload.hwType || k.ipaOffload.clkRateMhz != null) && (
              <KV label="Chip">
                {k.ipaOffload.hwType ? `IPAv${k.ipaOffload.hwType}` : "IPA"}
                {k.ipaOffload.clkRateMhz != null ? ` · ${k.ipaOffload.clkRateMhz} MHz` : ""}
              </KV>
            )}
            {k.ipaOffload.ethHwpRxPackets != null && (
              <>
                <KV label="Ethernet packets in hardware">{k.ipaOffload.ethHardwareOffloadPct ?? 0}%</KV>
                <KV label="Handled by the CPU">{(k.ipaOffload.ethExpRxPackets ?? 0).toLocaleString()} packets</KV>
              </>
            )}
            {s.ipaIpptActive && <KV label="Passthrough device">{s.activeIpptMac ?? config.ipptMac ?? "Active"}</KV>}
            {s.ipaV6SharingPrefix && <KV label="IPv6 prefix shared">{s.ipaV6SharingPrefix}::/64</KV>}
            {s.appliedDns.length > 0 && <KV label="DNS handed to the LAN">{s.appliedDns.join(", ")}</KV>}
          </KVGrid>
        </section>
      </Cols>

      <Card>
        <CardHeader title="Interfaces" meta="Read from the kernel" />
        <DataTable
          caption="Network interfaces on the data path"
          columns={LINK_COLUMNS(s.addrs)}
          rows={s.links}
          rowKey={(l) => l.ifindex}
          empty={<EmptyState className="!py-0" title="No interfaces reported" hint="The kernel returned no cellular or LAN links." />}
        />
      </Card>

      <Card>
        <CardHeader title="Who runs the connection" subtitle="Changing this drops the cellular connection for a few seconds; you are asked to confirm first." />
        <ChoiceList ariaLabel="Data plane control mode" options={MODE_OPTIONS} value={config.mode} onPick={applyMode} />
      </Card>

      <Card>
        <CardHeader title="Native mode settings" subtitle="Used only while the gateway service runs the connection." meta={config.mode === "native" ? "In effect" : "Not in effect in observe mode"} />
        <Field label="Cellular interface" hint="The interface the data session is bound to." htmlFor="dp-iface" edited={ifaceD.dirty}>
          <Select id="dp-iface" value={ifaceDraft} onChange={(e) => setIfaceDraft(e.target.value)}>
            {ifaceOptions.map((name) => {
              const mux = rmnetByName.get(name)?.rmnetMuxId;
              return (
                <option key={name} value={name}>
                  {name}
                  {mux != null ? ` (mux ${mux})` : ""}
                </option>
              );
            })}
          </Select>
        </Field>
        <Field label="Use the carrier's DNS" hint="Hands the name servers the carrier assigns to the LAN's DNS service." edited={manageDnsD.dirty}>
          <Switch checked={manageDnsDraft} onChange={setManageDnsDraft} ariaLabel="Use the carrier's DNS" />
        </Field>
        <Field label="Share the IPv6 prefix" hint="Gives LAN devices addresses from the carrier's IPv6 /64." edited={v6ShareD.dirty}>
          <Switch checked={v6ShareDraft} onChange={setV6ShareDraft} ariaLabel="Share the IPv6 prefix" />
        </Field>
        <Field label="Hardware IP passthrough" hint="Hands the carrier's public address to one device, forwarded by the modem chip." edited={ipptD.dirty}>
          <Switch checked={ipptDraft} onChange={setIpptDraft} ariaLabel="Hardware IP passthrough" />
        </Field>
        <Field label="Passthrough device" hint="Hardware (MAC) address of the device that gets the public address." htmlFor="dp-ippt-mac" edited={ipptMacD.dirty}>
          <Input id="dp-ippt-mac" className="font-mono" value={ipptMacDraft} onChange={(e) => setIpptMacDraft(e.target.value)} placeholder="aa:bb:cc:dd:ee:ff" autoCapitalize="off" spellCheck={false} />
        </Field>
        <Field label="Passthrough port" hint="Where that device is connected." htmlFor="dp-ippt-dev" edited={ipptDevD.dirty}>
          <Select id="dp-ippt-dev" value={ipptDevDraft} onChange={(e) => setIpptDevDraft(e.target.value)}>
            <option value="eth0">eth0</option>
            <option value="eth1">eth1</option>
            <option value="usb">usb</option>
            <option value="any">any</option>
          </Select>
        </Field>
        <Field label="Skip address translation" hint="Passes the device's traffic without NAT. Leave on for passthrough." edited={ipptSkipNatD.dirty}>
          <Switch checked={ipptSkipNatDraft} onChange={setIpptSkipNatDraft} ariaLabel="Skip address translation" />
        </Field>
        <Actions>
          <Button variant="primary" loading={busy === "bearer"} disabled={busy !== null || !bearerDirty} onClick={() => void saveBearerSettings()}>
            Save settings
          </Button>
          {bearerDirty && (
            <Button variant="ghost" onClick={() => resetAll(ifaceD, manageDnsD, v6ShareD, ipptD, ipptMacD, ipptDevD, ipptSkipNatD)}>
              Discard
            </Button>
          )}
        </Actions>
        <ApplyNote effect="Saved at once and used the next time native mode brings the connection up." persist="Kept across restarts." />
      </Card>

      <Card>
        <CardHeader title="Kernel tuning" subtitle="Socket buffers, queueing and packet steering for fast links. Reversible." meta={<StateWord tone={htOn ? "info" : "muted"}>{htOn ? "High-throughput profile" : "Default profile"}</StateWord>} />
        {k.tuningWarnings.map((w) => (
          <Callout key={w} tone="warn" className="mb-3">
            {w}
          </Callout>
        ))}
        <KVGrid cols={2}>
          <KV label="Congestion control">{k.tcpCongestionControl || DASH}</KV>
          <KV label="Queue discipline">{k.defaultQdisc || DASH}</KV>
          <KV label="Receive buffer limit">{k.rmemMax != null ? formatBinaryBytes(k.rmemMax, 0) : DASH}</KV>
          <KV label="Send buffer limit">{k.wmemMax != null ? formatBinaryBytes(k.wmemMax, 0) : DASH}</KV>
          <KV label="Receive backlog">{k.netdevMaxBacklog ?? DASH} packets</KV>
          <KV label="Packets per poll">{k.netdevBudget ?? DASH}</KV>
          <KV label="Flow steering entries">{k.rpsSockFlowEntries ?? DASH}</KV>
          <KV label="TCP Fast Open">{k.tcpFastopen ?? DASH}</KV>
          <KV label="Connections tracked">
            {k.conntrackCount?.toLocaleString() ?? DASH} of {k.conntrackMax?.toLocaleString() ?? DASH}
          </KV>
          <KV label="CPU governor">
            {k.cpuGovernor ?? DASH}
            {k.cpuCurFreqMhz != null && k.cpuMaxFreqMhz != null ? ` · ${k.cpuCurFreqMhz} of ${k.cpuMaxFreqMhz} MHz` : ""}
          </KV>
        </KVGrid>
        <Actions>
          {htOn ? (
            <Button variant="secondary" onClick={() => applyTuning("default")}>
              Restore defaults…
            </Button>
          ) : (
            <Button variant="primary" onClick={() => applyTuning("high-throughput")}>
              Apply high-throughput profile…
            </Button>
          )}
        </Actions>
        <Field className="mt-4 border-t" label="Software fast path (experimental)" hint="Loads Qualcomm's shortcut forwarding modules for flows the hardware does not take. Changing it briefly interrupts traffic.">
          <div className="flex items-center gap-3">
            <Switch checked={Boolean(config.sfeFastpath)} disabled={busy === "sfe"} onChange={(next) => void toggleSfeFastpath(next)} ariaLabel="Software fast path" />
            <span className="text-xs text-muted">{s.sfeLoaded ? "Loaded" : "Not loaded"}</span>
          </div>
        </Field>
      </Card>

      <Card>
        <CardHeader title="Carrier profiles" subtitle="The connection profiles stored in the modem, read directly from it." meta={pq.data?.source ? `Source: ${pq.data.source}` : undefined} />
        {pq.error && !pq.data ? (
          <LoadError title="Couldn't load the carrier profiles" error={pq.error} onRetry={() => void pq.refetch()} />
        ) : !pq.data ? (
          <Skeleton className="h-24 w-full" />
        ) : (
          <DataTable
            caption="Carrier connection profiles"
            columns={PROFILE_COLUMNS}
            rows={pq.data.profiles}
            rowKey={(p) => p.index}
            empty={<EmptyState className="!py-0" title="No profiles reported" hint="The modem has not returned its connection profiles yet." />}
          />
        )}
      </Card>
      {guard.modal}
    </div>
  );
}
