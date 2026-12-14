import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowRight, Cpu, Gauge, Network, Plus, RefreshCw, Shield, Sliders, Wrench } from "lucide-react";
import {
  applyCellularMbn, getCellularProfiles, getDataplaneProfiles, getDataplaneStatus, getDataUsage,
  getFailover, getNetworkLan, getPhyCapacity, reconnectDataplane, saveDataplaneConfig, saveFailoverConfig, setFailoverRole, setProfilePause, triggerFailoverRecovery,
} from "@/lib/api";
import { formatBytes, formatMbps, NO_DATA } from "@/lib/format";
import { QueryErrorBanner } from "@/components/ui";
import { MetricTile, ScrollTableWrap, StatusPill, StudioCard, StudioSplit } from "@/components/shell/OrbitalPrimitives";
import { useReconnectStore } from "@/stores/reconnect-store";
import { ingestRadioChange } from "@/stores/revert-store";
import { useSubRoute } from "@/stores/route-store";
import { useToastStore } from "@/stores/toast-store";
import { DataplaneInspectorSheet, type DataplaneSheetMode } from "./dataplane/DataplaneInspectorSheet";
import { EdgeShaperClatPanel } from "./dataplane/EdgeShaperClatPanel";
import { EsimPanel } from "./dataplane/EsimPanel";
import { FirewallDhcpSheet, type FirewallDhcpTab } from "./dataplane/FirewallDhcpSheet";

type Rec = Record<string, unknown>;
const rec = (v: unknown): Rec => (v && typeof v === "object" ? (v as Rec) : {});
const arr = (v: unknown): Rec[] => (Array.isArray(v) ? (v as Rec[]) : []);
const str = (v: unknown, fb = NO_DATA): string => (typeof v === "string" && v.trim() ? v : fb);
const num = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) ? v : null);

export function DataplaneEdgePage() {
  const qc = useQueryClient();
  const pushToast = useToastStore((s) => s.push);
  const [subRoute] = useSubRoute(
    "/network",
    ["overview", "qos", "esim", "profiles", "lan", "usage", "dataplane", "firewall", "dhcp", "routes"] as const,
    "overview"
  );
  const [view, setView] = useState<"overview" | "qos" | "esim">("overview");
  const [busy, setBusy] = useState<string | null>(null);
  const [sheet, setSheet] = useState<{ mode: DataplaneSheetMode; profile?: Rec | null } | null>(null);
  const [edgeSheet, setEdgeSheet] = useState<FirewallDhcpTab | null>(null);

  useEffect(() => {
    if (subRoute === "qos" || subRoute === "esim" || subRoute === "overview") setView(subRoute);
    else if (subRoute === "profiles") setSheet({ mode: "profile", profile: null });
    else if (subRoute === "lan" || subRoute === "dataplane") setSheet({ mode: "lan" });
    else if (subRoute === "usage") setSheet({ mode: "usage" });
    else if (subRoute === "firewall") setEdgeSheet("firewall");
    else if (subRoute === "dhcp") setEdgeSheet("dhcp");
    else if (subRoute === "routes") setEdgeSheet("net");
  }, [subRoute]);

  const dpQ = useQuery({ queryKey: ["dataplane-status"], queryFn: () => getDataplaneStatus<Rec>(), refetchInterval: 10_000 });
  const dpProfQ = useQuery({ queryKey: ["dataplane-profiles"], queryFn: () => getDataplaneProfiles<Rec>() });
  const phyQ = useQuery({ queryKey: ["phy-capacity"], queryFn: () => getPhyCapacity(), refetchInterval: 5_000 });
  const foQ = useQuery({ queryKey: ["failover"], queryFn: () => getFailover<Rec>(), refetchInterval: 15_000 });
  const cellProfQ = useQuery({ queryKey: ["cellular-profiles"], queryFn: () => getCellularProfiles<Rec>() });
  const lanQ = useQuery({ queryKey: ["network-lan"], queryFn: () => getNetworkLan<Rec>() });
  const usageQ = useQuery({ queryKey: ["data-usage"], queryFn: () => getDataUsage<Rec>() });

  const dpCfg = rec(dpQ.data?.config);
  const dpSnap = rec(dpQ.data?.snapshot);
  const kernel = rec(dpSnap.kernel);
  const ipa = rec(kernel.ipaOffload);
  const qrtr = rec(dpSnap.qrtr);
  const phy = phyQ.data;
  const fo = rec(foQ.data);
  const lan = rec(lanQ.data);
  const lanIp = rec(lan.lanIp);
  const foCfg = rec(fo.config);
  const usage = rec(usageQ.data);
  const usageSum = rec(usage.usageSummary);

  const ipaActive = Boolean(kernel.ipaDevPresent && kernel.ipacmRunning);
  const ipaState = str(ipa.ipaState ?? phy?.ipaState, "");
  const sfeEnabled = Boolean(dpCfg.sfeFastpath);
  const sfeLoaded = Boolean(dpSnap.sfeLoaded);
  const hwMode = str(ipa.hwOffloadMode ?? phy?.hwOffloadMode, ipaActive ? "ipav5" : sfeLoaded ? "sfe" : "software");
  const ipaTone = ipaState === "ipa_active" ? "good" : ipaState === "ipa_dma_ready" || ipaState === "sw_flowtable" ? "accent" : "warn";
  const ethSpeeds = Array.isArray(lan.ethSupportedSpeeds) ? lan.ethSupportedSpeeds.map(String) : [];
  const ethLabel = ethSpeeds.includes("10000") ? "10GbE" : ethSpeeds.includes("5000") ? "5GbE" : "2.5GbE";
  const consRing = num(ipa.ipaEthConsRingUtil);
  const prodRing = num(ipa.ipaEthProdRingUtil);
  const hwStatsPkts = num(ipa.hwStatsPackets);
  const ipaHwTxPkts = num(ipa.ipaHwTxPackets);
  const offloadPct = num(ipa.ethHardwareOffloadPct ?? phy?.hwOffloadPct);
  const kernelTuning = str(dpCfg.kernelTuning, "default");

  const cellProfiles = arr(cellProfQ.data?.profiles);
  const dpProfiles = arr(dpProfQ.data?.profiles);
  const activeMbn = str(cellProfQ.data?.activeMbn ?? cellProfQ.data?.mbn, "auto");

  const runAction = async (key: string, fn: () => Promise<unknown>, okMsg: string, invalidate: string[][]) => {
    setBusy(key);
    try {
      await fn();
      pushToast(okMsg, "success");
      for (const k of invalidate) void qc.invalidateQueries({ queryKey: k });
    } catch (e) {
      pushToast("Action failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  };

  const mainCol = (
    <>
      <QueryErrorBanner title="Dataplane status unavailable" error={dpQ.error} onRetry={() => void dpQ.refetch()} />
      <StudioCard
        title="Hardware Offload Pipeline"
        subtitle={`AF_QIPCRTR -> rmnet_data* (QMAPv5) -> IPAv5.5 / Fast-Path -> Multi-Gig ${ethLabel}`}
        className="min-h-[360px]"
        badge={
          <div className="flex flex-wrap items-center gap-1.5">
            <StatusPill tone={hwMode === "ipav5" ? "good" : hwMode === "sfe" ? "accent" : "warn"} dot mono>{hwMode}</StatusPill>
            {ipaState && <StatusPill tone={ipaTone} mono>{ipaState}</StatusPill>}
          </div>
        }
        action={
          <button
            type="button"
            disabled={busy === "reconnect"}
            onClick={() => void runAction("reconnect", () => reconnectDataplane({}), "Dataplane reconnected", [["dataplane-status"]])}
            className="og-btn og-btn-sm"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden />
            {busy === "reconnect" ? "Reconnecting…" : "Reconnect"}
          </button>
        }
      >
        <div className="mb-3 flex flex-wrap items-center gap-1.5 rounded-xl border border-rule bg-fill/60 p-2.5 text-xs">
          <StatusPill tone={qrtr.available ? "good" : "warn"} mono>AF_QIPCRTR</StatusPill>
          <ArrowRight className="h-3.5 w-3.5 text-muted" aria-hidden />
          <StatusPill tone="accent" mono>{str(dpCfg.iface, "rmnet_data1")} (QMAPv5)</StatusPill>
          <ArrowRight className="h-3.5 w-3.5 text-muted" aria-hidden />
          <StatusPill tone={ipaActive ? "good" : sfeLoaded ? "accent" : "warn"} mono>
            {ipaActive ? `IPAv${str(ipa.hwType, "5.5")}` : sfeLoaded ? "SFE Fast-Path" : "CPU Software"}
          </StatusPill>
          <ArrowRight className="h-3.5 w-3.5 text-muted" aria-hidden />
          <StatusPill tone="neutral" mono>Ethernet {ethLabel}</StatusPill>
        </div>

        <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
          <MetricTile label="CONS Ring Util" value={consRing != null ? consRing.toLocaleString() : NO_DATA} hint="IPA Eth CONS DMA" />
          <MetricTile label="PROD Ring Util" value={prodRing != null ? prodRing.toLocaleString() : NO_DATA} hint="IPA Eth PROD DMA" />
          <MetricTile
            label="IPA Tethering Pkts"
            value={hwStatsPkts != null ? hwStatsPkts.toLocaleString() : NO_DATA}
            hint={offloadPct != null ? `${Math.round(offloadPct)}% HW offload` : "hw_stats/tethering"}
            tone={ipaState === "ipa_active" ? "good" : "neutral"}
          />
          <MetricTile
            label="IPA HW TX Pkts"
            value={ipaHwTxPkts != null ? ipaHwTxPkts.toLocaleString() : NO_DATA}
            hint={ipa.activeClients != null ? `${Number(ipa.activeClients)} active clients` : "ipa/stats hw_tx"}
          />
        </div>

        <div className="mt-3 grid grid-cols-1 gap-3 border-t border-rule pt-3 sm:grid-cols-2">
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rule bg-raised/60 p-3 text-xs">
            <div>
              <div className="font-semibold text-ink">Kernel Buffer Profile</div>
              <div className="text-muted">
                TCP <span className="font-mono">{str(kernel.tcpCongestionControl)}</span> · qdisc <span className="font-mono">{str(kernel.defaultQdisc)}</span>
              </div>
            </div>
            <div className="flex items-center gap-1.5">
              {(["default", "high-throughput"] as const).map((prof) => (
                <button
                  key={prof}
                  type="button"
                  disabled={busy === "tuning"}
                  onClick={() => void runAction("tuning", () => saveDataplaneConfig({ kernelTuning: prof }), `Kernel profile set to ${prof}`, [["dataplane-status"]])}
                  className={`og-btn og-btn-sm ${kernelTuning === prof ? "og-btn-primary" : ""}`}
                >
                  {prof === "default" ? "Default" : "High-Throughput"}
                </button>
              ))}
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rule bg-raised/60 p-3 text-xs">
            <div className="min-w-0">
              <div className="flex items-center gap-1.5 font-semibold text-ink">
                <span>SFE Fast-Path vs ipa_clientsm</span>
                <StatusPill tone={sfeLoaded && ipaActive ? "warn" : sfeLoaded ? "accent" : "neutral"}>
                  {sfeLoaded ? "SFE Loaded" : "IPA Exclusive"}
                </StatusPill>
              </div>
              <div className="mt-0.5 text-muted">
                {ipaActive
                  ? "ipa_clientsm holds hardware NAT; SFE is mutually exclusive on offloaded flows."
                  : "IPA inactive; SFE accelerates routed LAN/WAN flows in kernel software."}
              </div>
            </div>
            <button
              type="button"
              disabled={busy === "sfe"}
              onClick={() =>
                void runAction("sfe", () => saveDataplaneConfig({ sfeFastpath: !sfeEnabled }), `SFE fast-path ${!sfeEnabled ? "enabled" : "disabled"}`, [["dataplane-status"]])
              }
              className="og-btn og-btn-sm shrink-0"
            >
              {sfeEnabled ? "Disable SFE" : "Enable SFE"}
            </button>
          </div>
        </div>
      </StudioCard>

      <StudioCard
        title="Dual-SIM, APN & MBN Profiles"
        subtitle={`Active MBN: ${activeMbn} · ${dpProfiles.length} modem QMI profiles cached`}
        className="min-h-[280px]"
        action={
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              disabled={busy === "mbn"}
              onClick={() =>
                void runAction(
                  "mbn",
                  async () => {
                    ingestRadioChange(await applyCellularMbn({ action: "autosel", enabled: true, commitConfirm: true }));
                    useReconnectStore.getState().begin({
                      title: "Modem MBN switch & reboot",
                      detail: "Switching carrier MBN triggers a full SDX75 reboot (~75s to API).",
                    });
                  },
                  "MBN auto-select trial started",
                  [["cellular-profiles"]]
                )
              }
              className="og-btn og-btn-sm"
            >
              Auto MBN
            </button>
            <button type="button" onClick={() => setSheet({ mode: "profile", profile: null })} className="og-btn og-btn-primary og-btn-sm">
              <Plus className="h-3.5 w-3.5" aria-hidden />
              Add APN
            </button>
          </div>
        }
      >
        <QueryErrorBanner title="Cellular profiles unavailable" error={cellProfQ.error} onRetry={() => void cellProfQ.refetch()} className="mb-3" />
        <ScrollTableWrap label="Cellular APN profiles">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-rule bg-fill/60 text-[11px] uppercase tracking-[0.04em] text-muted">
              <tr>
                <th className="px-3 py-2">CID / Slot</th>
                <th className="px-3 py-2">APN</th>
                <th className="px-3 py-2">PDP</th>
                <th className="px-3 py-2">State</th>
                <th className="px-3 py-2 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-rule">
              {cellProfiles.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-3 py-4 text-center text-muted">No cellular APN profiles reported.</td>
                </tr>
              ) : (
                cellProfiles.map((p, i) => {
                  const idx = Number(p.index ?? i);
                  const id = String(p.index ?? p.id ?? i);
                  const paused = p.paused === "1" || p.paused === true;
                  return (
                    <tr key={id} className="hover:bg-fill/40">
                      <td className="tabular font-mono px-3 py-2 text-ink">
                        #{idx + 1} · {str(p.name, "Profile")}
                      </td>
                      <td className="font-mono px-3 py-2 text-ink">{str(p.apn, "(default)")}</td>
                      <td className="font-mono px-3 py-2 text-ink-2">{str(p.pdp_type ?? p.pdpType ?? p.ipType, "IPV4V6")}</td>
                      <td className="px-3 py-2"><StatusPill tone={paused ? "warn" : "good"}>{paused ? "Paused" : "Active"}</StatusPill></td>
                      <td className="px-3 py-2 text-right">
                        <div className="inline-flex items-center gap-1">
                          <button
                            type="button"
                            disabled={busy === `pause-${id}`}
                            onClick={() =>
                              void runAction(`pause-${id}`, () => setProfilePause({ index: idx, paused: !paused }), paused ? "Profile resumed" : "Profile paused", [["cellular-profiles"]])
                            }
                            className="og-btn og-btn-ghost og-btn-sm"
                          >
                            {paused ? "Resume" : "Pause"}
                          </button>
                          <button type="button" onClick={() => setSheet({ mode: "profile", profile: p })} className="og-btn og-btn-sm">Edit</button>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </ScrollTableWrap>
      </StudioCard>

      <StudioCard
        title="LAN, IP Passthrough, DMZ & Data Usage"
        subtitle="Local bridge, passthrough MAC binding, and carrier billing cycle counters"
        action={
          <div className="flex items-center gap-1.5">
            <button type="button" onClick={() => setSheet({ mode: "lan" })} className="og-btn og-btn-sm">
              <Sliders className="h-3.5 w-3.5" aria-hidden />LAN / IPPT
            </button>
            <button type="button" onClick={() => setSheet({ mode: "usage" })} className="og-btn og-btn-sm">
              <Gauge className="h-3.5 w-3.5" aria-hidden />Data Usage
            </button>
          </div>
        }
      >
        <QueryErrorBanner title="LAN config unavailable" error={lanQ.error} onRetry={() => void lanQ.refetch()} className="mb-3" />
        <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
          <MetricTile label="LAN Gateway" value={str(lanIp.gatewayIp ?? lan.ipaddr ?? lan.ip)} hint={str(lanIp.netmask, "")} mono />
          <MetricTile
            label="Dataplane / IPPT"
            value={`${str(dpCfg.mode, "coexist").toUpperCase()} · ${dpCfg.ippt ? "IPPT" : "Routed"}`}
            hint={str(dpSnap.activeIpptMac ?? dpCfg.ipptMac, "Standard NAT")}
            tone={dpCfg.ippt ? "accent" : "neutral"}
          />
          <MetricTile label="DMZ Host" value={str(dpCfg.dmzIp ?? lan.dmzIp, "Off")} mono />
          <MetricTile
            label="Cycle Usage"
            value={formatBytes((num(usageSum.monthRx) ?? 0) + (num(usageSum.monthTx) ?? 0))}
            hint={num(usage.quotaBytes) ? `Quota ${formatBytes(num(usage.quotaBytes))}` : "No cap set"}
          />
        </div>
      </StudioCard>
    </>
  );

  const inspectorCol = (
    <>
      <StudioCard
        title="Upstream Router PHY Capacity Feed"
        subtitle="Real-time ceiling & pre-congestion telemetry for upstream routers / CAKE"
        className="min-h-[340px]"
        badge={<StatusPill tone={phy?.preCongestionSignal && phy.preCongestionSignal !== "none" ? "warn" : "good"} dot>{phy?.preCongestionSignal ?? "loading"}</StatusPill>}
      >
        <QueryErrorBanner title="PHY capacity feed unavailable" error={phyQ.error} onRetry={() => void phyQ.refetch()} className="mb-3" />
        <div className="grid grid-cols-2 gap-2.5">
          <MetricTile label="DL PHY Ceiling" value={formatMbps(phy?.dlPhyCeilingMbps)} unit="Mbps" tone="accent" />
          <MetricTile label="UL PHY Ceiling" value={formatMbps(phy?.ulPhyCeilingMbps)} unit="Mbps" tone="accent" />
          <MetricTile label="HW Offload" value={phy?.hwOffloadPct != null ? `${phy.hwOffloadPct}%` : NO_DATA} hint={phy?.hwOffloadMode ?? NO_DATA} />
          <MetricTile label="UL Headroom" value={phy?.ulPowerHeadroomDb != null ? `${phy.ulPowerHeadroomDb} dB` : NO_DATA} hint={`MIMO ${phy?.mimoRank ?? NO_DATA}x · ${phy?.totalBwMhz ?? 0} MHz`} />
        </div>
        <div className="mt-3 rounded-xl border border-rule bg-fill/60 p-2.5 text-xs">
          <div className="flex items-center justify-between">
            <span className="text-muted">RRC Posture</span>
            <span className="font-mono text-ink">{phy?.rrcCampPosture ?? NO_DATA}</span>
          </div>
          <div className="mt-1.5 flex items-center justify-between">
            <span className="text-muted">Failover Guard</span>
            <StatusPill tone={fo.active ? "warn" : "good"}>{fo.active ? "Cellular Active" : "Standby"}</StatusPill>
          </div>
          <div className="mt-2 flex flex-wrap items-center justify-end gap-1.5">
            <button
              type="button"
              disabled={busy === "failover-role"}
              onClick={() =>
                void runAction(
                  "failover-role",
                  () => setFailoverRole(fo.active ? "standby" : "active"),
                  fo.active ? "Failover role hint set to standby" : "Failover role hint set to active",
                  [["failover"], ["failover-status"]]
                )
              }
              className="og-btn og-btn-sm"
            >
              {fo.active ? "Hint Standby" : "Hint Active"}
            </button>
            <button
              type="button"
              disabled={busy === "failover-recover"}
              onClick={() =>
                void runAction(
                  "failover-recover",
                  () => triggerFailoverRecovery("wan-restart"),
                  "Staged WAN recovery triggered",
                  [["dataplane"], ["failover"]]
                )
              }
              className="og-btn og-btn-sm"
            >
              WAN Restart
            </button>
            <button
              type="button"
              disabled={busy === "failover"}
              onClick={() =>
                void runAction(
                  "failover",
                  () => saveFailoverConfig({ throughputDetect: !(foCfg.throughputDetect !== false) }),
                  "Failover throughput detector updated",
                  [["failover"], ["failover-status"]]
                )
              }
              className="og-btn og-btn-sm"
            >
              {foCfg.throughputDetect === false ? "Enable Throughput Detect" : "Disable Throughput Detect"}
            </button>
          </div>
        </div>
      </StudioCard>

      <StudioCard title="Pure-Rust Firewall, DHCP & Routing" subtitle="Atomic nftables, embedded DHCPv4 / Dynamic-MAC IPPT & kernel netstat">
        <div className="grid grid-cols-1 gap-2">
          <button type="button" onClick={() => setEdgeSheet("firewall")} className="og-btn justify-between">
            <span className="inline-flex items-center gap-2"><Shield className="h-4 w-4 text-accent" aria-hidden />Atomic nftables Firewall, Port-Forwards &amp; DMZ</span>
            <ArrowRight className="h-3.5 w-3.5 text-muted" aria-hidden />
          </button>
          <button type="button" onClick={() => setEdgeSheet("dhcp")} className="og-btn justify-between">
            <span className="inline-flex items-center gap-2"><Network className="h-4 w-4 text-accent" aria-hidden />Embedded DHCPv4, Leases &amp; Dynamic-MAC IPPT</span>
            <ArrowRight className="h-3.5 w-3.5 text-muted" aria-hidden />
          </button>
          <button type="button" onClick={() => setEdgeSheet("net")} className="og-btn justify-between">
            <span className="inline-flex items-center gap-2"><Cpu className="h-4 w-4 text-accent" aria-hidden />LAN Static Routes, Neighbours &amp; Conntrack</span>
            <ArrowRight className="h-3.5 w-3.5 text-muted" aria-hidden />
          </button>
        </div>
        <p className="mt-3 flex items-center gap-1.5 text-[11px] text-muted">
          <Wrench className="h-3.5 w-3.5 shrink-0" aria-hidden />All edge edits open in the right-hand inspector drawer without leaving this view.
        </p>
      </StudioCard>
    </>
  );

  const activeMain = view === "qos" ? <EdgeShaperClatPanel /> : view === "esim" ? <EsimPanel /> : mainCol;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-2xl border border-rule bg-raised/70 p-1.5">
        <div className="flex flex-wrap items-center gap-1" role="tablist" aria-label="Dataplane views">
          {(
            [
              ["overview", "Overview"],
              ["qos", "Edge QoS & Slicing"],
              ["esim", "eSIM (LPAd)"],
            ] as const
          ).map(([k, lbl]) => (
            <button
              key={k}
              type="button"
              role="tab"
              aria-selected={view === k}
              onClick={() => setView(k)}
              className={`og-btn og-btn-sm ${view === k ? "og-btn-primary" : "og-btn-ghost"}`}
            >
              {lbl}
            </button>
          ))}
        </div>
        <div className="flex flex-wrap items-center gap-1">
          <button type="button" onClick={() => setEdgeSheet("firewall")} className="og-btn og-btn-ghost og-btn-sm">
            <Shield className="h-3.5 w-3.5" aria-hidden />Firewall
          </button>
          <button type="button" onClick={() => setEdgeSheet("dhcp")} className="og-btn og-btn-ghost og-btn-sm">
            <Network className="h-3.5 w-3.5" aria-hidden />LAN &amp; DHCP
          </button>
        </div>
      </div>
      <StudioSplit main={activeMain} inspector={inspectorCol} />
      <DataplaneInspectorSheet open={sheet != null} mode={sheet?.mode ?? "lan"} profile={sheet?.profile ?? null} dpConfig={dpCfg} lanData={lan} usageData={usage} onClose={() => setSheet(null)} />
      <FirewallDhcpSheet open={edgeSheet != null} initialTab={edgeSheet ?? "firewall"} onClose={() => setEdgeSheet(null)} />
    </div>
  );
}
