import { useEffect, useState, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { ArrowRight, Cpu, Gauge, Network, Shield, Sliders } from "lucide-react";
import { getCellularProfiles, getDataplaneProfiles, getDataplaneStatus, getDataUsageCycle, getFailover, getNetworkLan, getPhyCapacity } from "@/lib/api";
import { formatBitrate, formatBytes, formatDateTime, formatMbps, formatPercent, formatPlan, NO_DATA } from "@/lib/format";
import { QueryErrorBanner } from "@/components/ui";
import { MetricTile, StatusPill, StudioCard, StudioSplit } from "@/components/shell/OrbitalPrimitives";
import { useSubRoute } from "@/stores/route-store";
import type { DataplaneConfigView, DataplaneSnapshotView, NetworkLanView, QuecProfileItem, WdsProfileSummary } from "@/types/cellcore";
import type { FailoverStatus, UsageCycle } from "@/types/obs";
import { BearerCard } from "./dataplane/BearerCard";
import type { CellularProfilesView } from "./dataplane/cellular-actions";
import { DataplaneInspectorSheet, type DataplaneSheetMode } from "./dataplane/DataplaneInspectorSheet";
import { EdgeShaperClatPanel } from "./dataplane/EdgeShaperClatPanel";
import { EsimPanel } from "./dataplane/EsimPanel";
import { FAILOVER_SOURCE } from "./dataplane/FailoverPanel";
import { FirewallDhcpSheet, type FirewallDhcpTab } from "./dataplane/FirewallDhcpSheet";
import { Rows } from "./dataplane/form";
import { OffloadCard } from "./dataplane/OffloadCard";
import { ProfilesCard } from "./dataplane/ProfilesCard";

interface DataplaneStatusView {
  config?: DataplaneConfigView;
  snapshot?: DataplaneSnapshotView & { activeIpptMac?: string | null };
}

const PRE_CONGESTION: Record<string, string> = {
  none: "No congestion signs",
  scc_deactivated: "Carrier dropped",
  mimo_rank_drop: "Fewer antenna layers",
  ul_power_limited: "Upload power limited",
  sinr_collapse: "Signal quality fell",
  thermal_throttle: "Slowed by heat",
};

export function DataplaneEdgePage() {
  const [subRoute] = useSubRoute(
    "/network",
    ["overview", "qos", "esim", "profiles", "mbn", "lan", "usage", "failover", "dataplane", "firewall", "dhcp", "routes"] as const,
    "overview"
  );
  const [view, setView] = useState<"overview" | "qos" | "esim">("overview");
  const [sheet, setSheet] = useState<{ mode: DataplaneSheetMode; index?: number } | null>(null);
  const [edgeSheet, setEdgeSheet] = useState<FirewallDhcpTab | null>(null);

  useEffect(() => {
    if (subRoute === "qos" || subRoute === "esim" || subRoute === "overview") setView(subRoute);
    else if (subRoute === "profiles") setSheet({ mode: "profile" });
    else if (subRoute === "lan" || subRoute === "dataplane") setSheet({ mode: "lan" });
    else if (subRoute === "usage" || subRoute === "failover" || subRoute === "mbn") setSheet({ mode: subRoute });
    else if (subRoute === "firewall") setEdgeSheet("firewall");
    else if (subRoute === "dhcp") setEdgeSheet("dhcp");
    else if (subRoute === "routes") setEdgeSheet("net");
  }, [subRoute]);

  const dpQ = useQuery({ queryKey: ["dataplane-status"], queryFn: () => getDataplaneStatus<DataplaneStatusView>(), refetchInterval: 10_000 });
  const wdsQ = useQuery({ queryKey: ["dataplane-profiles"], queryFn: () => getDataplaneProfiles<{ profiles?: WdsProfileSummary[] }>() });
  const phyQ = useQuery({ queryKey: ["phy-capacity"], queryFn: () => getPhyCapacity(), refetchInterval: 5_000 });
  const foQ = useQuery({ queryKey: ["failover"], queryFn: () => getFailover<FailoverStatus>(), refetchInterval: 15_000 });
  const profQ = useQuery({ queryKey: ["cellular-profiles"], queryFn: () => getCellularProfiles<CellularProfilesView>() });
  const lanQ = useQuery({ queryKey: ["network-lan"], queryFn: () => getNetworkLan<NetworkLanView>() });
  const usageQ = useQuery({ queryKey: ["data-usage-cycle"], queryFn: () => getDataUsageCycle<UsageCycle>() });

  const dpCfg = dpQ.data?.config;
  const snapshot = dpQ.data?.snapshot;
  const wdsProfiles = wdsQ.data?.profiles ?? [];
  const phy = phyQ.data;
  const fo = foQ.data;
  const usage = usageQ.data;
  const lanIp = lanQ.data?.lanIp;
  const profiles = profQ.data?.profiles ?? [];
  const editing: QuecProfileItem | null = sheet?.index == null ? null : profiles.find((p, i) => (p.index ?? i) === sheet.index) ?? null;

  const mainCol = (
    <>
      <QueryErrorBanner title="Dataplane status unavailable" error={dpQ.error} onRetry={() => void dpQ.refetch()} />
      <BearerCard
        snapshot={snapshot}
        wdsProfiles={wdsProfiles}
        activeProfile={dpCfg?.profileIndex ?? null}
        profilesError={wdsQ.error}
        onRetryProfiles={() => void wdsQ.refetch()}
      />
      <ProfilesCard
        data={profQ.data}
        loading={profQ.isPending}
        error={profQ.error}
        onRetry={() => void profQ.refetch()}
        onAdd={() => setSheet({ mode: "profile" })}
        onEdit={(p) => setSheet({ mode: "profile", index: p.index ?? profiles.indexOf(p) })}
        onMbn={() => setSheet({ mode: "mbn" })}
      />
      <StudioCard
        title="LAN, passthrough and data usage"
        subtitle="What the local side gets, and how much of the plan is used"
        action={
          <>
            <button type="button" onClick={() => setSheet({ mode: "lan" })} className="og-btn og-btn-sm">
              <Sliders className="h-3.5 w-3.5" aria-hidden />LAN settings
            </button>
            <button type="button" onClick={() => setSheet({ mode: "usage" })} className="og-btn og-btn-sm">
              <Gauge className="h-3.5 w-3.5" aria-hidden />Data usage
            </button>
          </>
        }
      >
        <QueryErrorBanner title="LAN settings unavailable" error={lanQ.error} onRetry={() => void lanQ.refetch()} className="mb-3" />
        <QueryErrorBanner title="Data usage unavailable" error={usageQ.error} onRetry={() => void usageQ.refetch()} className="mb-3" />
        <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
          <MetricTile label="LAN gateway" value={lanIp?.gatewayIp || NO_DATA} hint={lanIp?.netmask} mono />
          <MetricTile
            label="Passthrough"
            value={dpCfg ? (dpCfg.ippt ? "On" : "Off") : NO_DATA}
            hint={dpCfg?.ippt ? snapshot?.activeIpptMac ?? dpCfg.ipptMac ?? "Learns the first device" : dpCfg ? "Routed with NAT" : undefined}
            tone={dpCfg?.ippt ? "accent" : "neutral"}
          />
          <MetricTile label="DMZ host" value={dpCfg ? dpCfg.dmzIp || "Off" : NO_DATA} mono />
          <MetricTile
            label="This cycle"
            value={formatBytes(usage?.totalBytes)}
            hint={!usage ? undefined : usage.quotaBytes ? `${formatPercent(usage.usedPct)} of ${formatPlan(usage.quotaBytes)}` : "No cap set"}
          />
        </div>
      </StudioCard>
      <OffloadCard config={{ ...dpCfg }} snapshot={{ ...snapshot }} lan={lanQ.data} phy={phy} />
    </>
  );

  const inspectorCol = (
    <>
      <StudioCard
        title="Failover"
        badge={<StatusPill tone={!fo ? "neutral" : fo.active ? "warn" : "good"} dot>{!fo ? NO_DATA : fo.active ? "Carrying traffic" : "Standby"}</StatusPill>}
        action={<button type="button" onClick={() => setSheet({ mode: "failover" })} className="og-btn og-btn-sm">Manage failover</button>}
      >
        <QueryErrorBanner title="Failover status unavailable" error={foQ.error} onRetry={() => void foQ.refetch()} className="mb-3" />
        <Rows
          items={[
            ["Decided by", fo?.source ? FAILOVER_SOURCE[fo.source] : null],
            ["Average traffic", formatBitrate(fo?.avgBps)],
            ["Last failover", fo?.lastEpisode ? formatDateTime(fo.lastEpisode.startedAt) : null],
          ]}
        />
      </StudioCard>

      <StudioCard
        title="Radio capacity"
        subtitle="What the radio link can carry right now"
        badge={
          <StatusPill tone={!phy ? "neutral" : phy.preCongestionSignal !== "none" ? "warn" : "good"} dot>
            {phy ? PRE_CONGESTION[phy.preCongestionSignal] ?? phy.preCongestionSignal : NO_DATA}
          </StatusPill>
        }
      >
        <QueryErrorBanner title="Radio capacity unavailable" error={phyQ.error} onRetry={() => void phyQ.refetch()} className="mb-3" />
        <div className="grid grid-cols-2 gap-2.5">
          <MetricTile label="Download limit" value={formatMbps(phy?.dlPhyCeilingMbps)} unit="Mbps" />
          <MetricTile label="Upload limit" value={formatMbps(phy?.ulPhyCeilingMbps)} unit="Mbps" />
          <MetricTile label="In hardware" value={formatPercent(phy?.hwOffloadPct)} hint="Offloaded traffic" />
          <MetricTile
            label="Power left"
            value={phy?.ulPowerHeadroomDb ?? NO_DATA}
            unit={phy?.ulPowerHeadroomDb != null ? "dB" : undefined}
            hint={phy ? `${phy.mimoRank} layers, ${phy.totalBwMhz} MHz` : undefined}
          />
        </div>
      </StudioCard>

      <StudioCard title="Pure-Rust Firewall, DHCP & Routing" subtitle="Rules, addresses and routes for the local network">
        <div className="grid grid-cols-1 gap-2">
          <EdgeLink icon={<Shield className="h-4 w-4 shrink-0 text-accent" aria-hidden />} label="Firewall and port forwards" onClick={() => setEdgeSheet("firewall")} />
          <EdgeLink icon={<Network className="h-4 w-4 shrink-0 text-accent" aria-hidden />} label="LAN addresses and DHCP" onClick={() => setEdgeSheet("dhcp")} />
          <EdgeLink icon={<Cpu className="h-4 w-4 shrink-0 text-accent" aria-hidden />} label="Interfaces, routes and connections" onClick={() => setEdgeSheet("net")} />
        </div>
      </StudioCard>
    </>
  );

  const activeMain = view === "qos" ? <EdgeShaperClatPanel /> : view === "esim" ? <EsimPanel /> : mainCol;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-1 rounded-2xl border border-rule bg-raised/70 p-1.5" role="group" aria-label="Network views">
        {([["overview", "Overview"], ["qos", "Queue and VLANs"], ["esim", "eSIM"]] as const).map(([k, lbl]) => (
          <button key={k} type="button" aria-pressed={view === k} onClick={() => setView(k)} className={`og-btn og-btn-sm ${view === k ? "og-btn-primary" : "og-btn-ghost"}`}>
            {lbl}
          </button>
        ))}
      </div>
      <StudioSplit main={activeMain} inspector={inspectorCol} />
      <DataplaneInspectorSheet
        mode={sheet?.mode ?? null}
        profile={editing}
        mbnProfiles={profQ.data?.mbnProfiles ?? []}
        mbnAutoSel={profQ.data?.mbnAutoSel ?? null}
        dpConfig={dpCfg}
        lanData={lanQ.data}
        wdsProfiles={wdsProfiles}
        onClose={() => setSheet(null)}
      />
      <FirewallDhcpSheet open={edgeSheet != null} initialTab={edgeSheet ?? "firewall"} onClose={() => setEdgeSheet(null)} />
    </div>
  );
}

function EdgeLink({ icon, label, onClick }: { icon: ReactNode; label: string; onClick: () => void }) {
  return (
    <button type="button" onClick={onClick} className="og-btn w-full !justify-between text-left">
      <span className="inline-flex min-w-0 items-center gap-2">{icon}{label}</span>
      <ArrowRight className="h-3.5 w-3.5 shrink-0 text-muted" aria-hidden />
    </button>
  );
}
