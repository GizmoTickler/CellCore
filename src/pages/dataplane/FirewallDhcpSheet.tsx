import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { getDataplaneLan, getNetConnections, getNetInterfaces, getNetNeighbours, getNetRoutes } from "@/lib/api";
import { InspectorSheet, QueryErrorBanner, SegmentedTabs } from "@/components/ui";
import type { ConntrackView } from "@/types/cellcore";
import { FirewallPanel } from "./FirewallPanel";
import { LanDhcpPanel } from "./LanDhcpPanel";
import { NetInterfaces } from "./NetInterfaces";
import { NetTables, type NeighbourRow } from "./NetTables";
import { StaticRoutes } from "./StaticRoutes";

export type FirewallDhcpTab = "firewall" | "dhcp" | "net";

const TABS: Array<{ id: FirewallDhcpTab; label: string }> = [
  { id: "firewall", label: "Firewall" },
  { id: "dhcp", label: "Addresses" },
  { id: "net", label: "Network status" },
];

export function FirewallDhcpSheet({ open, initialTab, onClose }: { open: boolean; initialTab: FirewallDhcpTab; onClose: () => void }) {
  const [tab, setTab] = useState<FirewallDhcpTab>(initialTab);
  useEffect(() => {
    if (open) setTab(initialTab);
  }, [open, initialTab]);

  const enabled = open && tab === "net";
  const lanQ = useQuery({ queryKey: ["dataplane-lan"], queryFn: getDataplaneLan, enabled });
  const ifQ = useQuery({ queryKey: ["net-if"], queryFn: () => getNetInterfaces(), enabled, refetchInterval: 10_000 });
  const rtQ = useQuery({ queryKey: ["net-rt"], queryFn: () => getNetRoutes(), enabled });
  const nbQ = useQuery({ queryKey: ["net-nb"], queryFn: () => getNetNeighbours<{ neighbours?: NeighbourRow[] }>(), enabled });
  const cnQ = useQuery({ queryKey: ["net-cn"], queryFn: () => getNetConnections<ConntrackView>(), enabled });
  const failed = [
    ["Interfaces unavailable", ifQ] as const,
    ["Static routes unavailable", lanQ] as const,
    ["Kernel routes unavailable", rtQ] as const,
    ["Neighbours unavailable", nbQ] as const,
    ["Connections unavailable", cnQ] as const,
  ].filter(([, q]) => q.error);

  return (
    <InspectorSheet open={open} onClose={onClose} title="Firewall, addresses and routes" subtitle="Everything between the LAN and the cellular link" widthClass="md:w-[580px] lg:w-[680px]">
      <SegmentedTabs className="mb-4" options={TABS} value={tab} onChange={setTab} ariaLabel="Section" />
      {tab === "firewall" && <FirewallPanel />}
      {tab === "dhcp" && <LanDhcpPanel />}
      {tab === "net" && (
        <div className="space-y-3 text-xs">
          {failed.map(([title, q]) => <QueryErrorBanner key={title} title={title} error={q.error} onRetry={() => void q.refetch()} />)}
          <NetInterfaces interfaces={ifQ.data?.interfaces} />
          {lanQ.data?.config && <StaticRoutes routes={lanQ.data.config.staticRoutes} />}
          <NetTables routes={rtQ.data?.ipv4 ? rtQ.data : undefined} neighbours={nbQ.data?.neighbours} conntrack={cnQ.data} />
        </div>
      )}
    </InspectorSheet>
  );
}
