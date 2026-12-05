import { Suspense, lazy, useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { RefreshCw } from "lucide-react";
import { apiFetch } from "../lib/api";
import { useToastStore } from "../stores/toast-store";
import { navigate, useRouteStore, useSubRoute } from "../stores/route-store";
import type { DataUsageState } from "../types/cellcore";
import { Button, PageHeader, QueryErrors, Skeleton } from "../components/ui";
import type { NetMutator, NetworkLanResponse } from "./network/shared";
import { LanView } from "./network/LanView";
import { PolicyView } from "./network/PolicyView";
import { UsageView } from "./network/UsageView";

const DataPlaneView = lazy(() => import("./network/DataPlaneView").then((m) => ({ default: m.DataPlaneView })));
const WarpView = lazy(() => import("./network/WarpView").then((m) => ({ default: m.WarpView })));
const TailscaleView = lazy(() => import("./network/TailscaleView").then((m) => ({ default: m.TailscaleView })));

const TABS = ["lan", "policy", "usage", "dataplane", "warp", "tailscale"] as const;
type Tab = (typeof TABS)[number];

export function NetworkPage() {
  const qc = useQueryClient();
  const push = useToastStore((s) => s.push);
  const [tab] = useSubRoute<Tab>("/network", TABS, "lan");
  // Legacy & convenience aliases: #/network/vpn -> tailscale; #/network/cloudflare or #/network/tunnel -> warp.
  const rawSub = useRouteStore((s) => s.sub);
  useEffect(() => {
    if (rawSub === "vpn") navigate("/network", "tailscale");
    else if (rawSub === "cloudflare" || rawSub === "tunnel") navigate("/network", "warp");
  }, [rawSub]);
  const [busy, setBusy] = useState<string | null>(null);

  const lanQuery = useQuery({
    queryKey: ["network-lan"],
    queryFn: () => apiFetch<NetworkLanResponse>("/api/v1/network/lan"),
    enabled: tab === "lan" || tab === "policy",
    refetchInterval: tab === "lan" || tab === "policy" ? 20000 : false,
  });

  const usageQuery = useQuery({
    queryKey: ["network-data-usage"],
    queryFn: () => apiFetch<DataUsageState>("/api/v1/network/data-usage"),
    enabled: tab === "usage",
    refetchInterval: tab === "usage" ? 30000 : false,
  });

  async function mutateNetwork(actionTag: string, payload: Record<string, unknown>, okMsg: string): Promise<boolean> {
    setBusy(actionTag);
    try {
      await apiFetch("/api/v1/network/lan", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      push(okMsg, "success");
      await qc.invalidateQueries({ queryKey: ["network-lan"] });
      return true;
    } catch (e) {
      push("Network update failed", "error", e instanceof Error ? e.message : undefined);
      return false;
    } finally {
      setBusy(null);
    }
  }

  const net: NetMutator = { busy, mutate: mutateNetwork };
  const d = lanQuery.data;
  const fetching = tab === "usage" ? usageQuery.isFetching : lanQuery.isFetching;
  const standaloneTab = tab === "warp" || tab === "tailscale" || tab === "dataplane";

  return (
    <div>
      <PageHeader
        section="/network"
        sub={tab}
        actions={
          !standaloneTab && (
            <Button variant="secondary" size="sm" loading={fetching} onClick={() => (tab === "usage" ? usageQuery.refetch() : lanQuery.refetch())}>
              {!fetching && <RefreshCw className="h-3.5 w-3.5" aria-hidden />}
              Refresh
            </Button>
          )
        }
      />

      <QueryErrors
        className="mt-4"
        queries={tab === "usage" ? [["data usage", usageQuery]] : tab === "lan" || tab === "policy" ? [["LAN settings", lanQuery]] : []}
      />
      {tab === "lan" && <LanView d={d} loading={lanQuery.isLoading} net={net} />}
      {tab === "policy" && <PolicyView d={d} net={net} />}
      {tab === "usage" && <UsageView usage={usageQuery.data ?? null} loading={usageQuery.isLoading} />}
      {tab === "dataplane" && (
        <Suspense fallback={<ViewSkeleton />}>
          <DataPlaneView />
        </Suspense>
      )}
      {tab === "warp" && (
        <Suspense fallback={<ViewSkeleton />}>
          <WarpView />
        </Suspense>
      )}
      {tab === "tailscale" && (
        <Suspense fallback={<ViewSkeleton />}>
          <TailscaleView />
        </Suspense>
      )}
    </div>
  );
}

/** Shown while a lazily loaded view's code arrives: a heading-sized block and a body block. */
function ViewSkeleton() {
  return (
    <div className="space-y-4 py-6" aria-busy="true" aria-label="Loading">
      <Skeleton className="h-4 w-40" />
      <Skeleton className="h-40 w-full" />
    </div>
  );
}
