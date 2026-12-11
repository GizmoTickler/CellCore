import { apiDeleteJson, apiFetch, apiPostJson, openApiEventSource } from "./client";

export interface PhyCapacitySnapshot {
  updatedAtMs: number;
  dlPhyCeilingMbps: number;
  ulPhyCeilingMbps: number;
  preCongestionSignal:
    | "none"
    | "scc_deactivated"
    | "mimo_rank_drop"
    | "ul_power_limited"
    | "sinr_collapse"
    | "thermal_throttle"
    | string;
  rrcCampPosture:
    | "idle_lte_anchor_5g_ready"
    | "active_5g_endc"
    | "active_5g_sa"
    | "lte_only"
    | "offline"
    | string;
  ulPowerHeadroomDb: number | null;
  hwOffloadMode: "ipav5" | "sfe" | "software" | string;
  hwOffloadPct: number | null;
  activeCarriers: number;
  totalBwMhz: number;
  mimoRank: number;
  dlMcs: number | null;
  ulMcs: number | null;
  dlBlerPct: number | null;
  sinrDb: number | null;
}

export const getDataplaneStatus = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/dataplane/status");
export const getDataplaneProfiles = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/dataplane/profiles");
export const saveDataplaneConfig = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/dataplane/config", body);
export const reconnectDataplane = (body: Record<string, unknown> = {}) => apiPostJson<Record<string, unknown>>("/api/v1/dataplane/reconnect", body);
export const getPhyCapacity = () => apiFetch<PhyCapacitySnapshot>("/api/v1/dataplane/phy-capacity");
export const streamPhyCapacity = () => openApiEventSource("/api/v1/dataplane/phy-capacity/stream");
export const triggerRrcWake = () => apiPostJson<Record<string, unknown>>("/api/v1/dataplane/rrc-wake", {});

export const getNetworkLan = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/network/lan");
export const saveNetworkLan = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/network/lan", body);

export const getDataUsage = <T = Record<string, unknown>>(params = "") =>
  apiFetch<T>(`/api/v1/network/data-usage${params}`);
export const saveDataUsage = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/network/data-usage", body);
export const resetDataUsage = (body?: Record<string, unknown>) => apiDeleteJson<Record<string, unknown>>("/api/v1/network/data-usage", body);
export const getDataUsageCycle = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/network/data-usage/cycle");
export const saveDataUsageAlerts = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/network/data-usage/alerts", body);

export const getFailover = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/failover");
export const saveFailoverConfig = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/failover/config", body);

// Admin networking, firewall, DHCP, mwan3
export const getFirewall = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/admin/firewall");
export const saveFirewallZone = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/admin/firewall/zone", body);
export const saveFirewallForwarding = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/admin/firewall/forwarding", body);
export const deleteFirewallForwarding = (body: Record<string, unknown>) => apiDeleteJson<Record<string, unknown>>("/api/v1/admin/firewall/forwarding", body);
export const saveFirewallRedirect = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/admin/firewall/redirect", body);
export const deleteFirewallRedirect = (body: Record<string, unknown>) => apiDeleteJson<Record<string, unknown>>("/api/v1/admin/firewall/redirect", body);
export const saveFirewallRule = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/admin/firewall/rule", body);
export const deleteFirewallRule = (body: Record<string, unknown>) => apiDeleteJson<Record<string, unknown>>("/api/v1/admin/firewall/rule", body);
export const confirmFirewall = (token: string) => apiPostJson<Record<string, unknown>>("/api/v1/admin/firewall/confirm", { token });
export const revertFirewall = (token: string) => apiPostJson<Record<string, unknown>>("/api/v1/admin/firewall/revert", { token });

export const getMwan3 = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/admin/mwan3");
export const getNetInterfaces = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/admin/network/interfaces");
export const runNetInterfaceAction = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/admin/network/interfaces/action", body);
export const getNetRoutes = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/admin/network/routes");
export const getNetStaticRoutes = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/admin/network/static-routes");
export const saveNetStaticRoute = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/admin/network/static-route", body);
export const deleteNetStaticRoute = (body: Record<string, unknown>) => apiDeleteJson<Record<string, unknown>>("/api/v1/admin/network/static-route", body);
export const getNetNeighbours = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/admin/network/neighbours");
export const getNetConnections = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/admin/network/connections");

export const getDhcp = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/admin/dhcp");
export const saveDhcpHost = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/admin/dhcp/host", body);
export const deleteDhcpHost = (body: Record<string, unknown>) => apiDeleteJson<Record<string, unknown>>("/api/v1/admin/dhcp/host", body);
export const saveDhcpDomain = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/admin/dhcp/domain", body);
export const deleteDhcpDomain = (body: Record<string, unknown>) => apiDeleteJson<Record<string, unknown>>("/api/v1/admin/dhcp/domain", body);
export const saveDhcpDnsmasq = (body: Record<string, unknown>) => apiPostJson<Record<string, unknown>>("/api/v1/admin/dhcp/dnsmasq", body);
