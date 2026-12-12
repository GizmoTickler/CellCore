import { apiDeleteJson, apiFetch, apiPostJson, apiPutJson, openApiEventSource } from "./client";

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

export interface PortForward {
  id: string;
  name: string;
  enabled: boolean;
  proto: "tcp" | "udp" | "both" | string;
  srcCidr?: string | null;
  externalPort: string;
  internalIp: string;
  internalPort?: string | null;
}

export interface FirewallRule {
  id: string;
  name: string;
  enabled: boolean;
  direction: "wan_in" | "lan_forward" | "wan_out" | string;
  proto: "tcp" | "udp" | "both" | "icmp" | "icmpv6" | "any" | string;
  srcCidr?: string | null;
  dstCidr?: string | null;
  dstPort?: string | null;
  action: "accept" | "drop" | "reject" | string;
}

export interface FirewallConfig {
  enabled: boolean;
  wanDefaultDrop: boolean;
  lanSafeGuard: boolean;
  sshAllowLan: boolean;
  sshPort: number;
  tcpMssClamp: boolean;
  natMasquerade: boolean;
  dmzIp: string | null;
  hwOffloadMode: "ipa" | "software" | "none" | string;
  portForwards: PortForward[];
  rules: FirewallRule[];
}

export interface FirewallRevertStatus {
  pending: boolean;
  expiresAt: number | null;
  remainingSecs: number;
}

export interface FirewallResponse {
  status: string;
  config: FirewallConfig;
  runtime: {
    ipptActive: boolean;
    ipaOffloadActive: boolean;
    softwareFlowtableActive: boolean;
  };
  revert: FirewallRevertStatus;
}

export interface StaticRouteEntry {
  id: string;
  name: string;
  target: string;
  gateway?: string | null;
  interface?: string | null;
  metric?: number | null;
  enabled: boolean;
}

export interface DhcpReservation {
  id: string;
  mac: string;
  ip: string;
  hostname: string;
}

export interface DhcpLease {
  mac: string;
  ip: string;
  hostname: string;
  expiresAt: number;
}

export interface LanNetworkConfig {
  lanIface: string;
  lanIp: string;
  lanPrefix: number;
  dnsServers: string[];
  staticRoutes: StaticRouteEntry[];
  dhcp: {
    enabled: boolean;
    startIp: string;
    endIp: string;
    leaseSecs: number;
    dnsServers: string[];
    domain: string;
    reservations: DhcpReservation[];
  };
  ippt: {
    enabled: boolean;
    mac: string;
    leaseSecs: number;
  };
}

export interface LanResponse {
  status: string;
  config: LanNetworkConfig;
  leases: DhcpLease[];
  ipptStatus: {
    enabled: boolean;
    configuredMac: string;
    learnedMac: string | null;
    wanIpv4: string | null;
  };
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

// Pure-Rust atomic nftables firewall (/api/v1/dataplane/firewall*)
export const getDataplaneFirewall = () => apiFetch<FirewallResponse>("/api/v1/dataplane/firewall");
export const saveDataplaneFirewall = (body: FirewallConfig & { safeApply?: boolean; revertSecs?: number }) =>
  apiPutJson<FirewallResponse>("/api/v1/dataplane/firewall", body);
export const upsertPortForward = (pf: PortForward) =>
  apiPostJson<Record<string, unknown>>("/api/v1/dataplane/firewall/port-forwards", pf);
export const deletePortForward = (id: string) =>
  apiDeleteJson<Record<string, unknown>>(`/api/v1/dataplane/firewall/port-forwards/${encodeURIComponent(id)}`);
export const upsertFirewallRule = (rule: FirewallRule) =>
  apiPostJson<Record<string, unknown>>("/api/v1/dataplane/firewall/rules", rule);
export const deleteFirewallRule = (id: string) =>
  apiDeleteJson<Record<string, unknown>>(`/api/v1/dataplane/firewall/rules/${encodeURIComponent(id)}`);
export const confirmDataplaneFirewall = () => apiPostJson<Record<string, unknown>>("/api/v1/dataplane/firewall/confirm", {});
export const revertDataplaneFirewall = () => apiPostJson<Record<string, unknown>>("/api/v1/dataplane/firewall/revert", {});

// Pure-Rust LAN / Static Routes / Embedded DHCPv4 / Dynamic-MAC IPPT (/api/v1/dataplane/lan*)
export const getDataplaneLan = () => apiFetch<LanResponse>("/api/v1/dataplane/lan");
export const saveDataplaneLan = (cfg: LanNetworkConfig) =>
  apiPutJson<Record<string, unknown>>("/api/v1/dataplane/lan", cfg);
export const upsertLanStaticRoute = (route: StaticRouteEntry) =>
  apiPostJson<Record<string, unknown>>("/api/v1/dataplane/lan/static-routes", route);
export const deleteLanStaticRoute = (id: string) =>
  apiDeleteJson<Record<string, unknown>>(`/api/v1/dataplane/lan/static-routes/${encodeURIComponent(id)}`);
export const upsertLanReservation = (res: DhcpReservation) =>
  apiPostJson<Record<string, unknown>>("/api/v1/dataplane/lan/reservations", res);
export const deleteLanReservation = (id: string) =>
  apiDeleteJson<Record<string, unknown>>(`/api/v1/dataplane/lan/reservations/${encodeURIComponent(id)}`);
export const promoteLanLease = (body: { mac: string; hostname?: string }) =>
  apiPostJson<Record<string, unknown>>("/api/v1/dataplane/lan/leases/promote", body);
export const resetIpptLearnedMac = () =>
  apiPostJson<Record<string, unknown>>("/api/v1/dataplane/lan/ippt/reset-mac", {});

export interface NetInterface {
  name: string;
  up: boolean;
  proto: string;
  device: string;
  l3Device: string;
  uptime: number;
  ipv4: string[];
  ipv6: string[];
  dns: string[];
  rxBytes: number | null;
  txBytes: number | null;
  rxPackets?: number | null;
  txPackets?: number | null;
}

export interface NetInterfacesResponse {
  interfaces: NetInterface[];
}

export interface NetInterfaceActionReq {
  name: string;
  action: "up" | "down" | "renew";
  confirm?: string;
}

export interface NetRoute {
  kind: string;
  dst: string;
  via: string | null;
  dev: string | null;
  table: string;
  proto: string | null;
  scope: string | null;
  src: string | null;
  metric: number | null;
  mtu: string | null;
  flags: string[];
}

export interface NetRoutesResponse {
  ipv4: NetRoute[];
  ipv6: NetRoute[];
  rules: string[];
}

// Pure-Rust kernel netstat (/proc + netlink)
export const getNetInterfaces = <T = NetInterfacesResponse>() => apiFetch<T>("/api/v1/admin/network/interfaces");
export const runNetInterfaceAction = (body: NetInterfaceActionReq) =>
  apiPostJson<Record<string, unknown>>("/api/v1/admin/network/interfaces/action", body);
export const getNetRoutes = <T = NetRoutesResponse>() => apiFetch<T>("/api/v1/admin/network/routes");
export const getNetNeighbours = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/admin/network/neighbours");
export const getNetConnections = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/admin/network/connections");
