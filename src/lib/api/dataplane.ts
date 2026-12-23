import { apiDeleteJson, apiFetch, apiPostJson, apiPutJson, openApiEventSource } from "./client";
import type { WdsProfileSummary } from "@/types/cellcore";

export interface PhyCapacitySnapshot {
  updatedAtMs: number;
  dlPhyCeilingMbps: number;
  ulPhyCeilingMbps: number;
  isEstimate?: boolean;
  ceilingConfidence?: "high" | "medium" | "low" | "none" | string;
  modelBasis?: "scheduled_mcs" | "channel_sinr_cqi" | "channel_model_idle" | "offline" | string;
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
  rrcState?: "CONNECTED" | "IDLE_CAMPED" | string;
  ulPowerHeadroomDb: number | null;
  ulMaxTxDbm?: number | null;
  ulPowerLimited?: boolean;
  ulCaCarriers?: number;
  ulMimoLayers?: number;
  hwOffloadMode: "ipav5" | "sfe" | "software" | string;
  hwOffloadPct: number | null;
  ipaState?: "ipa_active" | "ipa_dma_ready" | "sw_flowtable" | "sw_routed" | string;
  activeCarriers: number;
  totalBwMhz: number;
  mimoRank: number;
  maxMimoLayers?: number;
  scheduledMimoRank?: number | null;
  dlMcs: number | null;
  ulMcs: number | null;
  scheduledDlMcs?: number | null;
  scheduledUlMcs?: number | null;
  configuredCarriers?: number;
  configuredBwMhz?: number;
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
  direction: "wan_in" | "wan_forward" | "lan_forward" | "wan_out" | string;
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
  ipv6PrefixSharing: boolean;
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
    /** The IPv4 address the carrier gave, and whether the internet can reach it. */
    wanIpv4?: string | null;
    wanIpv4Public?: boolean | null;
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
  ippt: boolean;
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
    keepDnsmasq?: boolean;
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
  /** Who serves the LAN: cellcored, or the system's dnsmasq. */
  server: {
    serving: boolean;
    dnsServers: string[];
    dnsSource: "configured" | "carrier" | "none";
    dnsmasqInstalled: boolean;
    dnsmasqReplaced: boolean;
    dnsmasqKeptBecause: string[];
    conflicts: number;
  };
  ipptStatus: {
    enabled: boolean;
    configuredMac: string;
    learnedMac: string | null;
    wanIpv4: string | null;
    /** The link is down; the device keeps the address it had. */
    wanIpv4Held?: boolean;
  };
}

export const getDataplaneStatus = <T = Record<string, unknown>>() => apiFetch<T>("/api/v1/dataplane/status");
export const getDataplaneProfiles = async <T = Record<string, unknown>>() => {
  const res = await apiFetch<T & { source?: string }>("/api/v1/dataplane/profiles");
  // An empty list because the modem did not answer is not an empty list.
  if (res.source?.startsWith("unavailable")) throw new Error(`The modem did not answer (${res.source.replace(/^unavailable:?\s*/, "") || "no reason given"})`);
  return res;
};
/** A profile in the modem. Without `index` a new one is made; without `password` the stored one stays. */
export interface ModemProfileReq {
  index?: number;
  name: string;
  apn: string;
  pdpType: string;
  auth: string;
  username: string;
  password?: string;
}
export const saveModemProfile = (body: ModemProfileReq) =>
  apiPostJson<{ status: string; profile: WdsProfileSummary | null; note: string | null }>("/api/v1/dataplane/profiles", body);
export const deleteModemProfile = (index: number) =>
  apiDeleteJson<{ status: string; deleted: number }>(`/api/v1/dataplane/profiles/${index}`);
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
export const setFailoverRole = (role: "active" | "standby" | "clear") =>
  apiPostJson<Record<string, unknown>>("/api/v1/failover/role", { role });
export const triggerFailoverRecovery = (action: "wan-restart" | "modem-reset" | "reboot") =>
  apiPostJson<Record<string, unknown>>("/api/v1/failover/recovery", { action });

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
export const confirmDataplaneFirewall = async () => {
  const res = await apiPostJson<{ confirmed?: boolean }>("/api/v1/dataplane/firewall/confirm", {});
  if (res.confirmed === false) throw new Error("The trial had already ended. Check which rules are in use now.");
  return res;
};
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
  /** What the gateway can do with it now; none for tunnels, USB and the like. */
  actions?: Array<"up" | "down" | "renew">;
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

// PHY-Coupled UL Smart Queue (/api/v1/dataplane/shaper)
export interface QdiscInfo {
  ifindex: number;
  kind: string;
  handle: number;
  parent: number;
  bytes: number;
  packets: number;
  drops: number;
  overlimits: number;
  qlen: number;
  backlog: number;
}

export interface UlShaperConfig {
  mode: "off" | "static" | "phy_coupled" | string;
  iface?: string | null;
  staticUlMbps: number;
  minUlMbps: number;
  maxUlMbps: number;
  headroomFactor: number;
  rttInflationMs: number;
  ecn: boolean;
}

export interface UlShaperRuntime {
  active: boolean;
  iface: string | null;
  backend: "cake" | "tbf_fq_codel" | "none" | string;
  targetUlMbps: number;
  appliedUlMbps: number;
  lastPhyCeilingMbps: number;
  lastPreCongestionSignal: string;
  lastRttInflationMs: number | null;
  backedOff: boolean;
  updatedAtMs: number;
  lastError: string | null;
  qdiscs: QdiscInfo[];
}

export interface UlShaperResponse {
  status: string;
  config: UlShaperConfig;
  runtime: UlShaperRuntime;
}

export const getUlShaperStatus = () => apiFetch<UlShaperResponse>("/api/v1/dataplane/shaper");
export const saveUlShaperConfig = (body: UlShaperConfig) =>
  apiPutJson<UlShaperResponse>("/api/v1/dataplane/shaper", body);

// Stateless 464XLAT CLAT (/api/v1/dataplane/clat)
export interface ClatConfig {
  mode: "off" | "auto" | "forced" | string;
  iface: string;
  fallbackNat64Prefix: string;
}

export interface ClatRuntime {
  active: boolean;
  iface: string;
  wanIface: string | null;
  localV4: string | null;
  localV6: string | null;
  nat64Prefix: string | null;
  nat64Source: "pref64" | "rfc7050" | "fallback" | "none" | string;
  mtu: number | null;
  txV4ToV6Packets: number;
  rxV6ToV4Packets: number;
  translateErrors: number;
  updatedAtMs: number;
  lastError: string | null;
}

export interface ClatResponse {
  status: string;
  config: ClatConfig;
  runtime: ClatRuntime;
}

export const getClatStatus = () => apiFetch<ClatResponse>("/api/v1/dataplane/clat");
export const saveClatConfig = (body: ClatConfig) =>
  apiPutJson<ClatResponse>("/api/v1/dataplane/clat", body);

// Multi-PDN 802.1Q VLAN Slices (/api/v1/dataplane/slices*)
export interface PdnSliceConfig {
  id: string;
  name: string;
  enabled: boolean;
  profileIndex: number;
  ipFamily: "ipv4" | "ipv6" | "ipv4v6" | string;
  muxId: number;
  vlanId: number;
  parentIface: "eth0" | "br-lan" | string;
  forwardingMode: "nat" | "ippt" | string;
  ipptMac?: string | null;
  subnetCidr?: string | null;
}

export interface PdnSlicesConfig {
  slices: PdnSliceConfig[];
}

export interface PdnSliceRuntime {
  id: string;
  enabled: boolean;
  vlanIface: string;
  rmnetIface: string;
  routeTable: number;
  rulePriority: number;
  active: boolean;
  vlanUp: boolean;
  bearerState: "connected" | "connecting" | "no_sim_or_rf" | "refused" | "disabled" | "error" | string;
  ipv4?: string | null;
  ipv6?: string | null;
  lastError: string | null;
  updatedAtMs: number;
  rxBytes: number | null;
  txBytes: number | null;
  devices: { mac: string; ip: string; hostname: string; expiresAt: number }[];
}

export interface PdnSlicesResponse {
  status: string;
  config: PdnSlicesConfig;
  runtime: PdnSliceRuntime[];
  /** The main connection's mux ID, which no slice can use. */
  mainMuxId?: number;
}

export interface PdnSliceUpsertResponse {
  status: string;
  slice: PdnSliceConfig;
  runtime: PdnSliceRuntime[];
}

export interface PdnSliceDeleteResponse {
  status: string;
  deleted: string;
  runtime: PdnSliceRuntime[];
}

export const getPdnSlices = () => apiFetch<PdnSlicesResponse>("/api/v1/dataplane/slices");
export const replacePdnSlices = (body: PdnSlicesConfig) =>
  apiPutJson<PdnSlicesResponse>("/api/v1/dataplane/slices", body);
export const upsertPdnSlice = (id: string, body: PdnSliceConfig) =>
  apiPostJson<PdnSliceUpsertResponse>(`/api/v1/dataplane/slices/${encodeURIComponent(id)}`, body);
export const deletePdnSlice = (id: string) =>
  apiDeleteJson<PdnSliceDeleteResponse>(`/api/v1/dataplane/slices/${encodeURIComponent(id)}`);
