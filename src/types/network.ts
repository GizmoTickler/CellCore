export interface TrafficDirectionStats {
  bytesTotal?: number;
  bytes_total?: number;
  bps: number;
  packetsPerSec?: number;
  packets_per_sec?: number;
}

export interface TrafficInterfaceStats {
  name: string;
  state: string;
  rx: TrafficDirectionStats;
  tx: TrafficDirectionStats;
}

export interface TrafficHistoryPoint {
  ts: number;
  rxBps: number;
  txBps: number;
}

export interface DailyUsageEntry {
  date: string;
  rxBytes: number;
  txBytes: number;
}

export interface MonthlyUsageEntry {
  month: string;
  rxBytes: number;
  txBytes: number;
}

export interface DataUsageSummary {
  todayRx: number;
  todayTx: number;
  monthRx: number;
  monthTx: number;
}

export interface DataUsageState {
  billingCycleDay: number;
  quotaBytes: number | null;
  lastIface: string;
  lastRawRx: number;
  lastRawTx: number;
  daily: DailyUsageEntry[];
  monthly: MonthlyUsageEntry[];
  usageSummary?: DataUsageSummary;
}

export interface OverviewPulse {
  linkWatch: { enabled: boolean; state: string; retry: number };
  cellLock: { active: boolean; saved?: boolean; bypassed: boolean; bypassReason: string; pci?: number | null; earfcn?: number | null };
  dsp: { tmdThrottling: boolean; sarState: number };
  warp: { mode: string; usable: boolean };
  tailscale: { enabled: boolean; running: boolean; loggedIn: boolean };
  cloudflared: { enabled: boolean; running: boolean; haConnections: number };
}

export interface PingPoint {
  timestamp: string;
  ts: number;
  host: string;
  latency: number;
  packetLoss?: number;
  packet_loss?: number;
  ok: boolean;
}

export interface SpeedtestSample {
  ts: number;
  phase: string;
  mbps: number;
  latencyIqm?: number | null;
}

export interface SpeedtestRfSnapshot {
  rat: string;
  band: string;
  pci?: number | null;
  caCount: number;
  caBandwidthMhz: number;
  rsrp?: number | null;
  sinr?: number | null;
}

export interface SpeedtestRun {
  id: string;
  timestamp: string;
  ts: number;
  downloadMbps: number;
  uploadMbps: number;
  /** Slowest and fastest second; runs before 6.1.0 have none. */
  downloadLowMbps?: number | null;
  downloadHighMbps?: number | null;
  uploadLowMbps?: number | null;
  uploadHighMbps?: number | null;
  pingMs: number;
  jitterMs: number;
  packetLoss?: number | null;
  dlLatencyIqm?: number | null;
  ulLatencyIqm?: number | null;
  bufferbloatGrade: string;
  isp?: string | null;
  serverId?: number | null;
  serverName?: string | null;
  serverLocation?: string | null;
  externalIp?: string | null;
  resultUrl?: string | null;
  engine?: string | null;
  rf?: SpeedtestRfSnapshot | null;
}

export interface SpeedtestLiveState {
  running: boolean;
  phase: "idle" | "starting" | "servers" | "ping" | "download" | "upload" | "complete" | "stopped" | "error";
  progress: number;
  pingMs: number | null;
  jitterMs: number | null;
  downloadMbps: number | null;
  uploadMbps: number | null;
  downloadLowMbps?: number | null;
  downloadHighMbps?: number | null;
  uploadLowMbps?: number | null;
  uploadHighMbps?: number | null;
  dlLatencyIqm?: number | null;
  ulLatencyIqm?: number | null;
  bufferbloatGrade?: string | null;
  packetLoss?: number | null;
  isp?: string | null;
  serverName?: string | null;
  serverLocation?: string | null;
  externalIp?: string | null;
  resultUrl?: string | null;
  engine?: string | null;
  error?: string | null;
  samples?: SpeedtestSample[];
}

/** `config` of `GET /api/v1/dataplane/status`. */
export interface DataplaneConfigView {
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
  ipptDevType: "eth0" | "eth1" | "usb" | "any";
  ipptSkipNat: boolean;
  ipptVlan: number;
  manageDns: boolean;
  ipv6PrefixSharing: boolean;
  preserveIpaOffload: boolean;
  kernelTuning: "default" | "high-throughput";
  sfeFastpath: boolean;
  flowOffload: boolean;
  dmzIp: string | null;
}

export interface WdsRuntimeSettings {
  ipv4Addr?: string | null;
  ipv4Gateway?: string | null;
  ipv4PrefixLen?: number | null;
  ipv4Dns1?: string | null;
  ipv4Dns2?: string | null;
  ipv6Addr?: string | null;
  ipv6PrefixLen?: number | null;
  ipv6Gateway?: string | null;
  ipv6Dns1?: string | null;
  ipv6Dns2?: string | null;
  mtu?: number | null;
}

/** One address family of the cellular data session. */
export interface WdsFamilySnapshot {
  /** "connected", "disconnected", "backoff", "observed", or empty before the first pass. */
  state: string;
  handle?: number | null;
  runtime?: WdsRuntimeSettings | null;
  lastError?: string | null;
}

/** The parts of the dataplane `snapshot` the console reads. */
/** What cellcored announces to LAN devices for IPv6 (native mode). */
export interface LanRaStatus {
  active: boolean;
  prefix: string | null;
  sent: number;
  solicitations: number;
  lastSentAt: number | null;
  lastError: string | null;
}

export interface DataplaneSnapshotView {
  updatedAt?: number;
  supervisorState?: string;
  wdsV4?: WdsFamilySnapshot;
  wdsV6?: WdsFamilySnapshot;
  v4Usable?: boolean | null;
  v6Usable?: boolean | null;
  v4ProbeFailures?: number;
  v6ProbeFailures?: number;
  reconnectAttempts?: number;
  lanRa?: LanRaStatus;
  appliedDns?: string[];
  wdsTxDrops?: number | null;
  wdsRxDrops?: number | null;
  wdsTxOverflows?: number | null;
  wdsRxOverflows?: number | null;
  warnings?: string[];
  kernel?: { tuningWarnings?: string[] } & Record<string, unknown>;
}

/** One modem data profile of `GET /api/v1/dataplane/profiles`. */
export interface WdsProfileSummary {
  index: number;
  name: string;
  pdpType: string | null;
  apn: string;
  username: string;
  auth: string | null;
  hasPassword: boolean;
  cid: number | null;
}

export interface MpdnRuleView {
  slot: number;
  apnSlot: number;
  vlanId: number;
  mode: string;
  mac: string;
}

/** `GET /api/v1/network/lan`. */
export interface NetworkLanView {
  lanIp?: { gatewayIp?: string; netmask?: string; poolStart?: string; poolEnd?: string } | null;
  mpdnRules?: MpdnRuleView[];
  arpClients?: Array<{ ip: string; mac: string; hostname?: string | null }>;
  ethSupportedSpeeds?: string[];
  ethLink?: { currentLimit?: string; actualSpeed?: string | null; supportedSpeeds?: string[] };
  ttl?: { enabled: boolean; ttl: number; hl: number };
  mtu?: { enabled: boolean; value: number };
  dns?: { uciOption?: string; custom?: string[] | null };
}

export interface ConntrackEntry {
  family?: string;
  proto: string;
  state: string | null;
  ttl: number;
  src: string;
  dst: string;
  sport: number | null;
  dport: number | null;
  replySrc?: string;
  bytes: number;
}

/** `GET /api/v1/admin/network/connections`. */
export interface ConntrackView {
  count: number;
  max: number | null;
  parsed: number;
  truncated: boolean;
  byProto: Record<string, number>;
  topTalkers: Array<{ address: string; flows: number; bytes: number }>;
  connections: ConntrackEntry[];
  /** False when the kernel does not count bytes per flow; byte figures are then meaningless. */
  accounting: boolean;
}
