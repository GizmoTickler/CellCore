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
  cellLock: { active: boolean; bypassed: boolean; bypassReason: string; pci?: number | null; earfcn?: number | null };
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
  dlLatencyIqm?: number | null;
  ulLatencyIqm?: number | null;
  bufferbloatGrade?: string | null;
  packetLoss?: number | null;
  isp?: string | null;
  serverName?: string | null;
  serverLocation?: string | null;
  externalIp?: string | null;
  engine?: string | null;
  error?: string | null;
  samples?: SpeedtestSample[];
}
