import type {
  AntennaAlignState,
  ModemSnapshot,
  SignalHistoryPoint,
} from "./radio";
import type {
  DataUsageState,
  DataUsageSummary,
  PingPoint,
  SpeedtestLiveState,
  SpeedtestRun,
  TrafficHistoryPoint,
  TrafficInterfaceStats,
} from "./network";

export interface AuthStateResponse {
  status?: string;
  authenticated?: boolean;
  state?: "valid" | "invalid" | "success" | "failed";
  csrfToken?: string;
  version?: string;
  message?: string;
  error?: string;
  /** Signed-in answers only: the first-run guide is due. */
  setupRequired?: boolean;
  /** Signed-in answers only: the daemon runs in safe mode. */
  safeMode?: boolean;
}

export type AppRoute = "/" | "/radio" | "/aim" | "/network" | "/tunnels" | "/appliance" | "/login";

export interface MemoryTelemetry {
  total: number;
  used: number;
  available: number;
  percent: number;
  timestamp: string;
}

export interface UptimeTelemetry {
  uptimeSeconds?: number;
  uptimeFormatted?: string;
  isConnected?: boolean;
  disconnectCount?: number;
  uptime_seconds?: number;
  uptime_formatted?: string;
  is_connected?: boolean;
  disconnect_count?: number;
  last_disconnect?: number;
  timestamp?: number | string;
}

export interface ReconcileReport {
  timestamp: number;
  actions: string[];
  warnings: string[];
  pcieAspm: string;
  autosleep: string;
  conntrackHashsize: number;
  conntrackMax: number;
  usbUdc: string;
}

export interface SystemInternals {
  conntrackCount: number;
  conntrackMax: number;
  conntrackHashsize: number;
  pcieAspm: string;
  autosleep: string;
  bootSlot: string;
  usrdataTotalBytes: number;
  usrdataUsedBytes: number;
  usrdataAvailBytes: number;
  usbUdc: string;
  usbController: string;
  usbAdbPresent: boolean;
  mwan3Running: boolean;
  keepAliveEnabled: boolean;
  ethSpeed: string;
  cloudflaredPresent?: boolean;
  cloudflaredUp?: boolean;
  cloudflaredHaConnections?: number | null;
  cloudflaredRunning?: boolean;
  lastReconcile?: ReconcileReport | null;
}

export interface DaemonSettings {
  temperatureUnit: "celsius" | "fahrenheit";
  measurementUnit: "mi" | "km";
  httpsRedirect: boolean;
  pingEnabled: boolean;
  pingHost: string;
  pingIntervalSec: number;
  keepAliveEnabled: boolean;
  ethLinkSpeed: string;
  ttlValue?: number | null;
  hlValue?: number | null;
  mtuValue?: number | null;
  customDns?: string[] | null;
  scheduledRebootEnabled: boolean;
  scheduledRebootTime: string;
  scheduledRebootDays: string[];
  quecwatchEnabled: boolean;
  quecwatchTarget: string;
  quecwatchIntervalSec: number;
  quecwatchFailures: number;
  quecwatchMaxRetries: number;
  quecwatchConnectionRefresh: boolean;
  quecwatchAutoSimFailover: boolean;
  preferredSimSlot?: number;
  simFailbackMins?: number;
  quecwatchHighLatency: boolean;
  quecwatchLatencyCeiling: number;
  cellLockSchedEnabled: boolean;
  cellLockStartTime: string;
  cellLockEndTime: string;
  cellLockLte: string;
  cellLockNr5g: string;
  cellLockLtePersist: boolean;
  cellLockNr5gPersist: boolean;
  cellLockDeadmanEnabled?: boolean;
  cellLockDeadmanSecs?: number;
  antennaLabels?: string[];
}

/**
 * One message as returned by the SMS inbox endpoint (daemon `sms::SmsMessage`, camelCase).
 * A concatenated message is reassembled by the daemon: `indices` lists every SIM storage slot it
 * occupies, and deleting takes `{ indices: number[] }`. `timestamp` is "YYYY-MM-DD hh:mm:ss", or ""
 * when the PDU carried no valid time stamp.
 */
export interface SmsMessage {
  indices: number[];
  sender: string;
  timestamp: string;
  text: string;
  reference?: string | null;
  totalParts: number;
  receivedParts: number;
  rawPdu?: string;
  /** `uim` (SIM) or `nv` (modem); a delete sends it back so the right copy goes. */
  storage?: string;
  transport?: string;
}

export interface BootstrapPayload {
  version: string;
  modem: ModemSnapshot;
  signalHistory: {
    rsrp: SignalHistoryPoint[];
    sinr: SignalHistoryPoint[];
  };
  rsrqHistory?: SignalHistoryPoint[];
  traffic: {
    primaryIface: string;
    lanIface: string;
    interfaces: TrafficInterfaceStats[];
    history: TrafficHistoryPoint[];
  };
  dataUsage: DataUsageState;
  pingHistory: PingPoint[];
  memory: MemoryTelemetry;
  deviceUptime: UptimeTelemetry;
  sessionUptime: UptimeTelemetry;
  internals: SystemInternals;
  speedtest: SpeedtestLiveState;
  speedtestHistory: SpeedtestRun[];
  settings: DaemonSettings;
  antennaAlign: AntennaAlignState;
  alerts: Array<{ type: string; message: string; timestamp: string }>;
  /** The radio change on trial (docs/SAFETY.md); null when none. Absent on older daemons. */
  pendingRevert?: unknown;
  /** The first-run guide is due (the gateway's marker on flash). */
  setupRequired?: boolean;
  /** `{ active, abnormalExits, threshold, windowSecs, heldForUpgrade }`. */
  safeMode?: unknown;
}

export interface WsStoreState {
  status: "connecting" | "connected" | "disconnected" | "error";
  lastFrameAt: number | null;
  /** True when the socket looks open but no telemetry frame arrived for STALE_AFTER_MS. */
  stale: boolean;
  version: string;
  modem: ModemSnapshot | null;
  signalHistory: {
    rsrp: SignalHistoryPoint[];
    sinr: SignalHistoryPoint[];
  };
  rsrqHistory: SignalHistoryPoint[];
  traffic: {
    primaryIface: string;
    primaryState: string;
    rxBps: number;
    txBps: number;
    rxPps: number;
    txPps: number;
    rxTotalBytes: number;
    txTotalBytes: number;
    lanIface: string;
    lanState: string;
    lanRxBps: number;
    lanTxBps: number;
    lanRxTotalBytes: number;
    lanTxTotalBytes: number;
    interfaces: TrafficInterfaceStats[];
    history: TrafficHistoryPoint[];
  };
  dataUsage: DataUsageState | null;
  usageSummary: DataUsageSummary | null;
  ping: PingPoint | null;
  pingHistory: PingPoint[];
  memory: MemoryTelemetry | null;
  sessionUptime: UptimeTelemetry | null;
  deviceUptime: UptimeTelemetry | null;
  internals: SystemInternals | null;
  settings: DaemonSettings | null;
  speedtest: SpeedtestLiveState;
  speedtestHistory: SpeedtestRun[];
  antennaAlign: AntennaAlignState | null;
  alerts: Array<{ type: string; message: string; timestamp: string }>;
  hydrated: boolean;
  /** The socket was closed on purpose because the tab is hidden; it resumes when visible. */
  paused: boolean;
  connect: () => void;
  disconnect: () => void;
  hydrateBootstrap: (opts?: { speculative?: boolean }) => Promise<void>;
  refreshSpeedtestHistory: () => Promise<void>;
  sendWsCommand: (payload: Record<string, unknown>) => void;
  setAntennaAlign: (align: AntennaAlignState) => void;
  setInternals: (internals: SystemInternals) => void;
  setDataUsage: (usage: DataUsageState) => void;
  setSettings: (settings: DaemonSettings) => void;
  resetSpeedtest: () => void;
  dismissAlert: (index: number) => void;
  clearAlerts: () => void;
}

export type FirmwareAbSlot = "_a" | "_b";
export type FirmwareAbScope = "rootfs" | "baseband" | "full";

export interface FirmwareAbRciInfo {
  selectedSet?: number | null;
  trialBootEnable?: number | null;
  trialBootMaxAttempts?: number | null;
  trialBootFailedAttempts?: number | null;
  imageSetToBoot?: number | null;
  raw?: string;
}

export interface FirmwareAbPersistedState {
  status: string;
  lastFlashTs?: number | null;
  previousSlot?: FirmwareAbSlot | null;
  targetSlot?: FirmwareAbSlot | null;
  scope?: FirmwareAbScope | null;
  sourceName?: string | null;
  projectName?: string | null;
  partitionsFlashed: string[];
  verifiedOnBoot: boolean;
  message?: string | null;
  log: string[];
}

export interface FirmwareAbJobProgress {
  running: boolean;
  dryRun: boolean;
  phase: string;
  currentPartition?: string | null;
  completed: number;
  total: number;
  startedAt?: number | null;
  finishedAt?: number | null;
  ok?: boolean | null;
  error?: string | null;
  log: string[];
}

export interface FirmwareAbStatus {
  supported: boolean;
  unsupportedReason?: string | null;
  totalMtds: number;
  abBaseCount: number;
  activeSlot?: FirmwareAbSlot | null;
  inactiveSlot?: FirmwareAbSlot | null;
  slotAUnbootable?: boolean | null;
  slotBUnbootable?: boolean | null;
  trialBootActive?: boolean | null;
  rci?: FirmwareAbRciInfo | null;
  projectName?: string | null;
  projectRev?: string | null;
  tmpAvailMib?: number | null;
  abUpdaterEnabled?: boolean;
  mirrorCopyEnabled?: boolean;
  job: FirmwareAbJobProgress;
  lastState: FirmwareAbPersistedState;
}

export interface StagedFirmwareFile {
  path: string;
  name: string;
  sizeBytes: number;
  mtimeSecs: number;
}

export interface FirmwareUploadResponse {
  ok: boolean;
  path: string;
  sizeBytes: number;
  sha256: string;
}

export interface FirmwareAbWsPayload {
  channel: "ab_flash";
  job: FirmwareAbJobProgress;
}

export interface FirmwareAbPlannedPartition {
  baseLabel: string;
  targetPartition: string;
  mtdNum: number;
  mtdSize: number;
  erasesize: number;
  zipRelpath: string;
  expectedMd5?: string | null;
  isUbi: boolean;
  fileSize?: number | null;
}

export interface FirmwareAbFlashPlan {
  activeSlot: FirmwareAbSlot;
  targetSlot: FirmwareAbSlot;
  scope: FirmwareAbScope;
  projectName?: string | null;
  deviceProjectName?: string | null;
  deviceProjectRev?: string | null;
  partitions: FirmwareAbPlannedPartition[];
  warnings: string[];
}

export interface FirmwareAbInspectReport {
  sourcePath: string;
  sourceKind: string;
  rawprogramFile: string;
  md5Entries: number;
  tmpAvailMib?: number | null;
  tmpSpaceOk: boolean;
  plan: FirmwareAbFlashPlan;
  /** SHA-256 identity of the package; a flash request must send it back. */
  packageSha256?: string;
}

export interface FirmwareAbFlashRequest {
  path: string;
  scope?: FirmwareAbScope;
  dryRun?: boolean;
  preserveCellcore?: boolean;
  verifyReadback?: boolean;
  activateSlot?: boolean;
  reboot?: boolean;
  allowProjectMismatch?: boolean;
  allowNoManifest?: boolean;
  sha256?: string;
  confirm?: string;
}

export interface FirmwareAbSwitchRequest {
  slot?: FirmwareAbSlot;
  reboot?: boolean;
  force?: boolean;
  confirm?: string;
}

/* ───────── Vault sheets (handlers/diagnostics.rs, tokens.rs, audit.rs, hardening.rs, appbackup.rs) ───────── */

export interface LinkwatchResponse {
  enabled: boolean;
  config: {
    pingTarget: string;
    pingInterval: number;
    pingFailures: number;
    maxRetries: number;
    connectionRefresh: boolean;
    autoSimFailover: boolean;
    preferredSimSlot: number;
    simFailbackMins: number;
    highLatencyMonitoring: boolean;
    latencyCeiling: number;
  };
  /** `status`: idle, healthy, degraded, failing, recovering, cooldown. `timestamp` is unix seconds. */
  runtime: { status: string; message: string; retry: number; currentLatency: number; timestamp: number };
}

export interface ApiTokenInfo {
  id: string;
  name: string;
  kind: "read" | "rw";
  createdAt: number;
  expiresAt: number | null;
  expired: boolean;
  lastUsedAt: number | null;
  lastUsedIp: string | null;
}

export interface ModemSecrets {
  imei: string;
  iccid: string;
  imsi: string;
  phoneNumber: string;
  previousImei: string | null;
}

export interface SecurityCheck {
  id: string;
  title: string;
  status: "pass" | "warn" | "fail" | "unknown";
  detail: string;
  fixAction?: string;
}

export interface SecurityAuditReport {
  scorePct: number;
  passed: number;
  total: number;
  checks: SecurityCheck[];
  /** Never applied by `harden_all`; each needs its own request. */
  optInActions: string[];
}

export interface AuditEntry {
  id: number;
  ts: number;
  kind: "http" | "event";
  method: string;
  route: string;
  status: number;
  peer: string;
  auth: string;
  tokenName?: string;
  summary: string;
}

export interface AuditResponse {
  entries: AuditEntry[];
  retained: number;
  authFailures: Array<{ peer: string; count: number; firstTs: number; lastTs: number; lastRoute: string }>;
  authFailuresOther: number;
  tokenReads: Array<{ tokenName: string; count: number; errors: number; firstTs: number; lastTs: number; lastRoute: string; lastPeer: string }>;
}

export interface AdminProcess {
  pid: number;
  ppid: number;
  name: string;
  cmd: string;
  user: string | null;
  state: string;
  threads: number;
  cpu: number;
  rssKb: number;
  mem: number;
  starttime: number;
  kernel: boolean;
  guard: "none" | "critical" | "blocked";
}

export interface AdminProcessesResponse {
  processes: AdminProcess[];
  cpus: number;
  memTotalKb: number;
  memAvailableKb: number;
  load: string[];
}
