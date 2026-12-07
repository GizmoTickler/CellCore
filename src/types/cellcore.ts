export interface AtCommandItem {
  command: string;
  response: string;
  status: "success" | "error" | string;
  latencyMs?: number;
}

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

export type AppRoute = "/" | "/cellular" | "/network" | "/diagnostics" | "/system" | "/admin" | "/login";

export interface ServingCellInfo {
  state: string;
  rat: string;
  duplexMode: string;
  mcc: string;
  mnc: string;
  cellId: string;
  pci: number | null;
  tac: string;
  arfcn: number | null;
  band: string;
  ulBandwidthMhz: number | null;
  dlBandwidthMhz: number | null;
  rsrp: number | null;
  rsrq: number | null;
  sinr: number | null;
  txPower: number | null;
  scsKhz?: number | null;
  nsaNr5gPci?: number | null;
  nsaNr5gArfcn?: number | null;
  nsaNr5gBand?: string | null;
  nsaNr5gRsrp?: number | null;
  nsaNr5gSinr?: number | null;
  nsaNr5gRsrq?: number | null;
  nsaNr5gBwMhz?: number | null;
  srxlev: number | null;
  raw: string;
}

export interface MimoSignalData {
  rsrp: (number | null)[];
  rsrq: (number | null)[];
  sinr: (number | null)[];
  /** null when no reply named a RAT (no cell); never guessed. */
  rat: string | null;
}

export interface CarrierComponent {
  role: "PCC" | "SCC";
  arfcn: number;
  bandwidthCode: number;
  bandwidthMhz: number | null;
  band: string;
  pci: number | null;
  pcellState?: number | null;
  ulConfigured?: boolean;
  ulArfcn?: number | null;
  ulBandwidthMhz?: number | null;
  rsrp?: number | null;
  rsrq?: number | null;
  rssi?: number | null;
  sinr?: number | null;
  dlMimoLayers?: number | null;
  ulMimoLayers?: number | null;
}

export interface WwanBearerInfo {
  iface: string;
  cid: number;
  ipType: "IPV4" | "IPV6" | "IPV4V6";
  status: string;
  apn: string;
  ipv4?: string;
  ipv4Gateway?: string;
  ipv4Dns1?: string;
  ipv4Dns2?: string;
  ipv6?: string;
  ipv6Gateway?: string;
  ipv6Dns1?: string;
  ipv6Dns2?: string;
  ipv6PrefixLength?: number | null;
}

export interface TimeAdvanceInfo {
  nr5gRaw?: number | null;
  nr5gSteps?: number | null;
  nr5gMeters?: number | null;
  lteTa?: number | null;
  lteMeters?: number | null;
  activeMeters?: number | null;
}

export interface ModemIdentity {
  manufacturer: string;
  model: string;
  revision: string;
  rel: string;
  maskedImei: string;
  maskedIccid: string;
  maskedImsi: string;
  phoneNumber: string;
  simSlot: number;
  cfun: number;
  hasPreviousImei: boolean;
}

export interface TempSensor {
  sensor: string;
  celsius: number;
  domain?: string;
}

export interface ModemSnapshot {
  updatedAt: number;
  /** Whether the modem answered the last poll; null/absent before the first one. */
  answering?: boolean | null;
  operator: string;
  serving: ServingCellInfo | null;
  carriers: CarrierComponent[];
  mimo: MimoSignalData;
  bearers: WwanBearerInfo[];
  timeAdvance: TimeAdvanceInfo;
  thermals: TempSensor[];
  identity: ModemIdentity;
  publicIp?: string | null;
  rawCommands?: Record<string, string>;
}

/** What the sign-in page may show before login: no version, PCI or ARFCN. */
export interface PublicPreviewCarrier {
  role: "PCC" | "SCC";
  band: string;
  bandwidthMhz: number | null;
}

export interface PublicPreviewResponse {
  model: string;
  operator: string;
  rat: string;
  carriers: PublicPreviewCarrier[];
  carrierCount: number;
  totalBandwidthMhz: number;
  mimo: MimoSignalData;
}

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

export interface MbnProfile {
  index: number;
  selected: boolean;
  activated: boolean;
  name: string;
  version: string;
  date: string;
}

export interface QuecProfileItem {
  id?: string;
  index?: number;
  name: string;
  iccid: string;
  imei?: string;
  apn: string;
  pdp_type: string;
  lte_bands?: string;
  sa_nr5g_bands?: string;
  nsa_nr5g_bands?: string;
  network_type: string;
  ttl?: string;
  mobile_provider?: string;
  mbn_profile?: string;
  paused?: string | boolean;
}

export interface MpdnRule {
  slot: number;
  apnSlot: number;
  vlanId: number;
  mode: string;
  mac: string;
  raw?: string;
}

export interface NeighborCellInfo {
  rat: string;
  type: string;
  arfcn: number | null;
  pci: number | null;
  rsrp: number | null;
  rsrq: number | null;
  sinr: number | null;
  srxlev: number | null;
  band?: string;
  raw: string;
}

export interface SignalHistoryPoint {
  ts: number;
  label: string;
  value: number;
  chains: (number | null)[];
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

export interface CarrierMimoLayer {
  pci: number;
  arfcn: number;
  band: string;
  dlLayers: number;
  ulLayers: number;
}

export interface AntennaAlignState {
  active: boolean;
  expiresAt: number;
  rsrp: (number | null)[];
  sinr: (number | null)[];
  rsrq: (number | null)[];
  peakRsrp: (number | null)[];
  peakSinr: (number | null)[];
  samples: number;
  updatedAt: number;
  keepAwake?: boolean;
  updatedAtMs?: number;
  peakMeanRsrp?: number | null;
  peakMeanSinr?: number | null;
  rsrpSpread?: number | null;
  pair01Skew?: number | null;
  pair23Skew?: number | null;
  activeChains?: number;
  servingPci?: number | null;
  servingBand?: string;
  servingRat?: string;
  rrcState?: string;
  caCount?: number;
  caTotalMhz?: number;
  ssbBeamId?: number | null;
  nr5gPathlossDb?: number | null;
  nr5gTxPwr?: string | null;
  nr5gMcs?: number | null;
  nr5gRi?: number | null;
  nr5gCqi?: number | null;
  taMeters?: number | null;
  mimoLayers?: CarrierMimoLayer[];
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
 * One message as GET /api/v1/sms returns it (daemon `sms::SmsMessage`, camelCase). A concatenated
 * message is reassembled by the daemon: `indices` lists every SIM storage slot it occupies, and
 * DELETE /api/v1/sms takes `{ indices: number[] }`. `timestamp` is "YYYY-MM-DD hh:mm:ss", or ""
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
}

export interface FirmwareAbSwitchRequest {
  slot?: FirmwareAbSlot;
  reboot?: boolean;
  force?: boolean;
}
