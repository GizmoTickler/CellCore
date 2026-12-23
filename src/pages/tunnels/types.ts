/** Response shapes of /api/v1/vpn/{tailscale,cloudflared,warp,packages} (crates/cellcored/src/vpn). */

export interface VpnJob {
  state: "running" | "succeeded" | "failed" | string;
  action: string;
  package?: string;
  startedAt: number;
  finishedAt: number | null;
  exitCode: number | null;
  installedAfter?: string | null;
  versionAfter?: string | null;
  message: string | null;
}

export interface VpnJobReport {
  job: VpnJob | null;
  log: string[];
}

export interface VpnPackages {
  /** `installed` is the version string, or null when the package is absent. */
  packages: Array<{ name: string; installed: string | null }>;
  job: VpnJobReport;
}

export interface TailscalePeer {
  hostName: string;
  dnsName: string;
  os: string;
  ips: string[];
  online: boolean;
  lastSeen: string | null;
  exitNodeOption: boolean;
  exitNode: boolean;
}

export interface TailscaleSettings {
  hostname: string;
  acceptRoutes: boolean;
  advertiseRoutes: string[];
  advertiseExitNode: boolean;
  exitNode: string;
  ssh: boolean;
  shieldsUp: boolean;
}

export interface TailscaleView {
  package: { name: string; version: string } | null;
  installed: boolean;
  service: { running: boolean; enabledAtBoot: boolean };
  status: {
    backendState: string;
    version: string;
    authUrl: string | null;
    tailnet: string | null;
    magicDnsSuffix: string | null;
    health: string[];
    selfNode: TailscalePeer | null;
    peers: TailscalePeer[];
    exitNodeInUse: string | null;
    /** When this gateway must sign in again; null when its key does not expire. */
    keyExpiry?: string | null;
  } | null;
  settings: TailscaleSettings;
  capabilities: { flags: string[]; unsupported: string[]; tiny: boolean; oauthKeys: boolean; dns: boolean };
  lanCidr: string | null;
  warnings: string[];
  warpLanActive: boolean;
  job: VpnJobReport;
}

export interface CloudflaredView {
  installed: boolean;
  version: string | null;
  approvedVersion: string;
  tokenConfigured: boolean;
  service: { running: boolean; enabledAtBoot: boolean };
  config: { edgeIpVersion: string; protocol: string; loopbackIp: string | null; autostart: boolean; metricsPort: number };
  metrics: { connected: boolean; haConnections: number; edgeLocations: string[]; totalRequests: number };
  logs: string[];
  job: VpnJobReport;
}

export interface WarpTeams {
  team: string;
  deviceId: string;
  accountType: string;
  organization: string;
  endpoint: string;
  addressV4: string;
  tunnelProtocol: string;
  enrolledAt: number | string | null;
}

export interface WarpView {
  tools: { wgcf: boolean; wg: boolean; nativeNetlink: boolean; curl: boolean; kernelModule: boolean };
  account: {
    kind: "consumer" | "teams" | null;
    consumer: { deviceId: string; licenseSet: boolean; profileReady: boolean } | null;
    teams: WarpTeams | null;
  };
  interface: {
    installed: boolean;
    autostart: boolean;
    up: boolean;
    mtu: number;
    keepalive: number;
    addressV6: string | null;
    /** What the owner saved; `endpoint` is the live peer address and must never be saved back. */
    endpointOverride: string | null;
    endpoint: string | null;
    publicKey: string | null;
    handshakeAge: number | null;
    rxBytes: number | null;
    txBytes: number | null;
  };
  policy: {
    mode: "off" | "modem" | "lan";
    ipv6Mode: "off" | "tunnel" | "block_leak" | string;
    usable: boolean;
    failingBack: boolean;
    failbacks: number;
    lastTransition: number;
    lastError: string | null;
    lanDevice: string;
    rules: Array<{ pref: number; rule: string }>;
    staleSecs: number;
  };
  failoverActive: boolean;
  warnings: string[];
}

export interface WarpAccountView {
  kind: "consumer" | "teams" | null;
  status?: {
    accountId: string;
    accountType: string;
    premiumData: string;
    quota: string;
    role: string;
    devices: Array<{ id: string; name: string; model: string; current: boolean; active: boolean }>;
  };
}
