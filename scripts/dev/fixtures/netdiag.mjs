/**
 * Fixtures for the Network and Diagnostics views (see views.mjs for the conventions). Entries
 * here are merged after views.mjs, so a path listed in both is answered from this file.
 */
import { speedtestHistory } from "./core.mjs";

const empty = (ctx) => ctx.scenario === "empty";

export const netdiagRoutes = {
  /* ── Diagnostics: AT console ── */
  "/api/v1/modem/at/classify": (ctx) => atClassify(ctx.url.searchParams.get("command") ?? ""),
  "POST /api/v1/modem/at": (ctx) => {
    const command = String(ctx.body?.command ?? "").trim();
    const v = atClassify(command);
    if (v.class === "dangerous" && !ctx.body?.confirm) return { __status: 428, error: "Confirmation required", classification: v };
    const key = Object.keys(AT_REPLIES).find((k) => command.toUpperCase().startsWith(k));
    return { command, response: key ? AT_REPLIES[key] : "OK", status: "success", latencyMs: key ? 18 + (command.length % 9) * 3 : 12 };
  },

  /* ── Network: LAN & Ethernet, TTL / MTU / DNS ── */
  "/api/v1/network/lan": (ctx) => ({
    lanIp: { gatewayIp: "192.168.225.1", poolStart: "192.168.225.20", poolEnd: "192.168.225.60", netmask: "255.255.255.0" },
    mpdnRules: empty(ctx)
      ? []
      : [
          { slot: 0, apnSlot: 1, vlanId: 0, mode: "1", mac: "bc:24:11:5a:10:02" },
          { slot: 1, apnSlot: 1, vlanId: 0, mode: "0", mac: "" },
        ],
    usbnetRaw: '+QCFG: "usbnet",1\r\n\r\nOK',
    dhcpDnsRaw: '+QMAP: "DHCPV4DNS","enable"\r\n\r\nOK',
    arpClients: empty(ctx)
      ? []
      : [
          { hostname: "router10", ip: "192.168.225.20", mac: "bc:24:11:5a:10:02" },
          { hostname: "laptop", ip: "192.168.225.34", mac: "f0:2f:74:c1:9e:11" },
        ],
    ethLink: { currentLimit: "auto", actualSpeed: "2500Mb/s" },
    ttl: { enabled: true, ttl: 65, hl: 65 },
    mtu: { enabled: false, value: 1500 },
    dns: { uciOption: "", custom: null },
  }),

  /* ── Network: Data Path ── */
  "/api/v1/dataplane/status": (ctx) => {
    const down = ctx.scenario === "offline" || ctx.scenario === "noservice" || ctx.scenario === "radio-off";
    return {
      status: "success",
      config: {
        mode: "coexist", iface: "rmnet_data0", muxId: 1, epType: 5, epIfaceId: 1, profileIndex: 1, ipFamily: "ipv4v6", routeTable: 0,
        ippt: false, ipptMac: null, ipptDevType: "eth0", ipptSkipNat: true, ipptVlan: 0, manageDns: true, ipv6PrefixSharing: true,
        preserveIpaOffload: true, kernelTuning: "high-throughput", sfeFastpath: false,
      },
      snapshot: {
        updatedAt: Math.floor(ctx.now / 1000) - 4,
        mode: "coexist",
        supervisorState: "coexist-observing",
        sfeLoaded: false,
        qrtr: {
          available: true, localNode: 1, modemNode: 0, ssrCount: 0, lastSsrEpoch: null, error: null,
          services: [
            ...[[1, "WDS", 14], [2, "DMS", 3], [3, "NAS", 6], [11, "UIM", 8], [26, "WDA", 21], [9, "VOICE", 12], [36, "DSD", 30], [34, "COEX", 33]].map(([service, name, port]) => ({ service, name, version: 1, instance: 0, node: 0, port })),
            ...[225, 226, 228, 233, 4097, 4101].map((service, i) => ({ service, name: "UNKNOWN", version: 1, instance: 0, node: 0, port: 40 + i })),
          ],
        },
        deviceRev: "RM551EGL00AAR01A04M8G",
        operatingMode: down && ctx.scenario === "radio-off" ? "Low power" : "Online",
        uim: { numSlots: 2, slots: [{ slot: 1, cardState: "present", pin1State: "disabled", appType: "usim", appState: "ready" }] },
        nasSys: { registered: !down, rat: "NR5G-SA", endcAvailable: null, ltePsAttached: false, nr5gPsAttached: !down },
        nasSignal: { lteRsrpDbm: null, nr5gRsrpDbm: -75, nr5gRsrqDb: -10, nr5gSnrDb: 22 },
        wdaFormat: { linkProtocol: 2, ulAggProtocol: 9, dlAggProtocol: 9, dlMaxDatagrams: 32, dlMaxSize: 31744, flowControl: 0 },
        wdsV4: { state: down ? "disconnected" : "connected", handle: 1, pktStatus: { status: down ? "disconnected" : "connected", reconfigRequired: false, ipFamily: 4 }, runtime: { ipv4Addr: "192.0.0.2", ipv4Gateway: "192.0.0.1", ipv4Dns1: "192.0.0.30", ipv6Addr: null, ipv6PrefixLen: null, mtu: 1500 }, lastError: null },
        wdsV6: { state: down ? "disconnected" : "connected", handle: 2, pktStatus: { status: down ? "disconnected" : "connected", reconfigRequired: false, ipFamily: 6 }, runtime: { ipv4Addr: null, ipv4Gateway: null, ipv4Dns1: null, ipv6Addr: "2001:db8:168d:e450:792f:47fc:422d:ad6c", ipv6PrefixLen: 64, mtu: 1500 }, lastError: null },
        links: [
          { ifindex: 7, name: "rmnet_ipa0", up: true, lowerUp: true, mtu: 9216, kind: null, rmnetMuxId: null, masterIndex: null },
          { ifindex: 9, name: "rmnet_data0", up: !down, lowerUp: !down, mtu: 1500, kind: "rmnet", rmnetMuxId: 1, masterIndex: null },
          { ifindex: 10, name: "rmnet_data1", up: false, lowerUp: false, mtu: 1500, kind: "rmnet", rmnetMuxId: 2, masterIndex: null },
          { ifindex: 4, name: "eth0", up: true, lowerUp: true, mtu: 1500, kind: null, rmnetMuxId: null, masterIndex: 12 },
          { ifindex: 12, name: "br-lan", up: true, lowerUp: true, mtu: 1500, kind: "bridge", rmnetMuxId: null, masterIndex: null },
        ],
        addrs: [
          { ifindex: 9, family: 2, address: "192.0.0.2", prefixLen: 32, scope: 0 },
          { ifindex: 9, family: 10, address: "2001:db8:168d:e450:792f:47fc:422d:ad6c", prefixLen: 64, scope: 0 },
          { ifindex: 12, family: 2, address: "192.168.225.1", prefixLen: 24, scope: 0 },
          { ifindex: 12, family: 10, address: "2001:db8:168d:e450::1", prefixLen: 64, scope: 0 },
        ],
        kernel: {
          tcpCongestionControl: "bbr", tcpAvailableCongestionControl: ["reno", "cubic", "bbr"], defaultQdisc: "fq_codel",
          rmemMax: 16777216, wmemMax: 16777216, tcpRmem: "4096 131072 16777216", tcpWmem: "4096 65536 16777216",
          netdevMaxBacklog: 5000, netdevBudget: 600, tcpSlowStartAfterIdle: 0, tcpMtuProbing: 1, rpsSockFlowEntries: 32768,
          tcpFastopen: 3, conntrackMax: 65536, conntrackCount: 412, cpuGovernor: "performance", cpuCurFreqMhz: 2189, cpuMaxFreqMhz: 2189,
          rpsMaps: { eth0: "f", rmnet_data0: "f" }, xpsMaps: { eth0: "f" },
          ipaDevPresent: true, ipacmRunning: true, qcmapRunning: true, netmgrdRunning: true,
          ipaOffload: {
            hwType: "5", clkRateMhz: 150, clockScalingEnabled: true, nominalMbps: 2500, turboMbps: 5000, napiChainEnabled: true,
            ethOffloadDriver: "aqc-ioss", ethHwpRxPackets: 48211930, ethExpRxPackets: 1310442, ethHwpTxPackets: 21044102, ethExpTxPackets: 402113, ethHardwareOffloadPct: 97,
          },
          activeTuning: "high-throughput",
          tuningWarnings: [],
        },
        appliedDns: [],
        activeIpptMac: null,
        ipaIpptActive: false,
        ipaV6SharingPrefix: "2001:db8:168d:e450",
        ipaCliPresent: true,
        indicationsReceived: 18422,
        reconnectAttempts: 0,
        netlinkUpdates: 317,
        lastIndication: "NAS_SIG_INFO_IND",
        warnings: [],
      },
    };
  },
  "/api/v1/dataplane/profiles": {
    status: "success",
    source: "QMI WDS",
    profiles: [
      { index: 1, name: "T-Mobile", pdpType: "IPV4V6", apn: "fast.t-mobile.com", username: "", auth: null, hasPassword: false, cid: 1 },
      { index: 2, name: "ims", pdpType: "IPV4V6", apn: "ims", username: "", auth: null, hasPassword: false, cid: 2 },
      { index: 3, name: "sos", pdpType: "IPV4V6", apn: "sos", username: "", auth: null, hasPassword: false, cid: 3 },
    ],
  },

  /* ── Network: Cloudflare (tunnel and WARP), Tailscale ── */
  "/api/v1/vpn/cloudflared": (ctx) => ({
    installed: !empty(ctx),
    version: empty(ctx) ? null : "2026.3.0",
    tokenConfigured: !empty(ctx),
    service: { running: !empty(ctx), enabledAtBoot: true },
    config: { edgeIpVersion: "auto", protocol: "http2", loopbackIp: "10.254.224.1", autostart: true, metricsPort: 20241 },
    metrics: { connected: !empty(ctx) && ctx.scenario !== "offline", haConnections: empty(ctx) || ctx.scenario === "offline" ? 0 : 4, edgeLocations: empty(ctx) ? [] : ["sea01", "sea09", "pdx02", "pdx04"], totalRequests: empty(ctx) ? 0 : 18344 },
    logs: empty(ctx)
      ? []
      : [
          "Dec  4 14:02:11 cellcore cloudflared[2114]: INF Registered tunnel connection connIndex=0 location=sea01 protocol=http2",
          "Dec  4 14:02:12 cellcore cloudflared[2114]: INF Registered tunnel connection connIndex=1 location=pdx02 protocol=http2",
          "Dec  4 14:02:13 cellcore cloudflared[2114]: INF Registered tunnel connection connIndex=2 location=sea09 protocol=http2",
          "Dec  4 14:02:14 cellcore cloudflared[2114]: INF Registered tunnel connection connIndex=3 location=pdx04 protocol=http2",
        ],
    job: { job: empty(ctx) ? null : { state: "succeeded", action: "install", startedAt: Math.floor(ctx.now / 1000) - 86400 * 9, finishedAt: Math.floor(ctx.now / 1000) - 86400 * 9 + 41, exitCode: 0, versionAfter: "2026.3.0", message: null }, log: [] },
  }),
  "/api/v1/vpn/warp": (ctx) => ({
    tools: { wgcf: true, wg: true, curl: true, kernelModule: true },
    account: empty(ctx)
      ? { kind: null, consumer: null, teams: null }
      : { kind: "consumer", consumer: { deviceId: "8f3c2a91-77d0-4c1e-b6a2-0d5e9a41c7f3", licenseSet: false, profileReady: true }, teams: null },
    interface: {
      installed: !empty(ctx), autostart: true, up: !empty(ctx), uptime: 79140, devicePresent: !empty(ctx), mtu: 1280, keepalive: 25, endpointOverride: null,
      publicKey: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=", endpoint: "162.159.192.1:2408", handshakeAge: empty(ctx) ? null : 47, rxBytes: 48211930, txBytes: 9310442,
    },
    policy: {
      mode: empty(ctx) ? "off" : "modem", changedAt: Math.floor(ctx.now / 1000) - 86400 * 3, usable: true, routeInstalled: true, failingBack: false, failbacks: 0,
      lastTransition: Math.floor(ctx.now / 1000) - 86400 * 3, lastError: null, pref: 9000, table: 51, lanDevice: "br-lan",
      rules: [{ pref: 9000, rule: "from all fwmark 0x51 lookup 51" }, { pref: 9001, rule: "from all oif warp lookup 51" }], staleSecs: 180,
    },
    failoverActive: ctx.scenario === "failover",
    warnings: [],
  }),
  "/api/v1/vpn/warp/account": {
    kind: "consumer",
    status: {
      accountId: "c1a9", accountType: "free", premiumData: "0", quota: "0 B", role: "child",
      devices: [{ id: "8f3c2a91", current: true, kind: "Linux", model: "RM551E-GL", name: "cellcore", active: true, created: "2026-11-21", activated: "2026-11-21", role: "child" }],
    },
  },
  "/api/v1/vpn/packages": {
    packages: [{ name: "wgcf", installed: "2.2.26-1" }, { name: "wireguard-tools", installed: "1.0.20210914-3" }],
    job: { job: null, log: [] },
  },
  "/api/v1/vpn/tailscale": (ctx) => {
    const peer = (hostName, os, ip, online, extra = {}) => ({ hostName, dnsName: `${hostName}.tail4e2b1.ts.net`, os, ips: [ip], online, active: online, lastSeen: online ? null : new Date(ctx.now - 26 * 3600_000).toISOString(), exitNodeOption: false, exitNode: false, rxBytes: 0, txBytes: 0, ...extra });
    const on = !empty(ctx);
    return {
      package: on ? { name: "tailscale-tiny", version: "1.82.5-1" } : null,
      installed: on,
      service: { running: on, enabledAtBoot: true },
      status: on
        ? {
            backendState: "Running", version: "1.82.5-tiny", authUrl: null, tailnet: "example.org", magicDnsSuffix: "tail4e2b1.ts.net", health: [],
            selfNode: peer("cellcore", "linux", "100.84.17.62", true),
            peers: [
              peer("macbook", "macOS", "100.101.3.18", true),
              peer("workstation", "linux", "100.92.44.7", true, { exitNodeOption: true }),
              peer("iphone", "iOS", "100.70.212.9", true),
              peer("home-server", "linux", "100.66.9.120", false, { exitNodeOption: true }),
            ],
            exitNodeInUse: null,
          }
        : null,
      settings: { hostname: "cellcore", acceptRoutes: false, advertiseRoutes: ["192.168.225.0/24"], advertiseExitNode: false, exitNode: "", ssh: true, shieldsUp: false },
      capabilities: { flags: ["hostname", "accept-routes", "advertise-routes", "advertise-exit-node", "exit-node", "ssh", "shields-up"], unsupported: [], tiny: true, oauthKeys: false, dns: false },
      lanCidr: "192.168.225.0/24",
      warnings: [],
      warpLanActive: false,
      job: { job: null, log: [] },
    };
  },
};

/** A speed test caught mid-download: what the Speedtest view shows while a run is in flight. */
function runningSpeedtest(ctx) {
  const samples = [];
  const t0 = ctx.now - 6200;
  for (let i = 0; i < 31; i++) {
    const ramp = 1 - Math.exp(-i / 5);
    const wobble = Math.sin(i * 1.7) * 26 + Math.sin(i * 0.6) * 18;
    samples.push({ ts: t0 + i * 200, phase: "download", mbps: Math.round((612 * ramp + wobble * ramp) * 10) / 10, latencyIqm: 44 + (i % 5) });
  }
  return {
    running: true,
    phase: "download",
    progress: 46,
    pingMs: 27.4,
    jitterMs: 2.1,
    downloadMbps: null,
    uploadMbps: null,
    dlLatencyIqm: 46,
    ulLatencyIqm: null,
    bufferbloatGrade: null,
    packetLoss: null,
    isp: "T-Mobile USA",
    serverName: "Cloudflare",
    serverLocation: "Dallas, TX",
    engine: "cloudflare",
    error: null,
    samples,
  };
}

/** Routes that must win over the core fixtures. Scenario "speedtest" freezes a run in flight. */
export const netdiagOverrides = {
  "/api/v1/speedtest/history": (ctx) => (ctx.scenario === "speedtest" ? { live: runningSpeedtest(ctx), history: speedtestHistory(ctx) } : { history: speedtestHistory(ctx) }),
};

const AT_REPLIES = {
  "AT+QGMR": "RM551EGL00AAR01A04M8G_01.200.01.200\n\nOK",
  'AT+QENG="SERVINGCELL"': '+QENG: "servingcell","NOCONN","NR5G-SA","FDD",310,260,1A2B3C4D5,589,7E21,520110,41,12,-75,-10,22,1,30\n\nOK',
  "AT+QCAINFO": '+QCAINFO: "PCC",520110,12,"NR5G BAND 41",589\n+QCAINFO: "SCC",431070,2,"NR5G BAND 66",1,589,0,-,-\n+QCAINFO: "SCC",396970,2,"NR5G BAND 25",1,589,0,-,-\n+QCAINFO: "SCC",501390,11,"NR5G BAND 41",1,589,0,-,-\n\nOK',
  "AT+QRSRP": "+QRSRP: -75,-77,-81,-84,NR5G\n+QSINR: 22,21,17,15,NR5G\n\nOK",
  "AT+QTEMP": '+QTEMP:"modem-lte-sub6-pa1","41"\n+QTEMP:"modem-sdr0-pa0","43"\n+QTEMP:"cpuss-0","47"\n\nOK',
};

/** A stand-in for the daemon's AT guard: queries are read-only, radio and identity writes are dangerous. */
function atClassify(command) {
  const parts = command
    .replace(/^AT/i, "")
    .split(";")
    .filter(Boolean)
    .map((text) => {
      const name = (text.match(/^\+?[A-Z0-9]+/i)?.[0] ?? text).toUpperCase();
      const write = /=(?!\?)/.test(text) && !/="[^"]*"$/.test(text);
      const danger = /^\+(CFUN|EGMR|QPOWD|QPRTPARA|QNVFW)/.test(name) && write;
      return { text, name, class: danger ? "dangerous" : write ? "caution" : "read", reason: danger ? "Changes the radio state or the modem identity." : write ? "Writes a modem setting." : "Reads a value. Nothing changes." };
    });
  const worst = parts.some((p) => p.class === "dangerous") ? "dangerous" : parts.some((p) => p.class === "caution") ? "caution" : "read";
  return { class: worst, reason: parts.find((p) => p.class === worst)?.reason ?? "Reads a value. Nothing changes.", parts };
}
