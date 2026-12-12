/**
 * One fixture per GET endpoint the section views read (everything the Status page and the shell
 * do not already get from core.mjs). Keys are paths, or "METHOD path" for a write that needs a
 * particular answer. A value is the JSON body or a function `(ctx) => body`, where ctx is
 * `{ scenario, version, url, now, body }`. Return `{ __status: 409, error: "..." }` for an error.
 *
 * When a view shows "No fixture for ..." or stays empty, open /__mock/log on the mock server:
 * it lists every GET that fell through. Add the entry here, next to its section. The shape to
 * return is the type argument of the view's `apiFetch<...>()` call.
 *
 * Still without a fixture (their views render the load-error or empty state):
 *   network: dataplane/status, dataplane/profiles,
 *   vpn/cloudflared, vpn/tailscale         diagnostics: modem/at/classify
 *   system: logs, notify, admin/backup, security/audit, system/acme, audit
 *   admin: everything under /api/v1/admin/
 */
import { cellularRoutes } from "./cellular.mjs";

const sec = (ctx) => Math.floor(ctx.now / 1000);
const empty = (ctx) => ctx.scenario === "empty";

function latency(ctx) {
  const lossy = ctx.scenario === "degraded";
  const down = ctx.scenario === "offline" || ctx.scenario === "noservice" || ctx.scenario === "radio-off";
  const data = [];
  for (let i = 179; i >= 0; i--) {
    const ts = ctx.now - i * 20_000;
    const wave = 31 + 9 * Math.sin(i / 7) + 5 * Math.sin(i / 2.3);
    const ok = down ? i > 12 : lossy ? i % 4 !== 0 : i !== 61;
    data.push({ timestamp: new Date(ts).toISOString(), ts, host: "1.1.1.1", latency: ok ? Math.round((lossy ? wave * 4.2 : wave) * 10) / 10 : 0, packetLoss: ok ? 0 : 100, ok });
  }
  return { window: "1h", data: empty(ctx) ? [] : data, config: { enabled: true, host: "1.1.1.1", interval: 20, keepAlive: true } };
}

export const viewRoutes = {
  /* ── Cellular ── */
  "/api/v1/cellular/profiles": (ctx) => ({
    profiles: empty(ctx)
      ? []
      : [
          { id: "home", index: 0, name: "Home 5G", iccid: "8901260000000000001", apn: "fast.t-mobile.com", pdp_type: "IPV4V6", network_type: "AUTO", sa_nr5g_bands: "41:71", ttl: "65" },
          { id: "travel", index: 1, name: "Travel SIM", iccid: "8901410000000000002", apn: "broadband", pdp_type: "IPV4V6", network_type: "LTE:NR5G", lte_bands: "2:4:12:66", ttl: "" },
        ],
    mbnProfiles: [
      { index: 0, selected: true, activated: true, name: "Commercial-TMO", version: "0x05010515", date: "2025-03-14" },
      { index: 1, selected: false, activated: false, name: "ROW_Commercial", version: "0x05010824", date: "2025-01-09" },
      { index: 2, selected: false, activated: false, name: "VoLTE-ATT", version: "0x0501033C", date: "2024-11-21" },
    ],
    mbnAutoSel: true,
    apnRaw: '+CGDCONT: 1,"IPV4V6","fast.t-mobile.com","0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0",0,0,0,0\r\n+CGDCONT: 2,"IPV4V6","ims","0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0",0,0,0,0\r\n\r\nOK',
  }),
  "/api/v1/cellular/bands": {
    lteBands: ["2", "4", "5", "12", "13", "14", "17", "25", "26", "30", "41", "48", "66", "71"],
    nsaNr5gBands: ["2", "5", "25", "41", "66", "71", "77", "78"],
    nr5gBands: ["25", "41", "66", "71", "77"],
    policyRaw:
      '+QNWPREFCFG: "mode_pref",AUTO\r\n+QNWPREFCFG: "lte_band",2:4:5:12:13:14:17:25:26:30:41:48:66:71\r\n+QNWPREFCFG: "nsa_nr5g_band",2:5:25:41:66:71:77:78\r\n+QNWPREFCFG: "nr5g_band",25:41:66:71:77\r\n\r\nOK',
  },
  "/api/v1/cellular/mode": { modePref: "AUTO", nr5gDisableMode: 0, simSlot: 1, apnRaw: '+CGDCONT: 1,"IPV4V6","fast.t-mobile.com"\r\n\r\nOK' },
  "/api/v1/cellular/cell-lock": (ctx) => ({
    lteRaw: '+QNWLOCK: "common/4g",0\r\n\r\nOK',
    nr5gRaw: '+QNWLOCK: "common/5g",0\r\n\r\nOK',
    saveCtrlRaw: '+QNWLOCK: "save_ctrl",0,0\r\n\r\nOK',
    bypassed: false,
    cellLockDeadmanEnabled: true,
    cellLockDeadmanSecs: 180,
    schedule: { enabled: false, startTime: "01:00", endTime: "06:00", lteLock: "", nr5gLock: "589,501390,30,41", ltePersist: false, nr5gPersist: false, deadmanEnabled: true, deadmanSecs: 180, bypassed: false },
  }),

  // Advanced Radio, Cell Lock, Cell Scan, tower finder, Antenna Aim: fixtures/cellular.mjs.
  ...cellularRoutes,

  /* ── Network ── */
  "/api/v1/network/lan": (ctx) => ({
    lanIp: { gatewayIp: "192.168.225.1", poolStart: "192.168.225.20", poolEnd: "192.168.225.60", netmask: "255.255.255.0" },
    mpdnRules: [],
    arpClients: empty(ctx)
      ? []
      : [
          { hostname: "router10", ip: "192.168.225.20", mac: "bc:24:11:5a:10:02" },
          { hostname: "laptop", ip: "192.168.225.34", mac: "f0:2f:74:c1:9e:11" },
        ],
    ethLink: { currentLimit: "auto", actualSpeed: "2500Mb/s" },
    ttl: { enabled: true, ttl: 65, hl: 65 },
    mtu: { enabled: false, value: 1500 },
    dns: { uciOption: "peerdns", custom: null },
  }),

  /* ── Diagnostics ── */
  "/api/v1/diagnostics/health": (ctx) => {
    const bad = ctx.scenario === "offline" || ctx.scenario === "noservice" || ctx.scenario === "radio-off";
    const checks = [
      { label: "Modem responds to AT", ok: true, detail: "RM551E-GL answered in 14 ms" },
      { label: "SIM ready", ok: ctx.scenario !== "noservice" || true, detail: "+CPIN: READY" },
      { label: "Registered on the network", ok: !bad, detail: bad ? "Not registered, searching" : "Home network, 5G SA" },
      { label: "Data session", ok: !bad, detail: bad ? "No bearer is connected" : "fast.t-mobile.com, IPv4v6" },
      { label: "Default route", ok: !bad, detail: bad ? "No default route" : "via rmnet_data1" },
      { label: "DNS resolves", ok: !bad, detail: bad ? "No answer from the carrier resolvers" : "cloudflare.com in 23 ms" },
      { label: "Internet reachable", ok: !bad && ctx.scenario !== "degraded", detail: bad ? "No reply from 1.1.1.1" : ctx.scenario === "degraded" ? "3 of 10 probes lost" : "1.1.1.1 in 31 ms" },
      { label: "Ethernet link", ok: true, detail: "eth0 at 2.5 Gb/s, full duplex" },
    ];
    return { checks, passed: checks.filter((c) => c.ok).length, total: checks.length };
  },
  "/api/v1/diagnostics/quecwatch": (ctx) => ({
    enabled: true,
    config: { pingTarget: "1.1.1.1", pingInterval: 20, pingFailures: 3, maxRetries: 5, connectionRefresh: true, autoSimFailover: false, preferredSimSlot: 1, simFailbackMins: 30, highLatencyMonitoring: true, latencyCeiling: 400 },
    runtime:
      ctx.scenario === "offline"
        ? { status: "recovering", message: "No reply from 1.1.1.1; refreshing the data session (attempt 2 of 5)", retry: 2, currentLatency: 0 }
        : { status: "monitoring", message: "Link healthy", retry: 0, currentLatency: ctx.scenario === "degraded" ? 138 : 31 },
  }),
  "/api/v1/diagnostics/latency": latency,
  "/api/v1/sms": (ctx) => ({
    messages: empty(ctx)
      ? []
      : [
          { indices: [3], sender: "456", timestamp: "26/12/04,16:47:12-20", text: "T-Mobile: You've used 50 GB of high-speed data this cycle. Speeds are not reduced.", totalParts: 1, receivedParts: 1 },
          { indices: [1, 2], sender: "+12065550142", timestamp: "26/12/02,09:15:40-20", text: "Site visit moved to Thursday 10:00. The mast bracket arrives tomorrow, so the antenna can go up the same day if the weather holds.", reference: "41", totalParts: 2, receivedParts: 2 },
          { indices: [0], sender: "T-Mobile", timestamp: "26/11/27,18:02:03-20", text: "Your bill is ready. $50.00 is due Dec 17.", totalParts: 1, receivedParts: 1 },
        ],
  }),

  /* ── System ── */
  "/api/v1/system/ota": (ctx) => ({
    package: "sdxpinn-cellcore",
    installedVersion: ctx.version,
    availableVersion: ctx.version,
    availableVersions: [ctx.version],
    updateAvailable: false,
    state: "upToDate",
    lastChecked: sec(ctx) - 5 * 3600,
    signatureVerified: true,
    signerKeyId: "14647e6bee9674ba",
    lastCheck: null,
    daemonVersion: ctx.version,
    errors: [],
    upgrade: null,
    upgradeLog: [],
  }),
  "/api/v1/system/maintenance": { scheduledReboot: { enabled: true, time: "04:30", days: ["sun"] }, alerts: { smtpConfigured: false, recipient: "" } },
  "/api/v1/security/tokens": (ctx) => ({
    tokens: empty(ctx)
      ? []
      : [
          { id: "tk_7f3a", name: "grafana-scrape", kind: "read", createdAt: sec(ctx) - 41 * 86400, expiresAt: null, expired: false, lastUsedAt: sec(ctx) - 18, lastUsedIp: "192.168.225.20" },
          { id: "tk_c210", name: "home-assistant", kind: "rw", createdAt: sec(ctx) - 9 * 86400, expiresAt: sec(ctx) + 81 * 86400, expired: false, lastUsedAt: sec(ctx) - 7200, lastUsedIp: "192.168.225.34" },
        ],
  }),
};
