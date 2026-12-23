/**
 * Fixtures for the System and Admin views and the first-run guide (see views.mjs for the
 * conventions). `sysadminRoutes` are plain routes. `sysadminOverrides(base)` wraps routes that
 * other fixture files already answer, and only changes them in the two scenarios this file adds:
 *
 *   update      a CellCore update is available and the modem firmware is on a trial run
 *   installing  the CellCore update is installing and a firmware flash is in progress
 */

const sec = (ctx) => Math.floor(ctx.now / 1000);
const empty = (ctx) => ctx.scenario === "empty";
const A = "/api/v1/admin";

import { internals, settings } from "./core.mjs";

export const SYSADMIN_SCENARIOS = ["update", "installing"];

/* ───────────────────────── System ───────────────────────── */

const LOG_LINES = [
  ["daemon.info", "cellcored[1412]", "serving cell: NR5G-SA n41 pci 388 rsrp -84 sinr 19"],
  ["daemon.info", "cellcored[1412]", "link watch: probe 1.1.1.1 ok 38 ms"],
  ["daemon.notice", "netifd", "Interface 'wan' has link connectivity"],
  ["daemon.warn", "cellcored[1412]", "carrier aggregation dropped a secondary cell: n71 pci 102"],
  ["daemon.info", "dnsmasq-dhcp[2210]", "DHCPACK(br-lan) 192.168.225.34 f0:2f:74:c1:9e:11 laptop"],
  ["daemon.debug", "cellcored[1412]", "qmi: nas signal indication handled in 2 ms"],
  ["daemon.err", "cellcored[1412]", "speed test server 14 did not answer within 5 s"],
  ["authpriv.info", "dropbear[9912]", "Pubkey auth succeeded for 'root' with ssh-ed25519 key from 192.168.225.34:51234"],
  ["daemon.info", "cellcored[1412]", "data usage: 41.2 GB of 100 GB used this cycle"],
  ["kern.info", "kernel", "[84211.224] rmnet_data0: link up"],
  ["daemon.info", "crond[1630]", "USER root pid 21877 cmd /usr/bin/cellcore-housekeeping"],
  ["daemon.warn", "cellcored[1412]", "modem temperature 68 C on sensor mdmss-0"],
];

function logs(ctx) {
  if (empty(ctx)) return { logs: [], source: ctx.url.searchParams.get("source") ?? "system", hiddenVendorLines: 0 };
  const n = Math.min(Number(ctx.url.searchParams.get("lines")) || 200, 80);
  const search = (ctx.url.searchParams.get("search") ?? "").toLowerCase();
  const out = [];
  for (let i = 0; i < n; i += 1) {
    const [fac, who, msg] = LOG_LINES[i % LOG_LINES.length];
    const t = new Date(ctx.now - (n - i) * 7000);
    const stamp = t.toString().slice(0, 24);
    out.push(`${stamp} ${fac} ${who}: ${msg}`);
  }
  return { logs: search ? out.filter((l) => l.toLowerCase().includes(search)) : out, source: ctx.url.searchParams.get("source") ?? "system", hiddenVendorLines: !search && ctx.url.searchParams.get("source") === "system" ? 212 : 0 };
}

const NOTIFY_TYPES = [
  "handover", "band_change", "rat_change", "ca_change", "registration_lost", "registration_regained", "bearer_change", "public_ip_change",
  "quecwatch_recovery", "r10_action", "scheduled_reboot", "daemon_start", "ota_install", "failover_start", "failover_end", "work_deferred",
  "forced_action", "usage_threshold", "standby_leak", "sms_received", "vpn", "antenna_degraded",
];

function notify(ctx) {
  const off = empty(ctx);
  const quiet = new Set(["handover", "band_change", "ca_change", "daemon_start", "work_deferred", "bearer_change"]);
  return {
    config: {
      enabled: !off,
      kinds: Object.fromEntries(NOTIFY_TYPES.map((t) => [t, !off && !quiet.has(t)])),
      dedupeSecs: 600,
      ratePerHour: 12,
      quiet: { enabled: !off, start: "22:30", end: "07:00", allowCritical: true },
      email: {
        enabled: !off,
        recipient: off ? "" : "alerts@example.net",
        smtpHost: "smtp.gmail.com",
        smtpPort: 587,
        smtpSender: off ? "" : "gateway@example.net",
        smtpUser: "",
        smtpConfigured: !off,
        programInstalled: true,
      },
      webhook: {
        enabled: !off,
        url: off ? "" : "https://alerts.example.net/hooks/cellcore",
        format: "json",
        headers: off ? [] : [{ name: "Authorization", valueSet: true }],
      },
      ntfy: { enabled: false, url: off ? "" : "https://ntfy.sh/gateway-basement", tokenSet: false },
      smsForward: { enabled: false, intervalSecs: 300 },
    },
    status: {
      sent: off ? {} : { email: 14, webhook: 31 },
      failed: off ? {} : { webhook: 1 },
      suppressed: off ? {} : { quiet_hours: 2, dedupe: 1 },
      dropped: 0,
      lastError: off ? null : { sink: "webhook", error: "HTTP 502 from alerts.example.net", ts: sec(ctx) - 26 * 3600 },
      lastSentAt: off ? 0 : sec(ctx) - 4100,
      emailReady: !off,
    },
    types: NOTIFY_TYPES.map((t) => ({ type: t, default: !quiet.has(t) })),
  };
}

function posture(ctx) {
  const checks = [
    { id: "password", title: "Administrator password is not the factory one", status: "pass", detail: "Changed 41 days ago." },
    { id: "https", title: "The console is served over HTTPS", status: "pass", detail: "HTTP on port 80 redirects to HTTPS." },
    { id: "cert", title: "HTTPS certificate is trusted", status: "warn", detail: "The gateway uses a certificate it made itself, so browsers show a warning.", fixAction: null },
    { id: "dropbear_lan_only", title: "SSH answers on the local network only", status: "fail", detail: "Dropbear listens on every interface, including the cellular one.", fixAction: "dropbear_lan_only" },
    { id: "dropbear_key_only", title: "SSH does not accept passwords", status: "warn", detail: "Password sign-in is on. Two keys are authorized.", fixAction: "dropbear_key_only" },
    { id: "wan_fw4_policy", title: "Nothing from the carrier side reaches the gateway", status: "pass", detail: "Inbound traffic on rmnet_data0 is dropped." },
    { id: "adb", title: "USB debugging (ADB) is off", status: "pass", detail: "The debug bridge is not part of the USB composition." },
    { id: "tokens", title: "No API token is older than a year", status: "pass", detail: "2 tokens, the oldest is 41 days old." },
    { id: "usb_lockdown", title: "USB debug port", status: "pass", detail: "USB gadget UDC 'a600000.dwc3' is active (ADB/serial recovery path; needs physical access). Lock it here if the unit sits somewhere others can reach", fixAction: "lock_usb" },
    ctx.scenario === "rsa-cert"
      ? {
          id: "tls_key",
          title: "TLS certificate key (ECDSA P-384)",
          status: "warn",
          detail: "The served certificate has an RSA-2048 key (acme): slower sign-in and page loads on this CPU. Issue an ECDSA P-384 certificate through ACME (System > Certificates) or remove the RSA pair",
          fixAction: null,
        }
      : { id: "tls_key", title: "TLS certificate key (ECDSA P-384)", status: "pass", detail: "ECDSA P-384 (self-signed)", fixAction: null },
    ctx.scenario === "rsa-cert"
      ? {
          id: "root_hash",
          title: "Root password hash (sha512-crypt)",
          status: "warn",
          detail: "root password is stored as md5-crypt ($1$) (not $6$): it is re-hashed as sha512-crypt the next time you sign in to the web UI, or change it in System > Security",
          fixAction: null,
        }
      : { id: "root_hash", title: "Root password hash (sha512-crypt)", status: "pass", detail: "root password is stored as sha512-crypt ($6$)", fixAction: null },
  ];
  const list = empty(ctx) ? checks.map((c) => ({ ...c, status: "pass", fixAction: null })) : checks;
  const passed = list.filter((c) => c.status === "pass").length;
  return { status: "success", audit: { scorePct: Math.round((passed / list.length) * 100), passed, total: list.length, checks: list, optInActions: ["wan_default_deny", "dropbear_key_only", "lock_usb", "unlock_usb", "regenerate_ssh_host_keys"] } };
}

function acme(ctx) {
  const issued = ctx.scenario === "update" || ctx.scenario === "rsa-cert";
  const rsa = ctx.scenario === "rsa-cert";
  return {
    status: "success",
    cert: issued
      ? { source: "acme", path: "/etc/cellcore/tls/fullchain.pem", subject: "CN=gateway.example.net", issuer: rsa ? "Let's Encrypt R10" : "Google Trust Services WE1", sans: ["gateway.example.net", "gw.example.net"], notBefore: "2026-10-28", notAfter: "2027-01-26", daysRemaining: 53, keyType: rsa ? "RSA-2048" : "ECDSA P-384" }
      : { source: "self-signed", path: "/etc/cellcore/tls/cert.pem", subject: "CN=cellcore.lan", issuer: "CN=cellcore.lan", sans: ["cellcore.lan", "192.168.225.1"], notBefore: "2026-03-02", notAfter: "2036-02-28", daysRemaining: 3373, keyType: "ECDSA P-384" },
    config: {
      enabled: issued,
      // A fresh configuration: Google Trust Services, P-384, EAB still to be entered.
      issuer: rsa ? "letsencrypt" : "google",
      keyType: "p384",
      requiresEab: !rsa,
      customDirectoryUrl: "",
      email: empty(ctx) ? "" : "admin@example.net",
      domains: empty(ctx) ? [] : ["gateway.example.net"],
      validation: "dns-01",
      eabKid: "",
      hasEabHmacKey: false,
      dnsProvider: "cloudflare",
      savedDnsCredentialKeys: empty(ctx) ? [] : ["api_token"],
      propagationSeconds: 30,
      renewBeforeDays: 30,
    },
    runState: issued
      ? { running: false, lastAttemptTs: sec(ctx) - 37 * 86400, lastSuccessTs: sec(ctx) - 37 * 86400, lastError: null, lastMessage: "Certificate issued and installed", log: ["order created", "dns-01 challenge answered", "certificate stored, HTTPS reloaded"] }
      : { running: false, lastAttemptTs: null, lastSuccessTs: null, lastError: null, lastMessage: null, log: [] },
  };
}

function audit(ctx) {
  if (empty(ctx)) return { entries: [], retained: 0, authFailures: [], authFailuresOther: 0, tokenReads: [] };
  const now = sec(ctx);
  const rows = [
    ["POST", "/api/v1/system/settings", 200, "session", null, "192.168.225.34", "units: metric -> imperial"],
    ["POST", "/api/v1/cellular/bands", 200, "session", null, "192.168.225.34", "lte: 2,4,12,66 nr5g_sa: 41,71"],
    ["POST", "/api/v1/admin/firewall/redirect", 200, "session", null, "192.168.225.34", "name=camera proto=tcp src_dport=8443 dest_ip=192.168.225.40"],
    ["POST", "/api/v1/admin/services/action", 428, "token", "home-assistant", "192.168.225.20", "name=dnsmasq action=restart (confirmation required)"],
    ["DELETE", "/api/v1/security/tokens/tk_91aa", 200, "session", null, "192.168.225.34", "revoked token old-script"],
    ["POST", "/api/v1/system/reboot", 200, "session", null, "192.168.225.34", "requested by the console"],
    ["POST", "/api/v1/modem/at", 403, "token", "grafana-scrape", "192.168.225.20", "a read-only token cannot send AT commands"],
    ["POST", "/api/v1/notify", 200, "session", null, "192.168.225.34", "webhook.url changed, headers: Authorization=[redacted]"],
    ["POST", "/api/v1/system/config-backup/apply", 500, "session", null, "192.168.225.34", "items=3: profiles failed (modem busy)"],
  ];
  const entries = rows.map(([method, route, status, auth, tokenName, peer, summary], i) => ({ id: 900 - i, ts: now - 400 - i * 5300, kind: "http", method, route, status, peer, auth, ...(tokenName ? { tokenName } : {}), summary }));
  entries.splice(3, 0, { id: 950, ts: now - 9000, kind: "event", method: "-", route: "firewall.rollback", status: 0, peer: "local", auth: "system", summary: "change not confirmed within 60 s, previous rules restored" });
  const [method, rt, tok] = ["method", "route", "token"].map((k) => ctx.url.searchParams.get(k));
  const [since, until] = ["since", "until"].map((k) => Number(ctx.url.searchParams.get(k)) || 0);
  const a = ctx.url.searchParams.get("auth");
  const st = ctx.url.searchParams.get("status");
  const q = (ctx.url.searchParams.get("q") ?? "").toLowerCase();
  return {
    entries: entries.filter((e) => (!method || e.method.toLowerCase() === method.toLowerCase()) && (!since || e.ts >= since) && (!until || e.ts <= until) && (!rt || e.route.includes(rt)) && (!tok || (e.tokenName ?? "").includes(tok)) && (!a || e.auth === a) && (!st || (st === "ok" ? e.status < 400 : st === "error" ? e.status >= 400 : e.status === Number(st))) && (!q || `${e.route} ${e.summary}`.toLowerCase().includes(q))),
    retained: 412,
    authFailures: [{ peer: "100.71.4.19", count: 6, firstTs: now - 86400, lastTs: now - 3200, lastRoute: "/api/v1/status" }],
    authFailuresOther: 0,
    tokenReads: [
      { tokenName: "grafana-scrape", count: 5760, errors: 0, firstTs: now - 86400, lastTs: now - 12, lastRoute: "/metrics", lastPeer: "192.168.225.20" },
      { tokenName: "home-assistant", count: 288, errors: 2, firstTs: now - 86400, lastTs: now - 300, lastRoute: "/api/v1/status", lastPeer: "192.168.225.34" },
    ],
  };
}

/* ───────────────────────── Admin ───────────────────────── */

const SERVICES = [
  ["cellcored", true, true, 95, "blocked"], ["qcmap_cm", true, true, 40, "locked"], ["quectel-daemon", true, true, 45, "locked"], ["netifd", true, true, 20, "critical"],
  ["dnsmasq", true, true, 19, "critical"], ["dropbear", true, true, 19, "critical"], ["firewall", true, true, 19, "critical"], ["uhttpd", true, true, 50, "critical"],
  ["mwan3", true, true, 19, "locked"], ["cron", true, true, 50, "none"], ["sysntpd", true, false, 98, "none"], ["tailscale", true, true, 80, "none"],
  ["cloudflared", true, true, 90, "none"], ["log", true, true, 12, "none"], ["sysctl", true, false, 11, "none"], ["umount", false, false, null, "none"],
  ["gpio_switch", false, false, 94, "none"], ["led", false, false, 96, "none"],
];

const PROCS = [
  [1, 0, "procd", "/sbin/procd", "S", 1, 0.0, 1900, "blocked", false], [2, 0, "kthreadd", "[kthreadd]", "S", 1, 0.0, 0, "blocked", true],
  [1412, 1, "cellcored", "/usr/bin/cellcored --config /etc/cellcore/config.toml", "S", 14, 3.4, 38200, "blocked", false],
  [884, 1, "qcmap_cm", "/usr/bin/QCMAP_ConnectionManager /etc/data/mobileap_cfg.xml", "S", 22, 1.2, 21400, "critical", false],
  [912, 1, "quectel-daemon", "/usr/bin/quectel_daemon", "S", 9, 0.6, 8600, "critical", false],
  [1020, 1, "netifd", "/sbin/netifd", "S", 1, 0.1, 3100, "critical", false], [2210, 1, "dnsmasq", "/usr/sbin/dnsmasq -C /var/etc/dnsmasq.conf.cfg01411c -k", "S", 1, 0.2, 2800, "critical", false],
  [1630, 1, "crond", "/usr/sbin/crond -f -c /etc/crontabs -l 5", "S", 1, 0.0, 900, "none", false],
  [1702, 1, "dropbear", "/usr/sbin/dropbear -F -P /var/run/dropbear.1.pid -p 22", "S", 1, 0.0, 1100, "critical", false],
  [3110, 1, "tailscaled", "/usr/sbin/tailscaled --state=/etc/tailscale/tailscaled.state", "S", 12, 0.9, 44100, "none", false],
  [3188, 1, "cloudflared", "/usr/bin/cloudflared tunnel run", "S", 11, 0.7, 36800, "none", false],
  [21877, 1630, "cellcore-housekeeping", "/bin/sh /usr/bin/cellcore-housekeeping", "S", 1, 61.5, 1500, "none", false],
  [20311, 1702, "ash", "-ash", "S", 1, 0.0, 1200, "none", false], [19004, 1, "speedtest", "[speedtest] <defunct>", "Z", 1, 0.0, 0, "none", false],
  [14, 2, "ksoftirqd/0", "[ksoftirqd/0]", "S", 1, 0.3, 0, "blocked", true], [77, 2, "kworker/u8:3", "[kworker/u8:3-ipa_wq]", "I", 1, 0.8, 0, "blocked", true],
];

const PACKAGES = [
  ["sdxpinn-cellcore", "4.3.0-1", "blocked"], ["base-files", "1562-r23809", "protected"], ["busybox", "1.36.1-1", "protected"], ["dnsmasq", "2.90-2", "protected"],
  ["dropbear", "2024.85-1", "protected"], ["firewall4", "2024-05-21-1", "protected"], ["kmod-nft-core", "5.15.150-1", "protected"], ["libc", "1.2.4-4", "protected"],
  ["mwan3", "2.11.13-1", "protected"], ["netifd", "2024-01-04-1", "protected"], ["nftables-json", "1.0.9-1", "protected"], ["opkg", "2022-02-24-2", "protected"],
  ["curl", "8.7.1-1", "none"], ["htop", "3.3.0-1", "none"], ["iperf3", "3.17.1-1", "none"], ["jq", "1.7.1-1", "none"], ["tailscale", "1.66.4-1", "none"],
  ["tcpdump-mini", "4.99.4-1", "none"], ["cloudflared", "2026.3.0-1", "none"], ["luci-base", "git-24.086", "none"], ["mtr-json", "0.95-1", "none"], ["nano", "8.0-1", "none"],
];

const CRON = `# Housekeeping for the data-usage database
*/15 * * * * /usr/bin/cellcore-housekeeping
# Weekly restart, Sunday night
30 4 * * 0 /sbin/reboot
0 3 1 * * /usr/bin/cellcore-cli usage reset
17 */6 * * * /usr/bin/logger -t cron "six-hour marker"
`;

function cron(ctx) {
  const content = empty(ctx) ? "" : CRON;
  const lines = content.split("\n").filter((_, i, a) => i < a.length - 1).map((l, i) => {
    if (!l.trim()) return { line: i + 1, kind: "blank", schedule: null, command: null, error: null };
    if (l.startsWith("#")) return { line: i + 1, kind: "comment", schedule: null, command: null, error: null };
    const f = l.split(/\s+/);
    return { line: i + 1, kind: "job", schedule: f.slice(0, 5).join(" "), command: f.slice(5).join(" "), error: null };
  });
  return { content, lines, cronRunning: true, cronEnabled: true };
}

function firewall(ctx) {
  const none = empty(ctx);
  return {
    zones: [
      { id: "cfg02dc81", name: "lan", networks: ["lan"], input: "ACCEPT", output: "ACCEPT", forward: "ACCEPT", masq: false, mtuFix: false },
      { id: "cfg03dc81", name: "wan", networks: ["wan", "wan6"], input: "REJECT", output: "ACCEPT", forward: "REJECT", masq: true, mtuFix: true },
      { id: "cfg04dc81", name: "vpn", networks: ["tailscale"], input: "ACCEPT", output: "ACCEPT", forward: "REJECT", masq: true, mtuFix: true },
    ],
    forwardings: [
      { id: "cfg05ad58", src: "lan", dest: "wan", enabled: true },
      { id: "cfg06ad58", src: "vpn", dest: "lan", enabled: true },
    ],
    rules: none
      ? []
      : [
          { id: "cfg0792bd", enabled: true, name: "Allow-DHCP-Renew", src: "wan", proto: "udp", dest_port: "68", family: "ipv4", target: "ACCEPT" },
          { id: "cfg0892bd", enabled: true, name: "Allow-Ping", src: "wan", proto: "icmp", family: "ipv4", target: "ACCEPT" },
          { id: "cfg0992bd", enabled: true, name: "Block-telnet-out", src: "lan", dest: "wan", proto: "tcp", dest_port: "23", target: "REJECT" },
          { id: "cfg0a92bd", enabled: false, name: "Guest-no-admin", src: "lan", proto: "tcp", dest_port: "443", src_ip: "192.168.225.128/25", target: "DROP" },
        ],
    redirects: none
      ? []
      : [
          { id: "cfg0b3837", enabled: true, name: "router10 passthrough", src: "wan", proto: "all", dest_ip: "192.168.225.20", passthrough: true },
          { id: "cfg0c3837", enabled: true, name: "camera", src: "wan", proto: "tcp", src_dport: "8443", dest_ip: "192.168.225.40", dest_port: "443" },
          { id: "cfg0d3837", enabled: false, name: "game server", src: "wan", proto: "tcp udp", src_dport: "27015-27020", dest_ip: "192.168.225.34" },
        ],
    includes: [
      { id: "cfg0e92bd", path: "/etc/firewall.user", type: "script", enabled: true },
      { id: "cfg0f92bd", path: "/usr/share/qcmap/firewall.include", type: "nftables", enabled: true },
    ],
    hardening: [{ path: "/etc/nftables.d/10-cellcore-ttl.nft", size: 214, content: "chain mangle_postrouting_ttl {\n  type filter hook postrouting priority 300; policy accept;\n  oifname \"rmnet_data0\" ip ttl set 65\n  oifname \"rmnet_data0\" ip6 hoplimit set 65\n}", truncated: false }],
    pending: null,
    confirmSecs: 60,
  };
}

const IFACES = [
  { name: "lan", up: true, proto: "static", device: "br-lan", l3Device: "br-lan", uptime: 412_300, ipv4: ["192.168.225.1/24"], ipv6: ["fd3a:9c1e:77b2::1/60"], dns: [], actions: [], rxBytes: 48_211_004_112, txBytes: 211_884_019_330 },
  { name: "wan", up: true, proto: "dhcp", device: "rmnet_data0", l3Device: "rmnet_data0", uptime: 84_211, ipv4: ["100.71.4.18/30"], ipv6: [], dns: ["10.177.0.34", "10.177.0.210"], actions: [], rxBytes: 201_442_871_004, txBytes: 44_018_332_870 },
  { name: "wan6", up: true, proto: "dhcpv6", device: "rmnet_data0", l3Device: "rmnet_data0", uptime: 84_209, ipv4: [], ipv6: ["2607:fb90:8a2c:41e0::1c/64"], dns: ["fd00:976a::9"], actions: [], rxBytes: null, txBytes: null },
  { name: "tailscale", up: true, proto: "none", device: "tailscale0", l3Device: "tailscale0", uptime: 411_020, ipv4: ["100.92.14.3/32"], ipv6: [], dns: [], actions: [], rxBytes: 1_204_882_113, txBytes: 884_120_044 },
  { name: "loopback", up: true, proto: "static", device: "lo", l3Device: "lo", uptime: 412_340, ipv4: ["127.0.0.1/8"], ipv6: ["::1/128"], dns: [], actions: [], rxBytes: 88_412_004, txBytes: 88_412_004 },
  { name: "usb", up: false, proto: "dhcp", device: "usb0", l3Device: "", uptime: 0, ipv4: [], ipv6: [], dns: [], actions: [], rxBytes: null, txBytes: null },
];

const route = (dst, via, dev, table = "main", extra = {}) => ({ kind: "unicast", dst, via, dev, table, proto: via ? "static" : "kernel", scope: via ? null : "link", src: null, metric: null, mtu: null, flags: [], ...extra });

/** `admin::require_confirm`: HTTP 428 with the phrase to type. */
const confirmFirst = (confirm, error) => ({ __status: 428, status: "error", error, confirm });

/** [id, label, radio, changes, note, applicable] in the daemon's apply order (appbackup.rs). */
const BACKUP_ITEMS = [
  ["preferences", "Units & HTTPS redirect", false, [{ field: "temperatureUnit", from: "fahrenheit", to: "celsius" }]],
  ["quecwatch", "Health watch (LinkWatch)", false, []],
  ["maintenance", "Scheduled reboot & alert recipient", false, [{ field: "scheduledRebootTime", from: "04:30", to: "03:00" }], "The SMTP password is never exported: re-enter it under Maintenance to send alerts"],
  ["firewall", "Firewall (nftables rules & port forwards)", false, [{ field: "portForwards", from: [], to: [{ name: "camera", port: 8443 }] }]],
  ["wireguard", "WireGuard tunnels", false, [], "Not included in this legacy bundle", false],
  ["profiles", "APN profiles", true, [{ field: "Office.apn", from: "fast.t-mobile.com", to: "b2b.static" }]],
  ["radio.mode", "Network mode", true, [{ field: "modePref", from: "AUTO", to: "NR5G" }]],
  ["radio.bands", "Band preferences", true, [{ field: "nr5g", from: "41:71", to: "41" }]],
  ["radioTuning", "Radio tuning (CA / MIMO / C-DRX)", true, []],
];

export const sysadminRoutes = {
  /* ── System ── */
  "/api/v1/system/maintenance": (ctx) => ({ scheduledReboot: { enabled: !empty(ctx), time: "04:30", days: ["sunday"] }, alerts: { smtpConfigured: !empty(ctx), recipient: empty(ctx) ? "" : "alerts@example.net" } }),
  "/api/v1/system/usb-gadget": () => {
    const usbGadget = {
      present: true,
      udc: "a600000.dwc3",
      activeFunctions: ["gsi.ecm", "ffs.diag", "gser.0", "cser.dun.0", "ffs.adb"],
      availableFunctions: ["cser.dun.0", "ffs.adb", "ffs.diag", "gser.0", "gsi.ecm", "gsi.mbim", "gsi.rndis", "ncm.0"],
      activeMode: "gsi.ecm",
      supportedModes: ["gsi.ecm", "gsi.mbim", "gsi.rndis", "ncm.0"],
      adbEnabled: true,
      preservedSlots: ["ffs.diag", "gser.0", "cser.dun.0", "ffs.adb"],
      configuredMode: "gsi.ecm",
    };
    return {
      status: "ok",
      usbGadget,
      present: usbGadget.present,
      udc: usbGadget.udc,
      activeFunctions: usbGadget.activeFunctions,
      availableFunctions: usbGadget.availableFunctions,
      activeMode: usbGadget.activeMode,
      supportedModes: usbGadget.supportedModes,
      adbEnabled: usbGadget.adbEnabled,
      preservedSlots: usbGadget.preservedSlots,
      configuredMode: usbGadget.configuredMode,
    };
  },
  "/api/v1/system/logs": logs,
  "/api/v1/notify": notify,
  "/api/v1/security/audit": posture,
  "/api/v1/system/acme": acme,
  "/api/v1/audit": audit,
  "/api/v1/modem/secrets": { imei: "867034051234563", iccid: "8901260123456789012", imsi: "310260123456789", phoneNumber: "+15555550123", previousImei: "860000000000019" },
  "POST /api/v1/notify/test": { results: [{ sink: "email", ok: true }, { sink: "webhook", ok: false, error: "HTTP 502 from alerts.example.net" }] },
  "POST /api/v1/system/config-backup/preview": (ctx) => ({
    status: "success",
    bundle: { createdAt: sec(ctx) - 6 * 86400, appVersion: ctx.version, includesIdentifiers: false, hasRadio: true, hasDataplane: true, profiles: 2 },
    failoverActive: ctx.scenario === "failover",
    items: BACKUP_ITEMS.map(([id, label, radio, changes, note = null, applicable = true]) => ({ id, label, radio, defaultSelected: !radio && applicable && changes.length > 0, applicable, changes, note })),
  }),
  "POST /api/v1/system/config-backup/apply": (ctx) => {
    const items = ctx.body?.items ?? [];
    if (!items.length) return { __status: 400, status: "error", error: "Select at least one item", errors: null };
    if (ctx.body.confirm !== "RESTORE") return confirmFirst("RESTORE", `Restores ${items.length} item(s) over the current configuration. Type RESTORE to apply.`);
    // One radio section fails so the partial answer (207) can be seen; later radio sections are skipped.
    let radioFailed = false;
    const results = BACKUP_ITEMS.filter(([id]) => items.includes(id)).map(([id, , radio]) => {
      if (radio && radioFailed) return { id, ok: false, message: "skipped: an earlier radio item failed" };
      if (id === "radio.mode") {
        radioFailed = true;
        return { id, ok: false, message: "modem busy" };
      }
      return { id, ok: true, message: "applied" };
    });
    const ok = results.every((r) => r.ok);
    return { __status: ok ? 200 : 207, status: ok ? "success" : "partial", results };
  },

  /* ── Changes the daemon answers with a phrase, a report or a count ── */
  "POST /api/v1/diagnostics/linkwatch": { status: "success" },
  "POST /api/v1/system/settings": (ctx) => ({ status: "success", settings: { ...settings(), ...ctx.body } }),
  "POST /api/v1/system/reconcile": (ctx) => ({ status: "success", report: { ...internals().lastReconcile, timestamp: sec(ctx), warnings: ["cloudflared stop timed out"] } }),
  // The new password "warn-storage" shows the answer for a full flash.
  "POST /api/v1/system/password": (ctx) => {
    const persisted = ctx.body?.newPassword !== "warn-storage";
    return { status: "success", revokedTokens: 2, tokenRevocationPersisted: persisted, ...(persisted ? {} : { warning: "The password was changed and every API token stopped working, but the token file could not be updated: a restart may make the old tokens valid again. Free up storage, then change the password again." }) };
  },
  // Any code of nines answers as if too many wrong codes were tried.
  "POST /api/v1/auth/totp/verify": (ctx) =>
    ctx.body?.code === "999999"
      ? { __status: 429, status: "error", error: "Too many wrong TOTP codes. Try again in 60 s.", code: "totp_locked", retryAfterSecs: 60 }
      : { status: "ok", enabled: true, stepUpActive: true, usedRecoveryCode: false, recoveryCodesRemaining: 8 },
  "POST /api/v1/notify": (ctx) => {
    const e = ctx.body?.email ?? {};
    return e.smtpHost && e.smtpHost !== "smtp.gmail.com" && !e.smtpPassword
      ? { __status: 400, status: "error", error: "The SMTP server changed: enter the SMTP password again (the stored one is not sent to another server)" }
      : { status: "success" };
  },
  "POST /api/v1/security/harden": (ctx) => ({ status: "ok", actions: [`Applied ${ctx.body?.action}`], audit: posture(ctx).audit }),
  "POST /api/v1/security/tokens": (ctx) => ({
    status: "success",
    token: `ccr_0123456789abcdef_${"0".repeat(40)}`,
    info: { id: "0123456789abcdef", name: ctx.body?.name, kind: ctx.body?.kind, createdAt: sec(ctx), expiresAt: null, expired: false, lastUsedAt: null, lastUsedIp: null },
  }),
  "POST /api/v1/sms": { status: "success", segments: 1, transport: "qmi_wms" },
  // Slot 0 cannot be deleted, as when the modem refuses: still "success", with nothing in `deleted`.
  "DELETE /api/v1/sms": (ctx) => ({ status: "success", deleted: (ctx.body?.indices ?? []).filter((i) => i !== 0), transport: "qmi_wms" }),
  "POST /api/v1/auth/totp/setup": (ctx) => {
    const issuer = encodeURIComponent(ctx.body?.issuer || "CellCore");
    const secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    const algorithm = ctx.body?.algorithm ?? "SHA1";
    return {
      status: "ok",
      secret,
      otpauthUri: `otpauth://totp/${issuer}:${encodeURIComponent(ctx.body?.account || "root")}?secret=${secret}&issuer=${issuer}&algorithm=${algorithm}&digits=6&period=30`,
      algorithm,
      digits: 6,
      periodSecs: 30,
      recoveryCodes: Array.from({ length: 8 }, (_, i) => `mock-${1000 + i}-code`),
    };
  },
  "POST /api/v1/system/firmware-ab/inspect": (ctx) => ({
    sourcePath: ctx.body?.path,
    sourceKind: "zip",
    rawprogramFile: "rawprogram_nand_p4K_b256K.xml",
    md5Entries: 41,
    tmpAvailMib: 96,
    tmpSpaceOk: false,
    packageSha256: "ab".repeat(32),
    plan: {
      activeSlot: "_a",
      targetSlot: "_b",
      scope: ctx.body?.scope ?? "rootfs",
      projectName: "RM551EGL00AAR01A04M8G",
      deviceProjectName: "RM551EGL00AAR01A04M8G",
      deviceProjectRev: "01.200.01.200",
      partitions: ["boot", "system"].map((b, i) => ({ baseLabel: b, targetPartition: `${b}_b`, mtdNum: 40 + i, mtdSize: 268_435_456, erasesize: 262_144, zipRelpath: `${b}.img`, expectedMd5: null, isUbi: b === "system", fileSize: 9_400_320 * (i * 11 + 1) })),
      warnings: ["/tmp has 96 MiB free (recommended >= 128 MiB for single-image zip staging)"],
    },
  }),
  "POST /api/v1/system/firmware-ab/flash": (ctx) => {
    const b = ctx.body ?? {};
    if (b.reboot && !b.activateSlot) return { __status: 400, status: "error", error: "reboot requires activateSlot: true" };
    if (!b.dryRun && !b.sha256) return { __status: 428, status: "error", error: "sha256 is required: send the package hash returned by upload or inspect" };
    const overrides = [b.scope === "full" && "scope=full (bootloader partitions)", b.allowProjectMismatch && "allowProjectMismatch", b.allowNoManifest && "allowNoManifest", b.verifyReadback === false && "verifyReadback=false"].filter(Boolean);
    const phrase = overrides.length ? "FLASH _b WITH OVERRIDES" : "FLASH _b";
    if (!b.dryRun && b.confirm !== phrase) {
      return confirmFirst(phrase, overrides.length ? `This flash of slot _b turns off safety checks or writes bootloader partitions (${overrides.join(", ")}). Type the confirmation phrase to continue.` : "Flashing rewrites slot _b. Type the confirmation phrase to continue.");
    }
    return { __status: 202, ok: true, started: true, status: b.dryRun ? "dry-run" : "flashing", targetSlot: "_b", partitions: 2, packageSha256: "ab".repeat(32) };
  },
  "POST /api/v1/system/firmware-ab/switch": (ctx) => {
    if (ctx.body?.force && ctx.body.confirm !== `FORCE SWITCH ${ctx.body.slot}`) {
      return confirmFirst(`FORCE SWITCH ${ctx.body.slot}`, "Forcing activates a slot even when its last flash failed or did not finish. Type the confirmation phrase to continue.");
    }
    return { ok: true, rebooting: Boolean(ctx.body?.reboot) };
  },
  "POST /api/v1/system/ota": (ctx) => {
    if (ctx.body?.action === "check") return { status: "success" };
    const phrase = ctx.body?.allowDowngrade ? "DOWNGRADE" : "UPGRADE";
    if (ctx.body?.confirm !== phrase) return { ...confirmFirst(phrase, `Confirmation required: pass confirm: "${phrase}"`), code: "confirm_required", requiredConfirm: phrase };
    return { __status: 202, status: "started", upgrade: { state: "running", target: ctx.body.version ?? ctx.version, from: ctx.version, startedAt: sec(ctx) } };
  },
  "POST /api/v1/admin/system": { status: "ok", notes: [] },
  "POST /api/v1/admin/access/dropbear": (ctx) =>
    (Number(ctx.body?.port) !== 22 || ctx.body?.interface) && ctx.body?.confirm !== "APPLY"
      ? confirmFirst("APPLY", "Changing the SSH port or listening interface can cut off SSH clients (including automation). Type APPLY to continue.")
      : { status: "ok", port: Number(ctx.body?.port) },
  "DELETE /api/v1/admin/access/keys": (ctx) =>
    ctx.body?.fingerprint?.startsWith("SHA256:9aXc") && ctx.body?.confirm !== "REMOVE"
      ? confirmFirst("REMOVE", "This key runs a fixed command (/usr/bin/cellcore-cli failover hint); automation such as a failover watchdog may depend on it. Type REMOVE to delete it.")
      : { status: "ok", removed: 1 },
  "POST /api/v1/admin/processes/signal": (ctx) => {
    const p = PROCS.find(([pid]) => pid === ctx.body?.pid);
    if (!p) return { __status: 409, status: "error", error: "That process has already exited" };
    return p[8] === "critical" && ctx.body.confirm !== p[2] ? confirmFirst(p[2], `${p[2]} is a platform-critical process; signalling it can drop the cellular link or this UI. Type its name to continue.`) : { status: "ok" };
  },

  /* ── Admin ── */
  [`${A}/system`]: (ctx) => ({
    hostname: "cellcore",
    zonename: "America/Chicago",
    timezone: "CST6CDT,M3.2.0,M11.1.0",
    ntp: { present: true, enabled: true, server: false, servers: ["0.openwrt.pool.ntp.org", "1.openwrt.pool.ntp.org", "time.cloudflare.com"] },
    time: { epoch: sec(ctx), local: new Date(ctx.now).toString().slice(0, 24), uptime: 412_340, ntpdRunning: true, ntpdPid: null, stratumSeen: ctx.scenario !== "degraded" },
    sync: {
      keeper: "cellcore",
      synced: ctx.scenario !== "degraded",
      lastSync: ctx.scenario === "degraded" ? null : sec(ctx) - 412,
      offsetMs: ctx.scenario === "degraded" ? null : 3.42,
      source: ctx.scenario === "degraded" ? null : "time.cloudflare.com",
      stratum: ctx.scenario === "degraded" ? null : 3,
      lastError: ctx.scenario === "degraded" ? "time.cloudflare.com: name not found" : null,
      serving: false,
    },
  }),
  [`${A}/system/timezones`]: { zones: ["America/Chicago", "America/Denver", "America/Los_Angeles", "America/New_York", "Asia/Kolkata", "Europe/Berlin", "Europe/London", "UTC"] },
  [`${A}/access`]: (ctx) => ({
    instances: [{ id: "cfg014dd4", enabled: true, port: 22, passwordAuth: false, rootPasswordAuth: false, interface: "", maxAuthTries: null, useDropbear: false }],
    service: { running: true, pid: 1702 },
    server: ctx.scenario === "degraded"
      ? { serving: false, connections: 0, programs: 0, logins: 0, refused: 0, dropbearKeptBecause: ["authorized_keys line 3: key type ssh-rsa"] }
      : { serving: true, connections: 1, programs: 1, logins: 214, refused: 3, dropbearKeptBecause: [] },
    listening: [22],
    interfaces: ["lan", "wan", "tailscale"],
    keys: empty(ctx)
      ? []
      : [
          { line: 1, keyType: "ssh-ed25519", bits: 256, fingerprint: "SHA256:u0nq4Jm0J3k2xVZb1q8wq2h8mQy0kZxw3Vn2G0m1d2E", comment: "admin@laptop", options: null, forcedCommand: null },
          { line: 2, keyType: "ssh-ed25519", bits: 256, fingerprint: "SHA256:9aXc0Yh2Lr7pQe5mT1vB3nK8sD4fG6jH0zW2xC5vB7N", comment: "failover-watchdog@router10", options: 'command="/usr/bin/cellcore-cli failover hint",no-pty', forcedCommand: "/usr/bin/cellcore-cli failover hint" },
        ],
    keyErrors: [],
    shellKeys: empty(ctx) ? 0 : 1,
  }),
  [`${A}/services`]: (ctx) => ({
    services: SERVICES.map(([name, enabled, running, start, protection]) => ({ name, enabled, running: ctx.scenario === "degraded" && name === "sysntpd" ? false : running, start, protection })),
  }),
  [`${A}/services/rc-local`]: { path: "/etc/rc.local", exists: true, content: "# Put your custom commands here that should be executed once\n# the system init finished. By default this file does nothing.\n\n/usr/bin/logger -t rc.local \"gateway started\"\n\nexit 0\n", maxBytes: 16384 },
  [`${A}/cron`]: cron,
  "POST /api/v1/admin/cron/validate": { valid: true, lines: [] },
  [`${A}/processes`]: (ctx) => ({
    processes: PROCS.map(([pid, ppid, name, cmd, state, threads, cpu, rssKb, guard, kernel]) => ({ pid, ppid, name, cmd, user: "root", state, threads, cpu, rssKb, mem: rssKb / 9000, starttime: 1000 + pid, kernel, guard })),
    cpus: 4,
    memTotalKb: 902_144,
    memAvailableKb: 388_020,
    load: ["0.42", "0.38", "0.31"],
    now: sec(ctx),
  }),
  [`${A}/software`]: (ctx) => ({
    installed: PACKAGES.map(([name, version, guard]) => ({ name, version: name === "sdxpinn-cellcore" ? `${ctx.version}-1` : version, guard })),
    space: { totalKb: 186_368, freeKb: ctx.scenario === "degraded" ? 9_100 : 71_420 },
    listsAgeSecs: empty(ctx) ? null : 5 * 3600,
    cellcoreDepends: ["dnsmasq", "firewall4", "mwan3", "nftables-json"],
  }),
  [`${A}/software/update-check`]: (ctx) => {
    const upd = ctx.scenario === "update" || ctx.scenario === "installing";
    const running = ctx.scenario === "installing";
    return {
      status: "success",
      package: "sdxpinn-cellcore",
      installedVersion: `${ctx.version}-1`,
      availableVersion: upd ? "4.4.0-1" : `${ctx.version}-1`,
      updateAvailable: upd,
      listsAgeSecs: 5 * 3600,
      overlayFreeBytes: (ctx.scenario === "degraded" ? 9_100 : 71_420) * 1024,
      minOverlayBytes: 15 * 1024 * 1024,
      state: { active: running, phase: running ? "installing" : "idle", package: "sdxpinn-cellcore", fromVersion: `${ctx.version}-1`, targetVersion: running ? "4.4.0-1" : null, startedAt: sec(ctx) - 21, updatedAt: sec(ctx) - 2 },
    };
  },
  [`${A}/software/self-upgrade`]: (ctx) => ({
    status: "success",
    state: { active: true, phase: "installing", package: "sdxpinn-cellcore", fromVersion: `${ctx.version}-1`, targetVersion: "4.4.0-1", startedAt: sec(ctx) - 21, updatedAt: sec(ctx) - 2 },
    log: ["Downloading sdxpinn-cellcore_4.4.0-1_aarch64.ipk", "Signature of the package list verified", "Saving the current binary and console for rollback", "Installing sdxpinn-cellcore (4.4.0-1) to root..."],
  }),
  [`${A}/software/feeds`]: {
    customPath: "/etc/opkg/customfeeds.conf",
    custom: "# Add your own package sources here\nsrc/gz cellcore https://packages.example.net/cellcore/sdxpinn\n",
    distPath: "/etc/opkg/distfeeds.conf",
    dist: "src/gz openwrt_base https://downloads.openwrt.org/releases/23.05.3/packages/aarch64_cortex-a53/base\nsrc/gz openwrt_packages https://downloads.openwrt.org/releases/23.05.3/packages/aarch64_cortex-a53/packages\n",
  },
  [`${A}/software/available`]: (ctx) => {
    const q = (ctx.url.searchParams.get("q") ?? "").toLowerCase();
    const all = [
      { name: "htop", version: "3.3.0-1", description: "Interactive process viewer" },
      { name: "iperf3", version: "3.17.1-1", description: "Measures the maximum achievable bandwidth on IP networks" },
      { name: "mtr-json", version: "0.95-1", description: "Combines traceroute and ping in one network diagnostic tool" },
      { name: "nmap", version: "7.95-1", description: "Network exploration and security scanner" },
      { name: "wireguard-tools", version: "1.0.20210914-2", description: "Userspace tools for the WireGuard VPN" },
    ];
    const results = all.filter((p) => !q || p.name.includes(q) || p.description.toLowerCase().includes(q));
    return { results, total: results.length };
  },
  [`${A}/software/info`]: (ctx) => ({ stanzas: [{ Package: ctx.url.searchParams.get("name") ?? "", Version: "3.3.0-1", Depends: "libc, libncurses6", Status: "install user installed", Section: "admin", Size: "88412", Description: "Interactive process viewer", "Installed-Time": String(sec(ctx) - 40 * 86400) }] }),
  [`${A}/firewall`]: firewall,
  [`${A}/mwan3`]: (ctx) => ({
    available: true,
    interfaces: [
      { name: "wan", status: ctx.scenario === "offline" ? "offline" : "online", enabled: true, up: ctx.scenario !== "offline", uptime: 84_211, score: ctx.scenario === "offline" ? 0 : 10, lost: ctx.scenario === "offline" ? 12 : 0, trackIps: [{ ip: "1.1.1.1", status: ctx.scenario === "offline" ? "down" : "up", latency: 38, packetloss: 0 }, { ip: "8.8.8.8", status: ctx.scenario === "offline" ? "down" : "up", latency: 41, packetloss: 0 }] },
      { name: "wan6", status: "notracking", enabled: true, up: true, uptime: 84_209, score: 10, lost: 0, trackIps: [] },
      { name: "usb", status: "disabled", enabled: false, up: false, uptime: 0, score: 0, lost: 0, trackIps: [] },
    ],
    policies: [
      { family: "ipv4", name: "wan_only", members: ctx.scenario === "offline" ? [] : [{ interface: "wan", percent: 100 }] },
      { family: "ipv6", name: "wan6_only", members: [{ interface: "wan6", percent: 100 }] },
    ],
    config: [
      { id: "globals", type: "globals", options: { mmx_mask: "0x3F00", logging: "0" } },
      { id: "wan", type: "interface", options: { enabled: "1", family: "ipv4", track_ip: ["1.1.1.1", "8.8.8.8"], reliability: "1", interval: "5", down: "3", up: "3" } },
      { id: "wan_m1_w1", type: "member", options: { interface: "wan", metric: "1", weight: "1" } },
      { id: "wan_only", type: "policy", options: { use_member: ["wan_m1_w1"], last_resort: "unreachable" } },
    ],
  }),
  [`${A}/network/interfaces`]: { interfaces: IFACES },
  [`${A}/network/routes`]: {
    ipv4: [
      route("default", "100.71.4.17", "rmnet_data0", "main", { metric: 10, src: "100.71.4.18" }),
      route("100.71.4.16/30", null, "rmnet_data0", "main", { src: "100.71.4.18", mtu: "1428" }),
      route("192.168.225.0/24", null, "br-lan", "main", { src: "192.168.225.1" }),
      route("10.20.0.0/16", "192.168.225.20", "br-lan", "main", { metric: 5 }),
      route("default", "100.71.4.17", "rmnet_data0", "1", {}),
      route("100.64.0.0/10", null, "tailscale0", "52", {}),
      route("192.168.42.0/24", null, "usb0", "main", { flags: ["linkdown"] }),
      { ...route("192.168.225.255", null, "br-lan", "local"), kind: "broadcast" },
    ],
    ipv6: [route("default", "fe80::8c2a:1ff:fe00:1", "rmnet_data0", "main", { metric: 512 }), route("fd3a:9c1e:77b2::/60", null, "br-lan", "main", {})],
    rules: ["0: from all lookup local", "1001: from all iif rmnet_data0 lookup 1", "2001: from all fwmark 0x100/0x3f00 lookup 1", "5210: from all fwmark 0x80000/0xff0000 lookup main", "32766: from all lookup main", "32767: from all lookup default"],
  },
  [`${A}/network/static-routes`]: (ctx) => ({
    routes: empty(ctx)
      ? []
      : [
          { id: "cfg0a8c3f", family: "ipv4", interface: "lan", target: "10.20.0.0/16", netmask: null, gateway: "192.168.225.20", metric: 5, table: null, disabled: false },
          { id: "cfg0b8c3f", family: "ipv4", interface: "lan", target: "172.16.40.0", netmask: "255.255.255.0", gateway: "192.168.225.20", metric: null, table: null, disabled: true },
        ],
  }),
  [`${A}/network/neighbours`]: {
    neighbours: [
      { address: "192.168.225.20", dev: "br-lan", lladdr: "bc:24:11:5a:10:02", state: "REACHABLE", router: false, family: "ipv4" },
      { address: "192.168.225.34", dev: "br-lan", lladdr: "f0:2f:74:c1:9e:11", state: "STALE", router: false, family: "ipv4" },
      { address: "192.168.225.40", dev: "br-lan", lladdr: "a4:cf:12:7e:01:9c", state: "REACHABLE", router: false, family: "ipv4" },
      { address: "192.168.225.77", dev: "br-lan", lladdr: null, state: "FAILED", router: false, family: "ipv4" },
      { address: "fe80::8c2a:1ff:fe00:1", dev: "rmnet_data0", lladdr: "8e:2a:01:00:00:01", state: "REACHABLE", router: true, family: "ipv6" },
    ],
  },
  [`${A}/network/connections`]: {
    count: 412,
    max: 16384,
    byProto: { tcp: 268, udp: 139, icmp: 5 },
    topTalkers: [
      { address: "192.168.225.20", flows: 301, bytes: 18_442_110_004 },
      { address: "192.168.225.34", flows: 88, bytes: 2_210_448_120 },
      { address: "192.168.225.40", flows: 23, bytes: 912_004_887 },
    ],
    connections: [
      { family: "ipv4", proto: "tcp", state: "ESTABLISHED", ttl: 431_998, src: "192.168.225.20", dst: "151.101.1.69", sport: 51820, dport: 443, bytes: 9_120_448_004, packets: 6_412_004 },
      { family: "ipv4", proto: "udp", state: null, ttl: 118, src: "192.168.225.20", dst: "162.159.193.1", sport: 44012, dport: 2408, bytes: 4_410_222_100, packets: 3_901_210 },
      { family: "ipv4", proto: "tcp", state: "ESTABLISHED", ttl: 431_900, src: "192.168.225.34", dst: "140.82.113.26", sport: 60222, dport: 443, bytes: 1_200_448_870, packets: 912_004 },
      { family: "ipv4", proto: "tcp", state: "TIME_WAIT", ttl: 44, src: "192.168.225.40", dst: "34.120.8.14", sport: 39002, dport: 8883, bytes: 88_412_004, packets: 61_200 },
      { family: "ipv6", proto: "udp", state: null, ttl: 29, src: "fd3a:9c1e:77b2::34", dst: "2606:4700:4700::1111", sport: 53122, dport: 53, bytes: 4_120, packets: 12 },
      { family: "ipv4", proto: "icmp", state: null, ttl: 28, src: "192.168.225.1", dst: "1.1.1.1", sport: null, dport: null, bytes: 1_680, packets: 20 },
    ],
    accounting: true,
  },
  [`${A}/dhcp`]: (ctx) => ({
    hosts: empty(ctx)
      ? []
      : [
          { id: "cfg08fe63", name: "router10", macs: ["bc:24:11:5a:10:02"], ip: "192.168.225.20", leasetime: "", dns: true },
          { id: "cfg09fe63", name: "camera-porch", macs: ["a4:cf:12:7e:01:9c"], ip: "192.168.225.40", leasetime: "24h", dns: true },
        ],
    domains: empty(ctx) ? [] : [{ id: "cfg0a1f15", name: "nas.lan", ip: "192.168.225.50" }, { id: "cfg0b1f15", name: "printer.lan", ip: "192.168.225.61" }],
    leases: empty(ctx)
      ? []
      : [
          { expires: sec(ctx) + 39_200, mac: "bc:24:11:5a:10:02", ip: "192.168.225.20", hostname: "router10" },
          { expires: sec(ctx) + 21_840, mac: "f0:2f:74:c1:9e:11", ip: "192.168.225.34", hostname: "laptop" },
          { expires: sec(ctx) + 80_100, mac: "a4:cf:12:7e:01:9c", ip: "192.168.225.40", hostname: "camera-porch" },
          { expires: sec(ctx) + 4_020, mac: "3e:91:0a:44:b2:d7", ip: "192.168.225.52", hostname: null },
        ],
    now: sec(ctx),
    dnsmasq: [{ id: "cfg01411c", options: { domain: "lan", local: "/lan/", domainneeded: "1", boguspriv: "1", rebind_protection: "1", rebind_localhost: "1", localise_queries: "1", expandhosts: "1", authoritative: "1", logqueries: "0", cachesize: "1000", leasefile: "/tmp/dhcp.leases", resolvfile: "/tmp/resolv.conf.d/resolv.conf.auto", ednspacket_max: "1232" } }],
    editableFlags: ["domainneeded", "boguspriv", "rebind_protection", "rebind_localhost", "localise_queries", "expandhosts", "authoritative", "logqueries"],
    pools: [{ id: "lan", interface: "lan", ignore: false, start: "20", limit: "41", leasetime: "12h" }],
    lanSubnet: "192.168.225.0/24",
  }),
  [`${A}/backup`]: {
    files: ["/etc/config/cellcore", "/etc/config/dhcp", "/etc/config/dropbear", "/etc/config/firewall", "/etc/config/mwan3", "/etc/config/network", "/etc/config/system", "/etc/crontabs/root", "/etc/dropbear/authorized_keys", "/etc/dropbear/dropbear_ed25519_host_key", "/etc/passwd", "/etc/shadow", "/etc/rc.local", "/etc/tailscale/tailscaled.state"],
    count: 14,
    luciAvailable: true,
    luciInstalled: true,
    luciProxyEnabled: true,
  },
  "POST /api/v1/admin/backup/inspect": { entries: 14, files: ["etc/config/network", "etc/shadow"], sensitive: ["etc/shadow", "etc/dropbear/authorized_keys", "etc/config/firewall", "etc/config/network"], bytes: 41_884 },
};

/** Scenario-specific answers for routes that core.mjs and views.mjs already serve. */
export function sysadminOverrides(base) {
  const call = (key, ctx) => {
    const h = base[key];
    return typeof h === "function" ? h(ctx) : h;
  };
  return {
    "/api/v1/system/ota": (ctx) => {
      const b = call("/api/v1/system/ota", ctx);
      if (ctx.scenario === "update") return { ...b, availableVersion: "4.4.0", updateAvailable: true, state: "updateAvailable", lastChecked: sec(ctx) - 1200 };
      if (ctx.scenario === "installing") {
        return {
          ...b,
          availableVersion: "4.4.0",
          updateAvailable: true,
          state: "updateAvailable",
          upgrade: { state: "running", target: "4.4.0", from: ctx.version, startedAt: sec(ctx) - 21 },
          upgradeLog: ["Downloading cellcore_4.4.0_aarch64.ipk", "Signature of the package list verified", "Saving the current version for rollback", "Installing cellcore (4.4.0) to root..."],
        };
      }
      return b;
    },
    "/api/v1/system/firmware-ab": (ctx) => {
      const b = call("/api/v1/system/firmware-ab", ctx);
      if (ctx.scenario === "update") {
        return {
          ...b,
          activeSlot: "_b",
          inactiveSlot: "_a",
          trialBootActive: true,
          rci: { selectedSet: 1, trialBootEnable: 1, trialBootMaxAttempts: 3, trialBootFailedAttempts: 0, imageSetToBoot: 1 },
          projectRev: "01.201.01.201",
          lastState: { status: "trial", lastFlashTs: sec(ctx) - 900, previousSlot: "_a", targetSlot: "_b", scope: "baseband", sourceName: "RM551EGL00AAR01A04M8G_01.201.zip", projectName: "RM551EGL00AAR01A04M8G", partitionsFlashed: ["modem_b", "dsp_b", "tz_b"], verifiedOnBoot: false, message: "Booted slot B on trial", log: [] },
        };
      }
      if (ctx.scenario === "installing") {
        return {
          ...b,
          job: {
            running: true,
            dryRun: false,
            phase: "flashing",
            currentPartition: "modem_b",
            completed: 7,
            total: 24,
            startedAt: sec(ctx) - 95,
            log: ["Package verified: RM551EGL00AAR01A04M8G_01.201.zip", "Target slot B (standby)", "aboot_b written and read back", "tz_b written and read back", "hyp_b written and read back", "Writing modem_b: 41 of 188 MiB"],
          },
        };
      }
      return b;
    },
  };
}
