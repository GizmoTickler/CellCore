/**
 * Core fixtures: the bootstrap payload, the live WebSocket frames and the handful of endpoints
 * the shell and the Status page read. Shapes follow src/types/cellcore.ts and src/types/obs.ts.
 *
 * The radio part (serving cell, carriers, antenna chains, bearers, internals) comes from
 * modem-status.json, a capture from a production gateway with addresses and the cell identity
 * replaced. Histories, usage, events and speed tests are generated around "now" with a seeded
 * generator, so two runs draw the same shapes.
 */
import { safetyEvents } from "./safety.mjs";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { cellularFrames } from "./cellular.mjs";

const CAPTURE = JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), "modem-status.json"), "utf8"));

const GB = 1024 ** 3;
const MB = 1024 ** 2;
const DAY = 86_400_000;

export function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const pad = (n) => String(n).padStart(2, "0");
const hhmm = (ts) => {
  const d = new Date(ts);
  return `${pad(d.getHours())}:${pad(d.getMinutes())}`;
};
export const ymd = (ts) => {
  const d = new Date(ts);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
};
const round1 = (n) => Math.round(n * 10) / 10;

const SCN = {
  online: { rsrp: [-81, -74, -77, -71], sinr: [22, 22, 11, 11], rsrq: [-10, -10, -10, -10], serving: { rsrp: -75, rsrq: -10, sinr: 22 } },
  degraded: { rsrp: [-118, -109, -113, -111], sinr: [1, 4, -1, 2], rsrq: [-17, -15, -18, -16], serving: { rsrp: -112, rsrq: -16, sinr: 2 } },
};

function radio(scenario) {
  return scenario === "degraded" ? SCN.degraded : SCN.online;
}

function modem(ctx, jitter = 0) {
  const { scenario, now } = ctx;
  const r = radio(scenario);
  const none = scenario === "noservice" || scenario === "radio-off";
  const j = (v) => v + jitter;
  return {
    updatedAt: Math.floor(now / 1000),
    operator: none ? "" : CAPTURE.operator,
    serving: none ? null : { ...CAPTURE.serving, ...r.serving, rsrp: j(r.serving.rsrp) },
    carriers: none ? [] : scenario === "degraded" ? CAPTURE.carriers.slice(0, 2) : CAPTURE.carriers,
    mimo: none
      ? { rsrp: [null, null, null, null], rsrq: [null, null, null, null], sinr: [null, null, null, null], rat: "" }
      : { rat: CAPTURE.mimo.rat, rsrp: r.rsrp.map(j), sinr: r.sinr, rsrq: r.rsrq },
    bearers: none ? [] : CAPTURE.bearers.map((b) => ({ ...b, apn: b.apn || "fast.t-mobile.com" })),
    timeAdvance: none ? {} : { nr5gRaw: 23, nr5gSteps: 23, nr5gMeters: 1797, activeMeters: 1797 },
    thermals: [
      { sensor: "sdr0", celsius: 46, domain: "rf" },
      { sensor: "mmw0", celsius: 41, domain: "rf" },
      { sensor: "cpuss-0", celsius: 52, domain: "soc" },
      { sensor: "modem-lte-sub6-pa1", celsius: 49, domain: "pa" },
      { sensor: "xo-therm", celsius: 44, domain: "board" },
    ],
    identity: {
      manufacturer: "Quectel",
      model: "RM551E-GL",
      revision: "RM551EGL00AAR01A04M8G",
      rel: "Release 17",
      maskedImei: "86•••••••••4417",
      maskedIccid: "8901•••••••••••3092",
      maskedImsi: "31026•••••••21",
      phoneNumber: "+1 555 010 0142",
      simSlot: 1,
      cfun: scenario === "radio-off" ? 0 : 1,
      hasPreviousImei: false,
    },
    publicIp: none ? null : "172.58.121.37",
  };
}

/** One-minute signal buckets for the last three hours, with a dip about 70 minutes ago. */
function signalHistory(ctx, metric) {
  if (ctx.scenario === "empty" || ctx.scenario === "noservice" || ctx.scenario === "radio-off") return [];
  const r = radio(ctx.scenario);
  const rand = rng(metric === "rsrp" ? 11 : metric === "sinr" ? 12 : 13);
  const minute = Math.floor(ctx.now / 60_000) * 60_000;
  const out = [];
  for (let i = 179; i >= 0; i--) {
    const ts = minute - i * 60_000;
    const dip = Math.exp(-(((i - 70) / 9) ** 2));
    const drift = Math.sin(i / 23) * (metric === "rsrp" ? 1.6 : 1.1);
    const depth = metric === "rsrp" ? 9 : metric === "sinr" ? 8 : 3;
    const chains = r[metric].map((base) => Math.round(base + drift - dip * depth + (rand() - 0.5) * 1.6));
    const value = round1(chains.reduce((a, b) => a + b, 0) / chains.length);
    out.push({ ts, label: hhmm(ts), value, chains });
  }
  return out;
}

/** Throughput as a function of the second within a two-minute loop: idle, one burst, idle. */
function trafficAt(sec, scenario) {
  if (scenario === "noservice" || scenario === "radio-off" || scenario === "offline") return { rx: 0, tx: 0 };
  const s = ((sec % 120) + 120) % 120;
  const scale = scenario === "degraded" ? 0.06 : 1;
  const burst = Math.exp(-(((s - 74) / 11) ** 2));
  const wobble = Math.sin(s / 3.1) * 0.5 + Math.sin(s / 7.3) * 0.5;
  const rx = (38e6 + wobble * 9e6 + burst * 274e6) * scale;
  const tx = (9e6 + Math.cos(s / 4.7) * 2.2e6 + burst * 31e6) * scale;
  return { rx: Math.max(0, Math.round(rx)), tx: Math.max(0, Math.round(tx)) };
}

function interfaces(ctx, sec) {
  const { rx, tx } = trafficAt(sec, ctx.scenario);
  const up = ctx.scenario !== "noservice" && ctx.scenario !== "radio-off";
  return [
    { name: "rmnet_data1", state: up ? "up" : "down", rx: { bytesTotal: 81_204_337_120 + sec * 4_000_000, bps: rx, packetsPerSec: Math.round(rx / 9600) }, tx: { bytesTotal: 9_120_448_211 + sec * 900_000, bps: tx, packetsPerSec: Math.round(tx / 7200) } },
    { name: "eth0", state: "up", rx: { bytesTotal: 9_340_118_004 + sec * 900_000, bps: tx, packetsPerSec: Math.round(tx / 7200) }, tx: { bytesTotal: 82_660_190_873 + sec * 4_000_000, bps: rx, packetsPerSec: Math.round(rx / 9600) } },
  ];
}

function dailyUsage(ctx, days = 45) {
  if (ctx.scenario === "empty") return [];
  const rand = rng(21);
  const heavy = ctx.scenario === "failover" ? 1.55 : 1;
  const out = [];
  for (let i = days - 1; i >= 0; i--) {
    const ts = ctx.now - i * DAY;
    const dow = new Date(ts).getDay();
    const weekend = dow === 0 || dow === 6 ? 1.5 : 1;
    const rx = (1.6 + rand() * 2.1) * weekend * heavy * GB;
    const tx = rx * (0.09 + rand() * 0.06);
    const part = i === 0 ? (new Date(ts).getHours() * 60 + new Date(ts).getMinutes()) / 1440 : 1;
    out.push({ date: ymd(ts), rxBytes: Math.round(rx * part), txBytes: Math.round(tx * part) });
  }
  return out;
}

const CYCLE_DAY = 18;

function cycleBounds(now) {
  const d = new Date(now);
  const start = new Date(d.getFullYear(), d.getMonth() - (d.getDate() < CYCLE_DAY ? 1 : 0), CYCLE_DAY);
  const next = new Date(start.getFullYear(), start.getMonth() + 1, CYCLE_DAY);
  return { start: start.getTime(), next: next.getTime() };
}

export function dataUsage(ctx) {
  const daily = dailyUsage(ctx);
  const { start } = cycleBounds(ctx.now);
  const inCycle = daily.filter((d) => d.date >= ymd(start));
  const today = daily[daily.length - 1] ?? { rxBytes: 0, txBytes: 0 };
  const sum = (rows, k) => rows.reduce((a, r) => a + r[k], 0);
  const months = new Map();
  for (const d of daily) {
    const m = d.date.slice(0, 7);
    const cur = months.get(m) ?? { month: m, rxBytes: 0, txBytes: 0 };
    cur.rxBytes += d.rxBytes;
    cur.txBytes += d.txBytes;
    months.set(m, cur);
  }
  return {
    billingCycleDay: CYCLE_DAY,
    quotaBytes: 100 * GB,
    lastIface: "rmnet_data1",
    lastRawRx: 81_204_337_120,
    lastRawTx: 9_120_448_211,
    daily,
    monthly: [...months.values()],
    usageSummary: { todayRx: today.rxBytes, todayTx: today.txBytes, monthRx: sum(inCycle, "rxBytes"), monthTx: sum(inCycle, "txBytes") },
  };
}

export function usageCycle(ctx) {
  const usage = dataUsage(ctx);
  const { start, next } = cycleBounds(ctx.now);
  const daily = usage.daily.filter((d) => d.date >= ymd(start));
  const rxBytes = usage.usageSummary.monthRx;
  const txBytes = usage.usageSummary.monthTx;
  const totalBytes = rxBytes + txBytes;
  const cycleDays = Math.round((next - start) / DAY);
  const daysElapsed = Math.max(1, Math.ceil((ctx.now - start) / DAY));
  const projectedBytes = Math.round((totalBytes / daysElapsed) * cycleDays);
  const quotaBytes = usage.quotaBytes;
  const prev = usage.daily.filter((d) => d.date < ymd(start));
  const prx = prev.reduce((a, r) => a + r.rxBytes, 0);
  const ptx = prev.reduce((a, r) => a + r.txBytes, 0);
  const usedPct = round1((totalBytes / quotaBytes) * 100);
  return {
    cycleDay: CYCLE_DAY,
    cycleStart: ymd(start),
    cycleEnd: ymd(next - DAY),
    nextCycleStart: ymd(next),
    cycleDays,
    daysElapsed,
    daysRemaining: cycleDays - daysElapsed,
    rxBytes,
    txBytes,
    totalBytes,
    projectedBytes,
    quotaBytes,
    usedPct,
    projectedPct: round1((projectedBytes / quotaBytes) * 100),
    thresholds: [50, 80, 95],
    thresholdsFired: [50, 80, 95].filter((t) => usedPct >= t),
    today: usage.daily[usage.daily.length - 1] ?? { date: ymd(ctx.now), rxBytes: 0, txBytes: 0 },
    daily,
    previousCycle: prev.length ? { start: prev[0].date, end: prev[prev.length - 1].date, rxBytes: prx, txBytes: ptx, totalBytes: prx + ptx } : null,
    lifetime: { rxBytes: 1_284 * GB, txBytes: 171 * GB },
    standby: { todayBytes: 41 * MB, floorBytes: 200 * MB, alertedToday: false },
    alerts: { thresholdsEnabled: true, standbyFloorBytes: 200 * MB },
  };
}

function pingHistory(ctx) {
  if (ctx.scenario === "empty" || ctx.scenario === "noservice" || ctx.scenario === "radio-off") return [];
  const rand = rng(31);
  const out = [];
  for (let i = 59; i >= 0; i--) {
    const ts = ctx.now - i * 5000 - 1500;
    out.push(pingPoint(ctx.scenario, ts, rand, i));
  }
  return out;
}

function pingPoint(scenario, ts, rand, age) {
  let ok = true;
  let latency = round1(27 + rand() * 9 + (rand() > 0.93 ? 30 : 0));
  if (scenario === "degraded") {
    ok = rand() > 0.3;
    latency = round1(140 + rand() * 120);
  }
  if (scenario === "offline" && age < 6) ok = false;
  return { timestamp: new Date(ts).toISOString(), ts, host: "1.1.1.1", latency: ok ? latency : 0, packetLoss: ok ? 0 : 100, ok };
}

function uptime(seconds, connected = true) {
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  return { uptimeSeconds: seconds, uptimeFormatted: d > 0 ? `${d}d ${h}h ${m}m` : `${h}h ${m}m`, isConnected: connected, disconnectCount: 2, timestamp: Date.now() };
}

export function speedtestHistory(ctx) {
  if (ctx.scenario === "empty") return [];
  const rand = rng(41);
  const out = [];
  for (let i = 0; i < 8; i++) {
    const ts = ctx.now - (i * 1.7 + 0.2) * DAY - i * 3_600_000;
    const dl = 410 + rand() * 310;
    out.push({
      id: `st-${8 - i}`,
      timestamp: new Date(ts).toISOString(),
      ts,
      downloadMbps: round1(dl),
      uploadMbps: round1(38 + rand() * 44),
      downloadLowMbps: round1(dl * 0.75),
      downloadHighMbps: round1(dl * 1.2),
      uploadLowMbps: round1(48 + rand() * 8),
      uploadHighMbps: round1(90 + rand() * 12),
      pingMs: round1(24 + rand() * 12),
      jitterMs: round1(1.4 + rand() * 4),
      packetLoss: i === 3 ? 0.4 : 0,
      dlLatencyIqm: round1(41 + rand() * 30),
      ulLatencyIqm: round1(52 + rand() * 45),
      bufferbloatGrade: ["A", "A", "B", "A", "C", "B", "A", "B"][i],
      isp: "T-Mobile USA",
      serverId: 14236,
      serverName: "Frontier",
      serverLocation: "Dallas, TX",
      externalIp: "172.58.121.37",
      resultUrl: null,
      engine: i % 3 === 2 ? "mlab" : "native",
      rf: { rat: "NR5G-SA", band: "n41", pci: 589, caCount: 4, caBandwidthMhz: 200, rsrp: -75 - Math.round(rand() * 5), sinr: 18 + Math.round(rand() * 5) },
    });
  }
  return out;
}

export function settings() {
  return {
    temperatureUnit: "celsius",
    measurementUnit: "mi",
    httpsRedirect: true,
    pingEnabled: true,
    pingHost: "1.1.1.1",
    pingIntervalSec: 5,
    keepAliveEnabled: false,
    ethLinkSpeed: "auto",
    ttlValue: 65,
    hlValue: 65,
    mtuValue: 1420,
    customDns: ["1.1.1.1", "9.9.9.9"],
    scheduledRebootEnabled: true,
    scheduledRebootTime: "04:15",
    scheduledRebootDays: ["sun"],
    quecwatchEnabled: true,
    quecwatchTarget: "1.1.1.1",
    quecwatchIntervalSec: 30,
    quecwatchFailures: 4,
    quecwatchMaxRetries: 3,
    quecwatchConnectionRefresh: true,
    quecwatchAutoSimFailover: false,
    preferredSimSlot: 1,
    simFailbackMins: 30,
    quecwatchHighLatency: false,
    quecwatchLatencyCeiling: 400,
    cellLockSchedEnabled: false,
    cellLockStartTime: "22:00",
    cellLockEndTime: "06:00",
    cellLockLte: "",
    cellLockNr5g: "",
    cellLockLtePersist: false,
    cellLockNr5gPersist: false,
    cellLockDeadmanEnabled: true,
    cellLockDeadmanSecs: 180,
    antennaLabels: ["Roof NE", "Roof NW", "Roof SE", "Roof SW"],
  };
}

export function internals() {
  return { ...CAPTURE.internals };
}

export function events(ctx) {
  if (ctx.scenario === "empty") return [];
  const s = Math.floor(ctx.now / 1000);
  const rows = [
    [4 * 60, "ca_change", "info", "Carrier aggregation changed", { from: "n41 + n25 + n41", to: "n41 + n66 + n25 + n41", carriers: 4 }],
    [38 * 60, "handover", "info", "Handover to PCI 589", { fromPci: 612, toPci: 589, band: "n41" }],
    [70 * 60, "antenna_degraded", "warning", "Antenna 1 is 10 dB below the strongest chain", { chain: 1, spreadDb: 10 }],
    [3 * 3600, "public_ip_change", "info", "Public address changed", { from: "172.58.118.204", to: "172.58.121.37" }],
    [5 * 3600 + 400, "sms_received", "info", "Text message from 456", { sender: "456" }],
    [9 * 3600, "usage_threshold", "warning", "50 % of the monthly data plan used", { thresholdPct: 50 }],
    [14 * 3600, "band_change", "info", "Primary band changed to n41", { from: "n71", to: "n41" }],
    [22 * 3600, "quecwatch_recovery", "warning", "LinkWatch refreshed the data session", { step: "connection_refresh", retry: 1 }],
    [22 * 3600 + 40, "registration_regained", "info", "Registered on T-Mobile", { rat: "NR5G-SA" }],
    [22 * 3600 + 95, "registration_lost", "critical", "Lost network registration", { lastPci: 589 }],
    [31 * 3600, "scheduled_reboot", "info", "Scheduled restart", {}],
    [31 * 3600 - 80, "daemon_start", "info", "CellCore started", { version: ctx.version }],
    [52 * 3600, "failover_end", "info", "Failover ended after 41 min", { durationSecs: 2460, bytes: 1_840_000_000 }],
    [52 * 3600 + 2460, "failover_start", "warning", "Carrying failover traffic", { source: "hint" }],
  ];
  const out = rows.map(([age, type, severity, title, detail], i) => ({ id: 400 - i, ts: s - age, type, severity, title, detail }));
  if (ctx.scenario === "failover") out.unshift({ id: 401, ts: s - 780, type: "failover_start", severity: "warning", title: "Carrying failover traffic", detail: { source: "hint" } });
  return [...out, ...safetyEvents(ctx)].sort((a, b) => b.ts - a.ts);
}

const EVENT_TYPES = [
  "handover", "band_change", "rat_change", "ca_change", "registration_lost", "registration_regained", "bearer_change", "public_ip_change",
  "quecwatch_recovery", "r10_action", "scheduled_reboot", "daemon_start", "ota_install", "failover_start", "failover_end", "work_deferred",
  "forced_action", "usage_threshold", "standby_leak", "sms_received", "vpn", "antenna_degraded", "thermal_throttle", "sar_backoff",
  "air_cipher_null", "modem_ssr", "cell_lock_bypassed", "login_throttled", "radio_reverted", "safe_mode", "certificate",
];

export function failover(ctx) {
  const s = Math.floor(ctx.now / 1000);
  const active = ctx.scenario === "failover";
  return {
    active,
    source: active ? "hint" : null,
    since: active ? s - 780 : 0,
    avgBps: active ? 41_000_000 : 310_000,
    avgPps: active ? 4_100 : 9,
    baselineBps: 2_000_000,
    activityPps: 50,
    throughputActive: false,
    hint: { role: active ? "active" : "standby", ageSecs: 12, fresh: true },
    episode: active ? { startedAt: s - 780, bytes: 612 * MB, source: "hint" } : null,
    lastEpisode: ctx.scenario === "empty" ? null : { startedAt: s - 52 * 3600 - 2460, endedAt: s - 52 * 3600, durationSecs: 2460, bytes: 1_840_000_000, source: "hint" },
    episodesTotal: ctx.scenario === "empty" ? 0 : 3,
    deferredRebootAt: null,
    config: { throughputDetect: true, baselineBps: 2_000_000, sustainSecs: 30, releaseSecs: 120, hintTtlSecs: 60, activityPps: 50, activityMinBps: 64_000 },
  };
}

export function bootstrap(ctx) {
  const sec = Math.floor(ctx.now / 1000);
  const history = [];
  if (ctx.scenario !== "empty") {
    for (let i = 119; i >= 0; i--) {
      const { rx, tx } = trafficAt(sec - i, ctx.scenario);
      history.push({ ts: (sec - i) * 1000, rxBps: rx, txBps: tx });
    }
  }
  const connected = ctx.scenario !== "noservice" && ctx.scenario !== "radio-off";
  return {
    version: ctx.version,
    modem: modem(ctx),
    signalHistory: { rsrp: signalHistory(ctx, "rsrp"), sinr: signalHistory(ctx, "sinr") },
    rsrqHistory: signalHistory(ctx, "rsrq"),
    traffic: { primaryIface: "rmnet_data1", lanIface: "eth0", interfaces: interfaces(ctx, sec), history },
    dataUsage: dataUsage(ctx),
    pingHistory: pingHistory(ctx),
    memory: { total: 1_920 * MB, used: 742 * MB, available: 1_178 * MB, percent: 38.6, timestamp: new Date(ctx.now).toISOString() },
    deviceUptime: uptime(9 * 86400 + 4 * 3600 + 12 * 60),
    sessionUptime: uptime(connected ? 22 * 3600 - 40 : 0, connected),
    internals: internals(),
    speedtest: { running: false, phase: "idle", progress: 0, pingMs: null, jitterMs: null, downloadMbps: null, uploadMbps: null, samples: [] },
    speedtestHistory: speedtestHistory(ctx),
    settings: settings(),
    antennaAlign: { active: false, expiresAt: 0, rsrp: [], sinr: [], rsrq: [], peakRsrp: [], peakSinr: [], samples: 0, updatedAt: 0 },
    alerts: [],
  };
}

/** Frames one connected socket gets on second `tick`: traffic every second, the rest slower. */
export function liveFrames(ctx, tick) {
  const sec = Math.floor(ctx.now / 1000);
  const usage = dataUsage(ctx).usageSummary;
  const frames = [{ channel: "network-monitor", interfaces: interfaces(ctx, sec), usageSummary: usage }];
  if (tick % 2 === 0) frames.push({ channel: "rf_snapshot", modem: modem(ctx, tick % 8 === 4 ? -1 : 0) });
  if (tick % 5 === 0 && ctx.scenario !== "noservice" && ctx.scenario !== "radio-off") {
    frames.push({ channel: "ping", ...pingPoint(ctx.scenario, ctx.now, rng(sec), 0) });
  }
  if (tick % 10 === 0) {
    frames.push({ channel: "memory", total: 1_920 * MB, used: 742 * MB + (tick % 30) * MB, available: 1_178 * MB });
    frames.push({ channel: "device-uptime", ...uptime(9 * 86400 + 4 * 3600 + 12 * 60 + tick) });
  }
  // Antenna Aim samples, only while that view has asked for them.
  frames.push(...cellularFrames(ctx, tick));
  return frames;
}

export const coreRoutes = {
  "/api/v1/failover": (ctx) => failover(ctx),
  "/api/v1/failover/config": (ctx) => failover(ctx),
  "/api/v1/events": (ctx) => {
    let rows = events(ctx);
    const type = ctx.url.searchParams.get("type");
    const severity = ctx.url.searchParams.get("severity");
    if (type) rows = rows.filter((e) => type.split(",").includes(e.type));
    if (severity) rows = rows.filter((e) => e.severity === severity);
    const counts = {};
    for (const e of events(ctx)) counts[e.type] = (counts[e.type] ?? 0) + 1;
    return { events: rows.slice(0, Number(ctx.url.searchParams.get("limit") ?? 200)), stored: events(ctx).length, countsSinceStart: counts, types: EVENT_TYPES };
  },
  "/api/v1/overview/pulse": (ctx) => ({
    linkWatch: { enabled: true, state: ctx.scenario === "offline" ? "recovering" : "healthy", retry: ctx.scenario === "offline" ? 2 : 0 },
    cellLock: { active: false, saved: false, bypassed: false, bypassReason: "", pci: null, earfcn: null },
    dsp: { tmdThrottling: false, sarState: 0 },
    warp: { mode: "off", usable: false },
    tailscale: { enabled: true, running: true, loggedIn: true },
    cloudflared: { enabled: true, running: true, haConnections: 4 },
  }),
  "/api/v1/system/firmware-ab": () => ({
    supported: true,
    totalMtds: 58,
    abBaseCount: 24,
    activeSlot: "_a",
    inactiveSlot: "_b",
    slotAUnbootable: false,
    slotBUnbootable: false,
    trialBootActive: false,
    rci: { selectedSet: 0, trialBootEnable: 0, trialBootMaxAttempts: 3, trialBootFailedAttempts: 0, imageSetToBoot: 0 },
    projectName: "RM551EGL00AAR01A04M8G",
    projectRev: "01.200.01.200",
    tmpAvailMib: 612,
    abUpdaterEnabled: true,
    mirrorCopyEnabled: false,
    job: { running: false, dryRun: false, phase: "idle", completed: 0, total: 0, log: [] },
    lastState: { status: "idle", partitionsFlashed: [], verifiedOnBoot: true, log: [] },
  }),
  "/api/v1/system/firmware-ab/staged": () => ({ files: [{ path: "/usrdata/firmware/RM551EGL00AAR01A04M8G_01.200.zip", name: "RM551EGL00AAR01A04M8G_01.200.zip", sizeBytes: 412_884_992, mtimeSecs: Math.floor(Date.now() / 1000) - 3 * 86400 }] }),
  "/api/v1/network/data-usage": (ctx) => {
    // The stored state only; month totals are in /data-usage/cycle and the WebSocket frame.
    const { usageSummary: _, ...stored } = dataUsage(ctx);
    return stored;
  },
  "/api/v1/network/data-usage/cycle": (ctx) => usageCycle(ctx),
  "/api/v1/speedtest/history": (ctx) => ({ history: speedtestHistory(ctx) }),
  "/api/v1/system/settings": () => settings(),
  "/api/v1/system/internals": () => internals(),
  "POST /api/v1/modem/refresh": () => ({ status: "success" }),
};
