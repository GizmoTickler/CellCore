#!/usr/bin/env node
/**
 * Dev-only mock gateway. Serves the built console (`dist/`) and answers the daemon's HTTP API
 * and telemetry WebSocket from fixtures, so every view can be looked at without a modem.
 * Nothing here ships in the package.
 *
 *   npm run build && node scripts/dev/mock-server.mjs [--port 4173] [--dist dist]
 *   open http://127.0.0.1:4173/
 *
 * Query parameters on the document URL (applied before the app boots, then stripped):
 *
 *   ?theme=light|dark|black|auto    appearance (auto follows the OS setting)
 *   ?auth=0|1                       signed out / signed in (default 1)
 *   ?scenario=<name>                which link state the fixtures describe (default "online")
 *
 *   e.g. http://127.0.0.1:4173/?theme=dark&scenario=degraded#/cellular/signal
 *
 * Scenarios: online, degraded (weak signal, lossy probes), offline (probes get no reply),
 * noservice, radio-off, failover (carrying failover traffic, 78 % of plan used), empty (fresh
 * gateway: no history, events, messages or speed tests), stale (socket opens, no frames),
 * down (session check answers 503), login-error (every sign-in attempt is refused), and the safety-net
 * scenarios in fixtures/safety.mjs (trial, trial-retry, trial-refused, safe-mode, setup, rsa-cert).
 *
 * Signing in on the mock accepts any password except "wrong".
 *
 * Fixtures: `fixtures/modem-status.json` is a capture from a production gateway with the
 * addresses and cell identity replaced. `fixtures/core.mjs` builds the bootstrap payload and the
 * live frames around it; `fixtures/views.mjs` holds one entry per remaining GET endpoint. A GET
 * that no fixture answers returns 404 and is listed at /__mock/log, so a view that still needs a
 * fixture is easy to find. Writes (POST/PUT/DELETE) answer `{ "status": "success" }` unless a
 * fixture says otherwise.
 */
import { createHash, randomBytes } from "node:crypto";
import { existsSync, readFileSync, statSync } from "node:fs";
import http from "node:http";
import { dirname, extname, join, normalize, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { bootstrap, liveFrames, coreRoutes } from "./fixtures/core.mjs";
import { viewRoutes } from "./fixtures/views.mjs";
import { createDataplaneState, dataplaneMock, resetDataplaneState } from "./fixtures/dataplane-state.mjs";
import { netdiagRoutes, netdiagOverrides } from "./fixtures/netdiag.mjs";
import { sysadminRoutes, sysadminOverrides, SYSADMIN_SCENARIOS } from "./fixtures/system-admin.mjs";
import { SAFETY_SCENARIOS, createSafetyState, resetSafety, safetyAuth, safetyBootstrap, safetyFrames, safetyRoutes } from "./fixtures/safety.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, "../..");

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json",
  ".webmanifest": "application/manifest+json",
  ".woff2": "font/woff2",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".txt": "text/plain; charset=utf-8",
};

export const SCENARIOS = [
  "online",
  "degraded",
  "offline",
  "noservice",
  "radio-off",
  "failover",
  "empty",
  "stale",
  "down",
  "login-error",
  "speedtest",
  "dns-degraded",
  "passthrough-v4",
  "v6-fallback",
  "short-ttl",
  "router-verified",
  ...SYSADMIN_SCENARIOS,
  ...SAFETY_SCENARIOS,
];

function cookies(req) {
  const out = {};
  for (const part of String(req.headers.cookie ?? "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

function json(res, status, body, headers = {}) {
  res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store", ...headers });
  res.end(JSON.stringify(body));
}

function readBodyRaw(req) {
  return new Promise((done) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const text = Buffer.concat(chunks).toString("utf8");
      if (!text.trim()) return done({ text, body: {}, invalid: false });
      try {
        done({ text, body: JSON.parse(text), invalid: false });
      } catch {
        done({ text, body: {}, invalid: true });
      }
    });
  });
}

function readBody(req) {
  return readBodyRaw(req).then((r) => r.body);
}

/** The inline script the document gets when the URL carries mock parameters. */
function seedScript(params) {
  const lines = [];
  const theme = params.get("theme");
  if (theme) {
    lines.push(`localStorage.removeItem("qm-theme-v32");`);
    if (theme === "auto") lines.push(`localStorage.removeItem("qm-theme-mode");localStorage.setItem("qm-skin","default");`);
    else if (theme === "black") lines.push(`localStorage.setItem("qm-theme-mode","dark");localStorage.setItem("qm-skin","black");`);
    else lines.push(`localStorage.setItem("qm-theme-mode",${JSON.stringify(theme)});localStorage.setItem("qm-skin","default");`);
  }
  const auth = params.get("auth") ?? "1";
  lines.push(`document.cookie="mock_auth=${auth === "0" ? "0" : "1"};path=/";`);
  lines.push(auth === "0" ? `localStorage.removeItem("cellcore-session-hint");localStorage.removeItem("qm-session-hint");` : `localStorage.setItem("cellcore-session-hint","1");localStorage.setItem("qm-session-hint","1");`);
  lines.push(`document.cookie="mock_scenario=${encodeURIComponent(params.get("scenario") ?? "online")};path=/";`);
  const keepSearch = params.get("wizard") === "1" ? "?wizard=1" : "";
  lines.push(`history.replaceState(null,"",location.pathname+${JSON.stringify(keepSearch)}+location.hash);`);
  return `<script>try{${lines.join("")}}catch(e){}</script>`;
}

/** Minimal RFC 6455 server side: text frames out, close/ping in. Enough for the console. */
function wsAccept(req, socket) {
  const key = req.headers["sec-websocket-key"];
  const accept = createHash("sha1").update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest("base64");
  socket.write(
    ["HTTP/1.1 101 Switching Protocols", "Upgrade: websocket", "Connection: Upgrade", `Sec-WebSocket-Accept: ${accept}`, "", ""].join("\r\n")
  );
  const send = (obj) => {
    if (socket.destroyed) return;
    const payload = Buffer.from(JSON.stringify(obj), "utf8");
    let head;
    if (payload.length < 126) head = Buffer.from([0x81, payload.length]);
    else if (payload.length < 65536) {
      head = Buffer.alloc(4);
      head[0] = 0x81;
      head[1] = 126;
      head.writeUInt16BE(payload.length, 2);
    } else {
      head = Buffer.alloc(10);
      head[0] = 0x81;
      head[1] = 127;
      head.writeBigUInt64BE(BigInt(payload.length), 2);
    }
    socket.write(Buffer.concat([head, payload]));
  };
  socket.on("data", (buf) => {
    const op = buf[0] & 0x0f;
    if (op === 0x8) socket.end(Buffer.from([0x88, 0x00]));
    else if (op === 0x9) socket.write(Buffer.from([0x8a, 0x00]));
  });
  socket.on("error", () => socket.destroy());
  return send;
}

export function createMockServer({ dist = join(ROOT, "dist"), quiet = true } = {}) {
  const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
  const safety = createSafetyState();
  const dataplane = createDataplaneState();
  const routes = { ...viewRoutes, ...netdiagRoutes, ...sysadminRoutes, ...coreRoutes, ...netdiagOverrides, ...safetyRoutes(safety) };
  Object.assign(routes, sysadminOverrides({ ...routes }));
  const baseNetworkLan = routes["/api/v1/network/lan"];
  routes["/api/v1/network/lan"] = (ctx) => {
    const out = typeof baseNetworkLan === "function" ? baseNetworkLan(ctx) : baseNetworkLan;
    const ethSupportedSpeeds = out?.ethSupportedSpeeds ?? ["100", "1000", "2500", "5000", "10000"];
    return {
      ...out,
      ethSupportedSpeeds,
      ethLink: {
        ...out?.ethLink,
        supportedSpeeds: out?.ethLink?.supportedSpeeds ?? ethSupportedSpeeds,
      },
    };
  };
  const log = { requests: [], unmocked: new Set() };
  let v43State = null;

  const resetV43State = () => {
    v43State = null;
  };
  const ensureV43State = (ctx) => {
    if (!v43State || v43State.scenario !== ctx.scenario) {
      v43State = {
        scenario: ctx.scenario,
        esim: structuredClone(viewRoutes["/api/v1/cellular/esim"](ctx)),
        gnss: structuredClone(viewRoutes["/api/v1/cellular/gnss"](ctx)),
        ussd: structuredClone(viewRoutes["/api/v1/cellular/ussd"](ctx)),
        shaper: structuredClone(viewRoutes["/api/v1/dataplane/shaper"](ctx)),
        clat: structuredClone(viewRoutes["/api/v1/dataplane/clat"](ctx)),
        slices: structuredClone(viewRoutes["/api/v1/dataplane/slices"](ctx)),
        usbGadget: structuredClone(sysadminRoutes["/api/v1/system/usb-gadget"](ctx)),
        wireguard: structuredClone(viewRoutes["/api/v1/vpn/wireguard"](ctx)),
      };
    }
    return v43State;
  };

  const buildSliceRuntime = (slices, nowMs) =>
    slices.map((s, idx) => ({
      id: s.id,
      enabled: s.enabled !== false,
      vlanIface: `${(s.parentIface || "eth0").trim()}.${s.vlanId}`,
      rmnetIface: `rmnet_data${Math.max(0, Number(s.muxId || 2) - 1)}`,
      routeTable: 260 + idx,
      rulePriority: 2600 + idx,
      active: s.enabled !== false,
      lastError: null,
      updatedAtMs: nowMs,
    }));

  const buildRedactedWgConf = (t) => {
    const lines = ["[Interface]", "PrivateKey = <REDACTED>"];
    if (t.addresses?.length) lines.push(`Address = ${t.addresses.join(", ")}`);
    if (t.listenPort > 0) lines.push(`ListenPort = ${t.listenPort}`);
    if (t.mtu > 0) lines.push(`MTU = ${t.mtu}`);
    if (t.fwmark > 0) lines.push(`FwMark = 0x${t.fwmark.toString(16)}`);
    for (const p of t.peers ?? []) {
      lines.push("", "[Peer]", `PublicKey = ${p.publicKey}`);
      if (p.hasPresharedKey) lines.push("PresharedKey = <REDACTED>");
      if (p.endpoint) lines.push(`Endpoint = ${p.endpoint}`);
      if (p.allowedIps?.length) lines.push(`AllowedIPs = ${p.allowedIps.join(", ")}`);
      if (p.persistentKeepalive > 0) lines.push(`PersistentKeepalive = ${p.persistentKeepalive}`);
    }
    return `${lines.join("\n")}\n`;
  };

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, "http://mock");
    const path = url.pathname;
    const ck = cookies(req);
    const scenario = SCENARIOS.includes(ck.mock_scenario) ? ck.mock_scenario : "online";
    const authed = ck.mock_auth !== "0";
    const ctx = { scenario, version: pkg.version, url, now: Date.now() };

    if (path === "/__mock/log") {
      return json(res, 200, { unmocked: [...log.unmocked].sort(), requests: log.requests.slice(-400) });
    }

    if (path.startsWith("/api/")) {
      log.requests.push(`${req.method} ${path}`);
      if (!quiet) console.log(req.method, path);

      if (path === "/api/v1/auth/status") {
        if (scenario === "down") return json(res, 503, { error: "cellcored is starting" });
        return json(res, 200, authed ? { authenticated: true, state: "valid", csrfToken: "mock-csrf", version: pkg.version, ...safetyAuth(safety, ctx) } : { authenticated: false, state: "invalid" });
      }
      if (path === "/api/v1/auth/login" && req.method === "POST") {
        const body = await readBody(req);
        if (scenario === "login-error" || body.password === "wrong") {
          return json(res, 401, { status: "failed", error: "Wrong password. 4 attempts left before a 5 minute lockout." });
        }
        return json(res, 200, { status: "success", csrfToken: "mock-csrf" }, { "set-cookie": "mock_auth=1; Path=/" });
      }
      if (path === "/api/v1/auth/logout") {
        return json(res, 200, { status: "success" }, { "set-cookie": "mock_auth=0; Path=/" });
      }
      if (path === "/api/v1/public/preview") {
        const b = bootstrap(ctx);
        return json(res, 200, { operator: b.modem.operator, rat: b.modem.serving?.rat ?? null, signalTier: scenario === "degraded" ? "weak" : b.modem.serving ? "strong" : null });
      }
      if (!authed) return json(res, 401, { error: "Not signed in" });
      if (path === "/api/v1/bootstrap") return json(res, 200, { ...bootstrap(ctx), ...safetyBootstrap(safety, ctx) });
      if (path === "/api/v1/dataplane/phy-capacity") {
        const down = scenario === "offline" || scenario === "noservice" || scenario === "radio-off";
        return json(res, 200, {
          updatedAtMs: Date.now(),
          dlPhyCeilingMbps: down ? 0 : scenario === "degraded" ? 84.5 : 642.8,
          ulPhyCeilingMbps: down ? 0 : scenario === "degraded" ? 14.2 : 98.4,
          isEstimate: !down,
          ceilingConfidence: down ? "none" : scenario === "degraded" ? "medium" : "high",
          modelBasis: down ? "offline" : scenario === "degraded" ? "channel_sinr_cqi" : "scheduled_mcs",
          preCongestionSignal: scenario === "degraded" ? "ul_power_limited" : "none",
          rrcCampPosture: down ? "offline" : "active_5g_sa",
          rrcState: down ? "IDLE_CAMPED" : "CONNECTED",
          ulPowerHeadroomDb: down ? null : scenario === "degraded" ? 1.4 : 11.2,
          ulMaxTxDbm: down ? null : 29.0,
          ulPowerLimited: scenario === "degraded",
          ulCaCarriers: down ? 0 : 2,
          ulMimoLayers: down ? 0 : scenario === "degraded" ? 1 : 2,
          hwOffloadMode: "ipav5",
          hwOffloadPct: 98.6,
          ipaState: down ? "ipa_dma_ready" : "ipa_active",
          activeCarriers: 4,
          configuredCarriers: 4,
          totalBwMhz: 210,
          configuredBwMhz: 210,
          mimoRank: 4,
          maxMimoLayers: 4,
          scheduledMimoRank: 4,
          dlMcs: 24,
          ulMcs: 18,
          scheduledDlMcs: 24,
          scheduledUlMcs: 18,
          dlBlerPct: 1.2,
          sinrDb: scenario === "degraded" ? 2.5 : 19.4,
          downlinkRate: down
            ? null
            : {
                deliveredBps: scenario === "degraded" ? 18_400_000 : 142_000_000,
                scheduledBps: null,
                sustainableBps: null,
                sustainableRangeBps: null,
                basis: "primaryInterfaceCounter",
                ageMs: 1_000,
                qualifiedSamples: 0,
                confidence: "none",
              },
          uplinkRate: down
            ? null
            : {
                deliveredBps: scenario === "degraded" ? 3_200_000 : 24_500_000,
                scheduledBps: null,
                sustainableBps: null,
                sustainableRangeBps: null,
                basis: "primaryInterfaceCounter",
                ageMs: 1_000,
                qualifiedSamples: 0,
                confidence: "none",
              },
        });
      }
      if (path === "/api/v1/dataplane/phy-capacity/stream") {
        res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache", connection: "keep-alive" });
        const payload = JSON.stringify({
          updatedAtMs: Date.now(),
          dlPhyCeilingMbps: 642.8,
          ulPhyCeilingMbps: 98.4,
          isEstimate: true,
          ceilingConfidence: "high",
          modelBasis: "scheduled_mcs",
          preCongestionSignal: "none",
          rrcCampPosture: "active_5g_sa",
          rrcState: "CONNECTED",
          ulPowerHeadroomDb: 11.2,
          ulMaxTxDbm: 29.0,
          ulPowerLimited: false,
          ulCaCarriers: 2,
          ulMimoLayers: 2,
          hwOffloadMode: "ipav5",
          hwOffloadPct: 98.6,
          ipaState: "ipa_active",
          activeCarriers: 4,
          configuredCarriers: 4,
          totalBwMhz: 210,
          configuredBwMhz: 210,
          mimoRank: 4,
          maxMimoLayers: 4,
          scheduledMimoRank: 4,
          dlMcs: 24,
          ulMcs: 18,
          scheduledDlMcs: 24,
          scheduledUlMcs: 18,
          dlBlerPct: 1.2,
          sinrDb: 19.4,
          downlinkRate: {
            deliveredBps: 142_000_000,
            scheduledBps: null,
            sustainableBps: null,
            sustainableRangeBps: null,
            basis: "primaryInterfaceCounter",
            ageMs: 1_000,
            qualifiedSamples: 0,
            confidence: "none",
          },
          uplinkRate: {
            deliveredBps: 24_500_000,
            scheduledBps: null,
            sustainableBps: null,
            sustainableRangeBps: null,
            basis: "primaryInterfaceCounter",
            ageMs: 1_000,
            qualifiedSamples: 0,
            confidence: "none",
          },
        });
        res.write(`data: ${payload}\n\n`);
        const hb = setInterval(() => {
          if (!res.writableEnded) res.write(`: heartbeat\n\n`);
        }, 5000);
        hb.unref?.();
        req.on("close", () => clearInterval(hb));
        return;
      }
      if (path === "/api/v1/auth/totp/status") {
        return json(res, 200, {
          status: "ok",
          enabled: false,
          pending: false,
          algorithm: "SHA1",
          digits: 6,
          periodSecs: 30,
          recoveryCodesRemaining: 0,
          enrolledAt: null,
          stepUpActive: false,
          stepUpTtlSecs: 600,
          lockedForSecs: 0,
        });
      }
      if (path === "/api/v1/cellular/capabilities") {
        return json(res, 200, {
          vendor: "quectel",
          manufacturer: "Quectel",
          model: "RM551E-GL",
          firmwareRev: "RM551EGLAAR01A04M4G",
          imei: "860000000000001",
          supportedLteBands: [1, 2, 3, 4, 5, 7, 12, 13, 14, 20, 25, 28, 30, 41, 48, 66, 71],
          supportedNr5gBands: [1, 2, 3, 5, 7, 25, 28, 41, 48, 66, 70, 71, 77, 78],
          supportsCellLock: true,
          supportsQnwcfg: true,
          supportsPdcMbn: true,
          supportsAbSlots: true,
          atPort: "/dev/smd11",
          version: pkg.version,
        });
      }
      if (path === "/api/v1/cellular/dsp") {
        return json(res, 200, {
          status: "ok",
          dsp: {
            anyThrottling: false,
            sarRfState: 0,
            sarLabel: "Default (no backoff)",
            tmdDevices: [
              { name: "pa", maxLevel: 3, currentLevel: 0, requestedLevel: 0, throttling: false },
              { name: "modem", maxLevel: 4, currentLevel: 0, requestedLevel: 0, throttling: false },
            ],
          },
        });
      }
      // Network page: firewall, LAN, data session, APN profiles, usage, failover, netstat (stateful).
      const network = await dataplaneMock(dataplane, req, path, ctx, () => readBody(req));
      if (network) return json(res, network.status, network.body);
      if (path === "/api/v1/diagnostics/linkwatch" && req.method === "GET") {
        return json(res, 200, {
          enabled: true,
          config: {
            pingTarget: "1.1.1.1",
            pingInterval: 30,
            pingFailures: 3,
            maxRetries: 5,
            connectionRefresh: true,
            autoSimFailover: false,
            preferredSimSlot: 0,
            simFailbackMins: 30,
            highLatencyMonitoring: false,
            latencyCeiling: 250,
          },
          runtime: { status: "healthy", message: "ICMP reachability OK via 1.1.1.1 (31 ms)", retry: 0, currentLatency: 31, timestamp: Math.floor(Date.now() / 1000) - 12 },
        });
      }
      if (path === "/api/v1/system/config-backup/export") {
        return json(res, 200, { format: "cellcore-config", version: 1, createdAt: Math.floor(Date.now() / 1000), appVersion: pkg.version, includesIdentifiers: false, profiles: [] });
      }
      if (path === "/api/v1/speedtest/servers") {
        return json(res, 200, {
          status: "success",
          servers: [
            { id: 1, engine: "cloudflare", name: "Cloudflare Edge (HTTPS :443)", location: "Anycast Edge (TLS)", host: "speed.cloudflare.com", port: 443, tls: true },
            { id: 2, engine: "cloudflare-http", name: "Cloudflare Edge (HTTP :80)", location: "Anycast Edge", host: "speed.cloudflare.com", port: 80, tls: false },
            { id: 100, engine: "mlab", name: "M-Lab NDT7 (mlab1-dfw07)", location: "Dallas, US", host: "mlab1-dfw07", port: 80, tls: false },
          ],
        });
      }
      if (path === "/api/v1/metrics") {
        res.writeHead(200, { "content-type": "text/plain; charset=utf-8" });
        return res.end("# HELP cellcore_up 1\ncellcore_up 1\n");
      }

      /* ── v4.3.0 eSIM / eUICC (7 routes) ── */
      if (path === "/api/v1/cellular/esim" && req.method === "GET") {
        const st = ensureV43State(ctx).esim;
        const reqSlot = Number(url.searchParams.get("slot"));
        if (reqSlot !== 2) return json(res, 200, st);
        const reason = "Slot 2 looks empty. If a card is in it, switch to slot 2 first";
        return json(res, 200, { ...st, euiccPresent: false, slot: 2, eid: null, svn: null, reason, profiles: [], pendingNotifications: null });
      }
      if (path === "/api/v1/cellular/esim/download" && req.method === "POST") {
        const body = await readBody(req);
        const st = ensureV43State(ctx).esim;
        const raw = String(body.activationCode ?? "").trim();
        const parts = raw.split("$");
        if (!raw.startsWith("LPA:1$") || parts.length < 3 || !parts[1]) {
          return json(res, 400, { status: "error", error: "Invalid LPA activation code (expected LPA:1$<smdp>$<matchingId>)" });
        }
        const slot = Number(body.slot) === 2 ? 2 : st.slot || 1;
        const smdpAddress = parts[1];
        const iccid = `89019900${String(Date.now()).slice(-11)}`;
        const isdpAid = "A0000005591010FFFFFFFF8900001500";
        const newProfile = {
          iccid,
          isdpAid,
          profileState: "disabled",
          profileNickname: null,
          serviceProviderName: "Mock SM-DP+",
          profileName: `Installed eSIM (${smdpAddress})`,
          profileClass: "operational",
        };
        st.profiles.push(newProfile);
        return json(res, 200, {
          status: "ok",
          slot,
          transactionId: `TX-${Date.now().toString(16).toUpperCase()}`,
          smdpAddress,
          iccid,
          profileName: newProfile.profileName,
          serviceProviderName: newProfile.serviceProviderName,
          isdpAid,
          notificationsFlushed: 1,
          notificationsPending: 0,
        });
      }
      if (path === "/api/v1/cellular/esim/enable" && req.method === "POST") {
        const body = await readBody(req);
        const st = ensureV43State(ctx).esim;
        const iccid = String(body.iccid ?? "").trim();
        const target = st.profiles.find((p) => p.iccid === iccid);
        if (!target) return json(res, 404, { status: "error", error: `eUICC EnableProfile: iccidOrAidNotFound (code 1)` });
        for (const p of st.profiles) p.profileState = p.iccid === iccid ? "enabled" : "disabled";
        return json(res, 200, {
          status: "ok",
          action: "enable",
          slot: Number(body.slot) === 2 ? 2 : st.slot || 1,
          iccid,
          refresh: body.refresh !== false,
          notificationsFlushed: 0,
          notificationsPending: null,
        });
      }
      if (path === "/api/v1/cellular/esim/disable" && req.method === "POST") {
        const body = await readBody(req);
        const st = ensureV43State(ctx).esim;
        const iccid = String(body.iccid ?? "").trim();
        const target = st.profiles.find((p) => p.iccid === iccid);
        if (!target) return json(res, 404, { status: "error", error: `eUICC DisableProfile: iccidOrAidNotFound (code 1)` });
        target.profileState = "disabled";
        return json(res, 200, {
          status: "ok",
          action: "disable",
          slot: Number(body.slot) === 2 ? 2 : st.slot || 1,
          iccid,
          refresh: body.refresh !== false,
          notificationsFlushed: 0,
          notificationsPending: null,
        });
      }
      if (path === "/api/v1/cellular/esim/notifications" && req.method === "POST") {
        const st = ensureV43State(ctx).esim;
        const flushed = st.pendingNotifications ?? 0;
        st.pendingNotifications = 0;
        return json(res, 200, { status: "ok", slot: st.slot, flushed, pending: 0, errors: [] });
      }
      if (path === "/api/v1/cellular/esim/nickname" && req.method === "POST") {
        const body = await readBody(req);
        const st = ensureV43State(ctx).esim;
        const iccid = String(body.iccid ?? "").trim();
        const nickname = String(body.nickname ?? "");
        const target = st.profiles.find((p) => p.iccid === iccid);
        if (!target) return json(res, 404, { status: "error", error: `eUICC SetNickname: iccidNotFound (code 1)` });
        target.profileNickname = nickname || null;
        return json(res, 200, {
          status: "ok",
          action: "nickname",
          slot: Number(body.slot) === 2 ? 2 : st.slot || 1,
          iccid,
          nickname,
          notificationsFlushed: 0,
          notificationsPending: 0,
        });
      }
      const esimDelMatch = /^\/api\/v1\/cellular\/esim\/profiles\/([^/]+)$/.exec(path);
      if (esimDelMatch && req.method === "DELETE") {
        const iccid = decodeURIComponent(esimDelMatch[1]);
        const st = ensureV43State(ctx).esim;
        const idx = st.profiles.findIndex((p) => p.iccid === iccid);
        if (idx < 0) return json(res, 404, { status: "error", error: `eUICC DeleteProfile: iccidOrAidNotFound (code 1)` });
        if (st.profiles[idx].profileState === "enabled") {
          return json(res, 409, { status: "error", error: `eUICC DeleteProfile: profileNotInDisabledState (code 2)` });
        }
        st.profiles.splice(idx, 1);
        const reqSlot = Number(url.searchParams.get("slot"));
        return json(res, 200, {
          status: "ok",
          action: "delete",
          slot: reqSlot === 1 || reqSlot === 2 ? reqSlot : st.slot || 1,
          iccid,
          notificationsFlushed: 1,
          notificationsPending: 0,
        });
      }

      /* ── v4.3.0 GNSS (2 routes) ── */
      if (path === "/api/v1/cellular/gnss") {
        const state = ensureV43State(ctx);
        if (req.method === "PUT") {
          const body = await readBody(req);
          const enabled = Boolean(body.enabled);
          const autoSyncOrigin = typeof body.autoSyncOrigin === "boolean" ? body.autoSyncOrigin : state.gnss.autoSyncOrigin;
          if (!enabled) {
            state.gnss = {
              status: "ok",
              supported: true,
              serviceAvailable: true,
              enabled: false,
              autoSyncOrigin,
              fixStatus: "no_fix",
              constellations: {
                gps: { visible: 0, used: 0 },
                glonass: { visible: 0, used: 0 },
                galileo: { visible: 0, used: 0 },
                beidou: { visible: 0, used: 0 },
              },
              satellitesVisible: 0,
              satellitesUsed: 0,
              updatedAt: 0,
            };
          } else {
            state.gnss = {
              ...viewRoutes["/api/v1/cellular/gnss"]({ ...ctx, scenario: "online" }),
              enabled: true,
              autoSyncOrigin,
            };
          }
          return json(res, 200, state.gnss);
        }
        if (req.method === "GET") return json(res, 200, state.gnss);
      }

      /* ── v4.3.0 USSD (3 routes) ── */
      if (path === "/api/v1/cellular/ussd") {
        const state = ensureV43State(ctx);
        const nowSec = Math.floor(Date.now() / 1000);
        if (req.method === "GET") return json(res, 200, state.ussd);
        if (req.method === "POST") {
          const body = await readBody(req);
          const code = String(body.code ?? "").trim();
          if (!code) return json(res, 400, { status: "error", error: "USSD code or reply cannot be empty" });
          const action = String(body.action ?? "").trim() || (state.ussd.awaitingReply ? "reply" : "send");
          if (action === "reply" && !state.ussd.awaitingReply) {
            return json(res, 409, { status: "error", error: "No active interactive USSD session awaiting a reply" });
          }
          state.ussd.history.push({ direction: "outbound", text: code, timestamp: nowSec });
          const interactive = action === "send" && (code === "*123#" || code === "*#100#");
          const replyText = interactive
            ? "1. Check Balance\n2. Data Usage\nReply with option number."
            : action === "reply"
              ? `Option ${code} confirmed: 5G Unlimited active.`
              : `Network response for ${code}: Service active.`;
          const notif = interactive ? "further_action_required" : "no_further_action";
          state.ussd.history.push({ direction: "inbound", text: replyText, notificationType: notif, timestamp: nowSec });
          state.ussd.state = interactive ? "awaiting_reply" : "completed";
          state.ussd.awaitingReply = interactive;
          state.ussd.lastResponse = replyText;
          state.ussd.notificationType = notif;
          if (interactive) state.ussd.expiresInSecs = 60;
          else delete state.ussd.expiresInSecs;
          state.ussd.updatedAt = nowSec;
          return json(res, 200, state.ussd);
        }
        if (req.method === "DELETE") {
          state.ussd.state = "idle";
          state.ussd.awaitingReply = false;
          state.ussd.notificationType = "cancelled";
          delete state.ussd.expiresInSecs;
          state.ussd.updatedAt = nowSec;
          state.ussd.history.push({ direction: "system", text: "USSD session cancelled", notificationType: "cancelled", timestamp: nowSec });
          return json(res, 200, state.ussd);
        }
      }

      /* ── v4.3.0 Adaptive UL Shaper (2 routes) ── */
      if (path === "/api/v1/dataplane/shaper") {
        const state = ensureV43State(ctx);
        if (req.method === "GET") return json(res, 200, state.shaper);
        if (req.method === "PUT") {
          const body = await readBody(req);
          const cfg = { ...state.shaper.config, ...body };
          const active = cfg.mode !== "off";
          const target = cfg.mode === "static"
            ? Math.min(Math.max(cfg.staticUlMbps, cfg.minUlMbps), cfg.maxUlMbps)
            : Math.round(98.4 * cfg.headroomFactor * 10) / 10;
          state.shaper = {
            status: "ok",
            config: cfg,
            runtime: {
              ...state.shaper.runtime,
              active,
              iface: active ? cfg.iface || "rmnet_data0" : null,
              backend: active ? "tbf_fq_codel" : "none",
              targetUlMbps: active ? target : 0,
              appliedUlMbps: active ? target : 0,
              updatedAtMs: Date.now(),
              lastError: null,
              qdiscs: active ? state.shaper.runtime.qdiscs : [],
            },
          };
          return json(res, 200, state.shaper);
        }
      }

      /* ── v4.3.0 464XLAT CLAT (2 routes) ── */
      if (path === "/api/v1/dataplane/clat") {
        const state = ensureV43State(ctx);
        if (req.method === "GET") return json(res, 200, state.clat);
        if (req.method === "PUT") {
          const body = await readBody(req);
          const cfg = { ...state.clat.config, ...body };
          const active = cfg.mode !== "off";
          state.clat = {
            status: "ok",
            config: cfg,
            runtime: {
              ...state.clat.runtime,
              active,
              iface: cfg.iface || "clat0",
              wanIface: active ? "rmnet_data0" : null,
              localV4: active ? "192.0.0.2/29" : null,
              localV6: active ? "2001:db8:464c:1::464c:2/128" : null,
              nat64Prefix: active ? cfg.fallbackNat64Prefix || "64:ff9b::/96" : null,
              nat64Source: active ? "rfc7050" : "none",
              mtu: active ? 1408 : null,
              updatedAtMs: Date.now(),
              lastError: null,
            },
          };
          return json(res, 200, state.clat);
        }
      }

      /* ── v4.3.0 Multi-PDN VLAN Slices (4 routes) ── */
      if (path === "/api/v1/dataplane/slices") {
        const state = ensureV43State(ctx);
        if (req.method === "GET") return json(res, 200, state.slices);
        if (req.method === "PUT") {
          const body = await readBody(req);
          const slices = Array.isArray(body.slices) ? body.slices : [];
          state.slices = {
            status: "ok",
            config: { slices },
            runtime: buildSliceRuntime(slices, Date.now()),
          };
          return json(res, 200, state.slices);
        }
      }
      const sliceIdMatch = /^\/api\/v1\/dataplane\/slices\/([^/]+)$/.exec(path);
      if (sliceIdMatch) {
        const id = decodeURIComponent(sliceIdMatch[1]);
        const state = ensureV43State(ctx);
        if (req.method === "POST") {
          const body = await readBody(req);
          const slice = {
            enabled: true,
            ipFamily: "ipv4v6",
            parentIface: "eth0",
            forwardingMode: "nat",
            ipptMac: null,
            subnetCidr: null,
            ...body,
            id,
          };
          const list = state.slices.config.slices;
          const idx = list.findIndex((s) => s.id === id);
          if (idx >= 0) list[idx] = slice;
          else list.push(slice);
          state.slices.runtime = buildSliceRuntime(list, Date.now());
          return json(res, 200, { status: "ok", slice, runtime: state.slices.runtime });
        }
        if (req.method === "DELETE") {
          const list = state.slices.config.slices;
          const before = list.length;
          state.slices.config.slices = list.filter((s) => s.id !== id);
          if (state.slices.config.slices.length === before) {
            return json(res, 400, { status: "error", error: `unknown slice "${id}"` });
          }
          state.slices.runtime = buildSliceRuntime(state.slices.config.slices, Date.now());
          return json(res, 200, { status: "ok", deleted: id, runtime: state.slices.runtime });
        }
      }

      if (path === "/api/v1/system/internals" && req.method === "GET") {
        const base = routes[path];
        return json(res, 200, { ...(typeof base === "function" ? base(ctx) : base), usbUdc: ensureV43State(ctx).usbGadget.udc });
      }

      /* ── v4.3.0 USB3 Gadget Personality Switcher (GET/PUT + legacy POST) ── */
      if (path === "/api/v1/system/usb-gadget") {
        const state = ensureV43State(ctx);
        if (req.method === "GET") return json(res, 200, state.usbGadget);
        if (req.method === "PUT") {
          const body = await readBody(req);
          const mode = String(body.mode ?? "").trim();
          const allowed = ["gsi.ecm", "gsi.mbim", "gsi.rndis"];
          if (!allowed.includes(mode)) {
            return json(res, 400, { status: "error", error: `mode must be one of ${allowed.join(", ")}` });
          }
          const preserved = state.usbGadget.preservedSlots;
          const activeFunctions = [mode, ...preserved];
          const usbGadget = {
            ...state.usbGadget.usbGadget,
            activeFunctions,
            activeMode: mode,
            configuredMode: mode,
          };
          state.usbGadget = {
            status: "ok",
            usbGadget,
            present: usbGadget.present,
            udc: usbGadget.udc,
            activeFunctions,
            availableFunctions: usbGadget.availableFunctions,
            activeMode: mode,
            supportedModes: usbGadget.supportedModes,
            adbEnabled: usbGadget.adbEnabled,
            preservedSlots: preserved,
            configuredMode: mode,
          };
          return json(res, 200, {
            status: "ok",
            usbGadget,
            activeMode: mode,
            udc: usbGadget.udc,
            preservedSlots: preserved,
          });
        }
        if (req.method === "POST") {
          const body = await readBody(req);
          const udc = body.enabled === false ? "" : "a600000.dwc3";
          state.usbGadget.udc = udc;
          state.usbGadget.usbGadget.udc = udc;
          return json(res, 200, { status: "success", usbUdc: udc });
        }
      }

      /* ── v4.3.0 Generic WireGuard Tunnels (4 routes) ── */
      if (path === "/api/v1/vpn/wireguard") {
        const state = ensureV43State(ctx);
        if (req.method === "GET") return json(res, 200, state.wireguard);
        if (req.method === "POST") {
          const body = await readBody(req);
          if (body.action === "generate_keypair") {
            return json(res, 200, {
              status: "ok",
              privateKey: randomBytes(32).toString("base64"),
              publicKey: randomBytes(32).toString("base64"),
            });
          }
          const validIds = state.wireguard.validIds;
          const tunnels = state.wireguard.tunnels;
          const pickId = () => {
            const reqId = String(body.id ?? "").trim();
            if (reqId) return validIds.includes(reqId) ? reqId : null;
            return validIds.find((cand) => !tunnels.some((t) => t.id === cand)) ?? null;
          };
          const targetId = pickId();
          if (!targetId) {
            return json(res, 400, { status: "error", error: "invalid or full WireGuard tunnel slot (wg0..wg3)" });
          }
          const existing = tunnels.find((t) => t.id === targetId);
          // Like the daemon: addresses and peers always replace what is stored, never merge.
          let addresses = Array.isArray(body.addresses) ? body.addresses : [];
          let peers = Array.isArray(body.peers) ? body.peers : [];
          let mtu = Number(body.mtu) || existing?.mtu || 1420;
          let listenPort = Number(body.listenPort ?? existing?.listenPort ?? 0);
          let routingMode = body.routingMode || existing?.routingMode || "split";

          if (body.action === "import_conf") {
            const conf = String(body.conf ?? "");
            if (!conf.includes("[Interface]")) {
              return json(res, 400, { status: "error", error: "conf field is required for import_conf" });
            }
            const addrM = /^\s*Address\s*=\s*(.+)$/im.exec(conf);
            if (addrM) addresses = addrM[1].split(",").map((s) => s.trim()).filter(Boolean);
            const mtuM = /^\s*MTU\s*=\s*(\d+)/im.exec(conf);
            if (mtuM) mtu = Number(mtuM[1]);
            const lpM = /^\s*ListenPort\s*=\s*(\d+)/im.exec(conf);
            if (lpM) listenPort = Number(lpM[1]);
            const pubM = /^\s*PublicKey\s*=\s*(\S+)/im.exec(conf);
            const epM = /^\s*Endpoint\s*=\s*(\S+)/im.exec(conf);
            const aipM = /^\s*AllowedIPs\s*=\s*(.+)$/im.exec(conf);
            const aips = aipM ? aipM[1].split(",").map((s) => s.trim()).filter(Boolean) : ["10.66.66.0/24"];
            routingMode = aips.some((a) => a === "0.0.0.0/0" || a === "::/0") ? "full_tunnel" : "split";
            peers = pubM
              ? [
                  {
                    publicKey: pubM[1],
                    presharedKey: /^\s*PresharedKey\s*=/im.test(conf) ? "redacted" : null,
                    endpoint: epM ? epM[1] : null,
                    allowedIps: aips,
                    persistentKeepalive: 25,
                  },
                ]
              : [];
          }

          if (addresses.length === 0) {
            return json(res, 400, { status: "error", error: "at least one IPv4 or IPv6 interface CIDR address is required" });
          }
          const enabled = typeof body.enabled === "boolean" ? body.enabled : existing?.enabled ?? false;
          const peerViews = peers.map((p) => ({
            publicKey: p.publicKey || randomBytes(32).toString("base64"),
            // Left out: kept for the same public key. Empty: removed.
            hasPresharedKey: p.presharedKey == null ? Boolean(existing?.peers.find((e) => e.publicKey === p.publicKey)?.hasPresharedKey) : p.presharedKey !== "",
            endpoint: p.endpoint ?? null,
            liveEndpoint: enabled ? p.endpoint ?? null : null,
            allowedIps: Array.isArray(p.allowedIps) ? p.allowedIps : [],
            persistentKeepalive: Number(p.persistentKeepalive) || 0,
            lastHandshake: enabled ? Math.floor(Date.now() / 1000) - 5 : null,
            handshakeAge: enabled ? 5 : null,
            rxBytes: enabled ? 1024 : 0,
            txBytes: enabled ? 512 : 0,
          }));
          const tunnel = {
            id: targetId,
            name: String(body.name ?? "").trim() || existing?.name || targetId,
            enabled,
            hasPrivateKey: true,
            publicKey: (!body.privateKey && body.action !== "import_conf" && existing?.publicKey) || randomBytes(32).toString("base64"),
            addresses,
            mtu,
            listenPort,
            liveListenPort: enabled && listenPort > 0 ? listenPort : null,
            fwmark: Number(body.fwmark ?? existing?.fwmark ?? 0) || (routingMode === "full_tunnel" ? 0x02000001 + validIds.indexOf(targetId) : 0),
            routingMode,
            masquerade: typeof body.masquerade === "boolean" ? body.masquerade : existing?.masquerade ?? true,
            up: enabled,
            rxBytes: peerViews.reduce((a, p) => a + p.rxBytes, 0),
            txBytes: peerViews.reduce((a, p) => a + p.txBytes, 0),
            peers: peerViews,
            exportedConf: "",
          };
          tunnel.exportedConf = buildRedactedWgConf(tunnel);
          const idx = tunnels.findIndex((t) => t.id === targetId);
          if (idx >= 0) tunnels[idx] = tunnel;
          else {
            tunnels.push(tunnel);
            tunnels.sort((a, b) => a.id.localeCompare(b.id));
          }
          return json(res, 200, { status: "ok", tunnel });
        }
      }
      const wgToggleMatch = /^\/api\/v1\/vpn\/wireguard\/([^/]+)\/toggle$/.exec(path);
      if (wgToggleMatch && req.method === "POST") {
        const id = decodeURIComponent(wgToggleMatch[1]);
        const body = await readBody(req);
        const state = ensureV43State(ctx);
        const tunnel = state.wireguard.tunnels.find((t) => t.id === id);
        if (!tunnel) return json(res, 404, { status: "error", error: `WireGuard tunnel ${id} not found` });
        tunnel.enabled = Boolean(body.enabled);
        tunnel.up = tunnel.enabled;
        tunnel.liveListenPort = tunnel.enabled && tunnel.listenPort > 0 ? tunnel.listenPort : null;
        return json(res, 200, { status: "ok", tunnel });
      }
      const wgDelMatch = /^\/api\/v1\/vpn\/wireguard\/([^/]+)$/.exec(path);
      if (wgDelMatch && req.method === "DELETE") {
        const id = decodeURIComponent(wgDelMatch[1]);
        const state = ensureV43State(ctx);
        const before = state.wireguard.tunnels.length;
        state.wireguard.tunnels = state.wireguard.tunnels.filter((t) => t.id !== id);
        if (state.wireguard.tunnels.length === before) {
          return json(res, 404, { status: "error", error: `WireGuard tunnel ${id} not found` });
        }
        return json(res, 200, { status: "ok", id });
      }

      const handler = routes[`${req.method} ${path}`] ?? (req.method === "GET" ? routes[path] : undefined);
      if (handler !== undefined) {
        const raw = req.method === "GET" ? { text: "", body: null, invalid: false } : await readBodyRaw(req);
        const out = typeof handler === "function" ? await handler({ ...ctx, body: raw.body, rawBody: raw.text, bodyInvalid: raw.invalid }) : handler;
        if (out && typeof out === "object" && "__status" in out) {
          const { __status, ...rest } = out;
          return json(res, __status, rest);
        }
        return json(res, 200, out);
      }
      if (req.method === "GET") {
        log.unmocked.add(path);
        return json(res, 404, { error: `No fixture for ${path} (scripts/dev/fixtures/views.mjs)` });
      }
      await readBody(req);
      return json(res, 200, { status: "success", ok: true });
    }

    // Static files, with the document as the fallback for unknown paths.
    let file = normalize(join(dist, path === "/" ? "index.html" : path));
    if (!file.startsWith(dist) || !existsSync(file) || !statSync(file).isFile()) {
      if (extname(path)) {
        res.writeHead(404);
        return res.end("not found");
      }
      file = join(dist, "index.html");
    }
    if (file.endsWith("index.html")) {
      let html = readFileSync(file, "utf8");
      // A document loaded with mock parameters starts its scenario afresh (a new screenshot).
      if ([...url.searchParams.keys()].length) {
        resetSafety(safety);
        resetDataplaneState(dataplane);
        resetV43State();
      }
      if ([...url.searchParams.keys()].length) html = html.replace(/<script[^>]*theme-init/, (m) => seedScript(url.searchParams) + m);
      res.writeHead(200, { "content-type": MIME[".html"], "cache-control": "no-store" });
      return res.end(html);
    }
    res.writeHead(200, { "content-type": MIME[extname(file)] ?? "application/octet-stream", "cache-control": "no-store" });
    res.end(readFileSync(file));
  });

  server.on("upgrade", (req, socket) => {
    const ck = cookies(req);
    if (!req.url.startsWith("/api/v1/ws") || ck.mock_auth === "0") return socket.destroy();
    const scenario = SCENARIOS.includes(ck.mock_scenario) ? ck.mock_scenario : "online";
    const send = wsAccept(req, socket);
    if (scenario === "stale") return;
    let tick = 0;
    const push = () => {
      const fctx = { scenario, version: pkg.version, now: Date.now() };
      for (const frame of [...safetyFrames(safety, fctx, tick), ...liveFrames(fctx, tick)]) send(frame);
      tick += 1;
    };
    push();
    const timer = setInterval(push, 1000);
    socket.on("close", () => clearInterval(timer));
  });

  return { server, log };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const arg = (name, fallback) => {
    const i = process.argv.indexOf(`--${name}`);
    return i > 0 ? process.argv[i + 1] : fallback;
  };
  const port = Number(arg("port", "4173"));
  const dist = resolve(arg("dist", join(ROOT, "dist")));
  if (!existsSync(join(dist, "index.html"))) {
    console.error(`No build at ${dist}. Run "npm run build" first.`);
    process.exit(1);
  }
  const { server } = createMockServer({ dist, quiet: !process.argv.includes("--verbose") });
  server.listen(port, "127.0.0.1", () => console.log(`Mock gateway on http://127.0.0.1:${port}/  (unmocked endpoints: /__mock/log)`));
}
