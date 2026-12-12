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
import { createHash } from "node:crypto";
import { existsSync, readFileSync, statSync } from "node:fs";
import http from "node:http";
import { dirname, extname, join, normalize, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { bootstrap, liveFrames, coreRoutes } from "./fixtures/core.mjs";
import { viewRoutes } from "./fixtures/views.mjs";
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

export const SCENARIOS = ["online", "degraded", "offline", "noservice", "radio-off", "failover", "empty", "stale", "down", "login-error", "speedtest", ...SYSADMIN_SCENARIOS, ...SAFETY_SCENARIOS];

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

function readBody(req) {
  return new Promise((done) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const text = Buffer.concat(chunks).toString("utf8");
      try {
        done(JSON.parse(text));
      } catch {
        done({});
      }
    });
  });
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
  lines.push(`history.replaceState(null,"",location.pathname+location.hash);`);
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
  const routes = { ...viewRoutes, ...netdiagRoutes, ...sysadminRoutes, ...coreRoutes, ...netdiagOverrides, ...safetyRoutes(safety) };
  Object.assign(routes, sysadminOverrides({ ...routes }));
  const log = { requests: [], unmocked: new Set() };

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
        return json(res, 200, {
          updatedAtMs: Date.now(),
          dlPhyCeilingMbps: scenario === "degraded" ? 84.5 : 642.8,
          ulPhyCeilingMbps: scenario === "degraded" ? 14.2 : 98.4,
          preCongestionSignal: scenario === "degraded" ? "ul_power_limited" : "none",
          rrcCampPosture: scenario === "offline" ? "offline" : "active_5g_sa",
          ulPowerHeadroomDb: scenario === "degraded" ? 1.4 : 11.2,
          hwOffloadMode: "ipav5",
          hwOffloadPct: 98.6,
          activeCarriers: 3,
          totalBwMhz: 160,
          mimoRank: 4,
          dlMcs: 24,
          ulMcs: 18,
          dlBlerPct: 1.2,
          sinrDb: scenario === "degraded" ? 2.5 : 19.4,
        });
      }
      if (path === "/api/v1/dataplane/phy-capacity/stream") {
        res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache", connection: "keep-alive" });
        const payload = JSON.stringify({
          updatedAtMs: Date.now(),
          dlPhyCeilingMbps: 642.8,
          ulPhyCeilingMbps: 98.4,
          preCongestionSignal: "none",
          rrcCampPosture: "active_5g_sa",
          ulPowerHeadroomDb: 11.2,
          hwOffloadMode: "ipav5",
          hwOffloadPct: 98.6,
          activeCarriers: 3,
          totalBwMhz: 160,
          mimoRank: 4,
          dlMcs: 24,
          ulMcs: 18,
          dlBlerPct: 1.2,
          sinrDb: 19.4,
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
        return json(res, 200, { enabled: false, pending: false, algorithm: "SHA1", digits: 6, periodSecs: 30, recoveryRemaining: 0, enrolledAt: null, elevated: false });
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
              { name: "pa", level: 0, maxLevel: 3 },
              { name: "modem", level: 0, maxLevel: 4 },
            ],
          },
        });
      }
      if (path === "/api/v1/dataplane/firewall") {
        if (req.method === "PUT") {
          const body = await readBody(req);
          return json(res, 200, { status: "ok", config: body, revert: { pending: false, expiresAt: null, remainingSecs: 0 } });
        }
        return json(res, 200, {
          status: "ok",
          config: {
            enabled: true,
            wanDefaultDrop: true,
            lanSafeGuard: true,
            sshAllowLan: true,
            sshPort: 22,
            tcpMssClamp: true,
            natMasquerade: true,
            dmzIp: null,
            hwOffloadMode: "ipa",
            portForwards: [
              { id: "pf-1", name: "WireGuard", enabled: true, proto: "udp", externalPort: "51820", internalIp: "192.168.1.10", internalPort: "51820" },
            ],
            rules: [
              { id: "rule-1", name: "Allow ICMP", enabled: true, direction: "wan_in", proto: "icmp", dstPort: null, action: "accept" },
            ],
          },
          runtime: { ipptActive: false, ipaOffloadActive: true, softwareFlowtableActive: false },
          revert: { pending: false, expiresAt: null, remainingSecs: 0 },
        });
      }
      if (path === "/api/v1/dataplane/lan") {
        if (req.method === "PUT") {
          const body = await readBody(req);
          return json(res, 200, { status: "ok", config: body, notes: [] });
        }
        return json(res, 200, {
          status: "ok",
          config: {
            lanIface: "br-lan",
            lanIp: "192.168.1.1",
            lanPrefix: 24,
            dnsServers: ["1.1.1.1", "9.9.9.9"],
            staticRoutes: [
              { id: "rt-1", name: "Lab VLAN", target: "10.20.0.0/16", gateway: "192.168.1.2", interface: "br-lan", enabled: true },
            ],
            dhcp: {
              enabled: true,
              startIp: "192.168.1.100",
              endIp: "192.168.1.200",
              leaseSecs: 43200,
              dnsServers: ["1.1.1.1", "9.9.9.9"],
              domain: "lan",
              reservations: [
                { id: "res-1", mac: "aa:bb:cc:dd:ee:01", ip: "192.168.1.10", hostname: "router" },
              ],
            },
            ippt: { enabled: false, mac: "auto", leaseSecs: 90 },
          },
          leases: [
            { mac: "aa:bb:cc:dd:ee:02", ip: "192.168.1.101", hostname: "workstation", expiresAt: Math.floor(Date.now() / 1000) + 3600 },
          ],
          ipptStatus: { enabled: false, configuredMac: "auto", learnedMac: null, wanIpv4: "100.64.0.1" },
        });
      }
      if (path === "/api/v1/diagnostics/linkwatch") {
        return json(res, 200, {
          enabled: true,
          config: {
            pingTarget: "1.1.1.1",
            pingInterval: 30,
            pingFailures: 3,
            maxRetries: 5,
            connectionRefresh: true,
            autoSimFailover: false,
            highLatencyMonitoring: false,
            latencyCeiling: 250,
          },
          runtime: { status: "healthy", failures: 0 },
        });
      }
      if (path === "/api/v1/system/config-backup/export") {
        return json(res, 200, { format: "cellcore-config", version: 1, createdAt: Math.floor(Date.now() / 1000), appVersion: pkg.version, includesIdentifiers: false, profiles: [] });
      }
      if (path === "/api/v1/system/config-backup/preview" && req.method === "POST") {
        await readBody(req);
        return json(res, 200, {
          status: "success",
          bundle: { createdAt: Math.floor(Date.now() / 1000), appVersion: pkg.version, includesIdentifiers: false, hasRadio: false, hasDataplane: true, profiles: 1 },
          failoverActive: false,
          items: [
            { id: "firewall", label: "Atomic nftables Firewall", group: "network", isRadio: false, present: true, changed: true, summary: "1 port forward changed" },
          ],
        });
      }
      if (path === "/api/v1/speedtest/servers") {
        return json(res, 200, { servers: [] });
      }
      if (path === "/api/v1/metrics") {
        res.writeHead(200, { "content-type": "text/plain; charset=utf-8" });
        return res.end("# HELP cellcore_up 1\ncellcore_up 1\n");
      }

      const handler = routes[`${req.method} ${path}`] ?? (req.method === "GET" ? routes[path] : undefined);
      if (handler !== undefined) {
        const body = req.method === "GET" ? null : await readBody(req);
        const out = typeof handler === "function" ? await handler({ ...ctx, body }) : handler;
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
      if ([...url.searchParams.keys()].length) resetSafety(safety);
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
