#!/usr/bin/env node
/**
 * End-to-end, read-only walk of the console on a real gateway. Drives headless Chromium over the
 * DevTools protocol (Node built-ins only: child_process, fs and the global WebSocket), signs in,
 * measures load and sign-in timings, visits every view and screenshots it, then signs out.
 *
 *   CELLCORE_PASSWORD=... node scripts/dev/e2e-device.mjs --url https://192.168.228.1 --out /tmp/e2e
 *
 * The password is read only from $CELLCORE_PASSWORD and is typed into the sign-in field through
 * Input.insertText; it is never printed, written to disk or shown (the field stays masked).
 *
 * Nothing is written to the gateway. Every request under /api/ that is not GET/HEAD is failed in the
 * browser (Fetch domain) and reported as "write blocked", except the sign-in and sign-out POSTs.
 * Nothing on the page is clicked except the sign-in form and the Account menu's "Sign out".
 *
 * Options
 *   --url <origin>       gateway origin (default https://192.168.228.1). 192.168.224.1 is refused.
 *   --out <dir>          screenshots + report.json (default shots-device/ in the repo, gitignored)
 *   --sizes <list>       phone,desktop (default both): 390x844 @2x touch, 1440x900 @1x
 *   --themes <list>      light,dark (default both)
 *   --routes <list>      comma-separated hash routes (default: every view in src/lib/nav.ts)
 *   --samples <n>        cold and warm sign-in page loads to time (default 5)
 *   --hold <s>           after sign-in, stay on Status for s seconds before the walk (default 0)
 *   --proc-ssh <alias>   with --hold: read /proc/<cellcored>/{stat,status} over ssh at the start
 *                        and end of the hold and report daemon CPU and RSS (read-only)
 *   --settle <ms>        max wait per view for data (default 10000)
 *   --chromium <path>    browser binary (default /usr/bin/chromium, or $CHROMIUM)
 *
 * Output: <out>/<route>-<size>-<theme>.png (route as in shots.mjs: status, login, cellular-bands,
 * ...), <out>/report.json, and a summary on stdout. Exit 1 if any view logged an error, threw,
 * had a failed request or tried to write (other than the writes in EXPECTED_WRITES, which are
 * blocked too and listed under writesBlocked in the report).
 */
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const argv = process.argv.slice(2);
const opt = (name, fallback) => {
  const i = argv.indexOf(`--${name}`);
  return i >= 0 ? argv[i + 1] : fallback;
};
const BASE = opt("url", "https://192.168.228.1").replace(/\/+$/, "");
if (/192\.168\.224\.1(?![0-9])/.test(BASE)) {
  console.error("refusing to run against the production gateway (192.168.224.1)");
  process.exit(2);
}
const PASSWORD = process.env.CELLCORE_PASSWORD || "";
if (!PASSWORD) {
  console.error("set CELLCORE_PASSWORD");
  process.exit(2);
}
const ORIGIN = new URL(BASE).origin;
const outDir = resolve(opt("out", join(ROOT, "shots-device")));
const sizes = opt("sizes", "phone,desktop").split(",");
const themes = opt("themes", "light,dark").split(",");
const samples = Math.max(1, Number(opt("samples", "5")));
const holdS = Number(opt("hold", "0"));
const procSsh = opt("proc-ssh", "");
const settleMax = Number(opt("settle", "10000"));
const chromium = opt("chromium", process.env.CHROMIUM || "/usr/bin/chromium");

const SIZES = {
  phone: { width: 390, height: 844, deviceScaleFactor: 2, mobile: true },
  desktop: { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false },
};

const ROUTE_ALIASES = {
  "/status": "/",
  "/flight": "/",
  "/rf": "/radio",
  "/dataplane": "/network",
  "/mesh": "/tunnels",
  "/vault": "/appliance",
};

/** Expected DOM landmarks for the 6 canonical Orbital Glass Studio v2 tabs. */
const ROUTE_LANDMARKS = {
  "/": {
    href: "#/",
    label: "Flight Deck",
    headings: ["Cellular Silicon Datapath", "Live Throughput vs. PHY Ceiling", "Live Radio & Speedtest Pulse"],
  },
  "/radio": {
    href: "#/radio",
    label: "RF Studio",
    headings: ["Carrier Aggregation Spectrum X-Ray", "4-Chain MIMO Oscilloscope", "Serving & Neighbor Cell Table"],
  },
  "/aim": {
    href: "#/aim",
    label: "Antenna Aim",
    selector: "[data-aim-mode]",
    headings: ["Antenna Aim"],
  },
  "/network": {
    href: "#/network",
    label: "Dataplane & Edge",
    headings: ["Hardware Offload Pipeline", "Dual-SIM, APN & MBN Profiles", "Pure-Rust Firewall, DHCP & Routing"],
  },
  "/tunnels": {
    href: "#/tunnels",
    label: "Mesh & Zero Trust",
    headings: ["Default-Route & Hardware-Offload", "Tailscale Mesh VPN", "Cloudflare Tunnel"],
  },
  "/appliance": {
    href: "#/appliance",
    label: "Vault & OS",
    headings: ["Appliance Hardening Posture", "Identity, Certificates, Tokens & Alerts"],
  },
};

function normalizeRoute(raw) {
  const trimmed = String(raw || "").trim().replace(/^#/, "");
  const withSlash = trimmed.startsWith("/") ? trimmed : `/${trimmed}`;
  const clean = withSlash.length > 1 ? withSlash.replace(/\/+$/, "") : "/";
  return ROUTE_ALIASES[clean] ?? clean;
}

function allRoutes() {
  const src = readFileSync(join(ROOT, "src/lib/nav.ts"), "utf8");
  const out = [];
  for (const line of src.split("\n")) {
    const sec = line.match(/^\s*route:\s*"(\/[a-z0-9-]*)"/);
    if (sec) out.push(sec[1]);
  }
  return [...new Set(out.length ? out : ["/", "/radio", "/aim", "/network", "/tunnels", "/appliance"])];
}
const routes = opt("routes", "")
  ? [...new Set(opt("routes", "").split(",").map(normalizeRoute))]
  : allRoutes();
const shotName = (route) => (route === "/" ? "status" : route === "/login" ? "login" : route.replace(/^\//, "").replace(/\//g, "-"));

const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));
const median = (xs) => {
  const s = xs.filter((x) => Number.isFinite(x)).sort((a, b) => a - b);
  return s.length ? s[Math.floor((s.length - 1) / 2)] : null;
};
const r1 = (x) => (x == null ? null : Math.round(x * 10) / 10);

// ---------------------------------------------------------------------------------------------
// Browser and CDP plumbing

mkdirSync(outDir, { recursive: true });
const profile = mkdtempSync(join(tmpdir(), "cellcore-e2e-"));
const browser = spawn(
  chromium,
  [
    "--headless=new", "--no-sandbox", "--disable-gpu", "--hide-scrollbars", "--remote-debugging-port=0",
    `--user-data-dir=${profile}`, "--no-first-run", "--disable-extensions", "--force-color-profile=srgb",
    "--ignore-certificate-errors", "--disable-background-networking", "--disable-component-update", "about:blank",
  ],
  { stdio: ["ignore", "ignore", "pipe"] },
);
const wsUrl = await new Promise((ok, fail) => {
  let buf = "";
  browser.stderr.on("data", (d) => {
    buf += d;
    const m = buf.match(/DevTools listening on (ws:\/\/\S+)/);
    if (m) ok(m[1]);
  });
  browser.on("exit", () => fail(new Error(`chromium exited\n${buf}`)));
  setTimeout(() => fail(new Error("chromium did not start")), 15000);
});
const ws = new WebSocket(wsUrl);
await new Promise((ok) => (ws.onopen = ok));
let seq = 0;
const pending = new Map();
const listeners = new Set();
ws.onmessage = (ev) => {
  const msg = JSON.parse(ev.data);
  if (msg.id && pending.has(msg.id)) {
    const { ok, fail } = pending.get(msg.id);
    pending.delete(msg.id);
    msg.error ? fail(new Error(msg.error.message)) : ok(msg.result);
  } else for (const l of listeners) l(msg);
};
const cdp = (method, params = {}, sessionId) =>
  new Promise((ok, fail) => {
    const id = ++seq;
    pending.set(id, { ok, fail });
    ws.send(JSON.stringify({ id, method, params, sessionId }));
  });

/**
 * One tab with its own event log. `ctx` names what the tab is doing (route/size/theme) so every
 * console message, exception and failed request lands on the view that caused it.
 */
async function openTab({ size = "desktop", theme = null, intercept = true } = {}) {
  const { targetId } = await cdp("Target.createTarget", { url: "about:blank" });
  const { sessionId } = await cdp("Target.attachToTarget", { targetId, flatten: true });
  const tab = {
    targetId, sessionId, ctx: "", authed: false, issues: [], inflight: new Map(), bytes: 0,
    wsCreatedAt: null, wsOpenAt: null, wsFirstFrameAt: null, wsFirstRfAt: null, wsFrames: 0, wsBytes: 0,
    wsChannels: new Set(), wsSent: [], requests: [], resources: [], meta: new Map(),
  };
  const add = (kind, text) => tab.issues.push({ ctx: tab.ctx, kind, text: String(text).slice(0, 600) });
  const onEvent = async (msg) => {
    if (msg.sessionId !== sessionId) return;
    const p = msg.params;
    switch (msg.method) {
      case "Runtime.exceptionThrown":
        add("exception", p.exceptionDetails.exception?.description ?? p.exceptionDetails.text);
        break;
      case "Runtime.consoleAPICalled":
        if (p.type === "error" || p.type === "warning" || p.type === "assert")
          add(`console.${p.type}`, p.args.map((a) => a.value ?? a.description ?? "").join(" "));
        break;
      case "Log.entryAdded":
        // A request this script failed on purpose (write-blocked) is reported once, as that.
        if (/ERR_BLOCKED_BY_CLIENT/.test(p.entry.text)) break;
        if (p.entry.level === "error" || p.entry.level === "warning")
          add(`log.${p.entry.level}`, `${p.entry.source}: ${p.entry.text}${p.entry.url ? ` (${p.entry.url})` : ""}`);
        break;
      case "Network.requestWillBeSent":
        if (p.request.url.startsWith(ORIGIN)) {
          tab.inflight.set(p.requestId, { url: p.request.url, method: p.request.method, t: Date.now() });
          tab.requests.push({ ctx: tab.ctx, method: p.request.method, path: new URL(p.request.url).pathname });
        }
        break;
      case "Network.responseReceived": {
        const u = p.response.url;
        if (!u.startsWith(ORIGIN)) break;
        tab.meta.set(p.requestId, { path: new URL(u).pathname, status: p.response.status, sw: !!p.response.fromServiceWorker, cache: !!p.response.fromDiskCache, enc: p.response.headers?.["content-encoding"] ?? p.response.headers?.["Content-Encoding"] ?? "" });
        const path = new URL(u).pathname;
        const expected401 = p.response.status === 401 && !tab.authed;
        if (p.response.status >= 400 && !expected401) add("http", `${p.response.status} ${tab.inflight.get(p.requestId)?.method ?? "GET"} ${path}`);
        break;
      }
      case "Network.loadingFinished":
        tab.bytes += p.encodedDataLength || 0;
        tab.inflight.delete(p.requestId);
        if (tab.meta.has(p.requestId)) tab.resources.push({ ...tab.meta.get(p.requestId), bytes: p.encodedDataLength || 0 });
        break;
      case "Network.loadingFailed": {
        const r = tab.inflight.get(p.requestId);
        tab.inflight.delete(p.requestId);
        if (r && !p.canceled && !String(p.blockedReason || "").length && p.errorText !== "net::ERR_BLOCKED_BY_CLIENT")
          add("request-failed", `${r.method} ${new URL(r.url).pathname}: ${p.errorText}`);
        break;
      }
      case "Network.webSocketCreated":
        if (tab.wsCreatedAt == null) tab.wsCreatedAt = Date.now();
        break;
      case "Network.webSocketHandshakeResponseReceived":
        if (p.response.status !== 101) add("ws", `handshake ${p.response.status}`);
        else tab.wsOpenAt = p.timestamp; // CDP monotonic seconds, same clock as frame timestamps
        break;
      case "Network.webSocketFrameReceived": {
        tab.wsFrames++;
        tab.wsBytes += (p.response.payloadData || "").length;
        if (tab.wsFirstFrameAt == null) tab.wsFirstFrameAt = p.timestamp;
        try {
          const m = JSON.parse(p.response.payloadData);
          const ch = String(m.channel ?? m.type ?? "");
          tab.wsChannels.add(ch);
          if (ch === "rf_snapshot" && tab.wsFirstRfAt == null) {
            tab.wsFirstRfAt = p.timestamp;
            // What the first frame says about the modem (the daemon masks IMEI/ICCID/IMSI itself).
            const md = m.modem ?? {};
            tab.firstRf = { operator: md.operator, rat: md.mimo?.rat, serving: md.serving ?? null, identity: md.identity ?? null, bearers: md.bearers?.length ?? null, carriers: md.carriers?.length ?? null, mimo: md.mimo ?? null };
          }
        } catch {
          /* binary or non-JSON frame */
        }
        break;
      }
      case "Network.webSocketFrameSent":
        tab.wsSent.push({ ctx: tab.ctx, payload: String(p.response.payloadData).slice(0, 200) });
        break;
      case "Network.webSocketClosed":
        if (tab.authed) add("ws", "socket closed while signed in");
        break;
      case "Fetch.requestPaused": {
        const { method, url } = p.request;
        const path = new URL(url).pathname;
        const allowed = method === "GET" || method === "HEAD" || method === "OPTIONS" || path === "/api/v1/auth/login" || path === "/api/v1/auth/logout";
        if (allowed) await cdp("Fetch.continueRequest", { requestId: p.requestId }, sessionId).catch(() => {});
        else {
          add("write-blocked", `${method} ${path}`);
          await cdp("Fetch.failRequest", { requestId: p.requestId, errorReason: "BlockedByClient" }, sessionId).catch(() => {});
        }
        break;
      }
    }
  };
  listeners.add(onEvent);
  tab.close = async () => {
    listeners.delete(onEvent);
    await cdp("Target.closeTarget", { targetId }).catch(() => {});
  };
  tab.eval = async (expression, awaitPromise = false) => {
    const r = await cdp("Runtime.evaluate", { expression, returnByValue: true, awaitPromise }, sessionId);
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
    return r.result?.value;
  };
  await cdp("Runtime.enable", {}, sessionId);
  await cdp("Log.enable", {}, sessionId);
  await cdp("Page.enable", {}, sessionId);
  await cdp("Network.enable", { maxPostDataSize: 0 }, sessionId);
  if (intercept) await cdp("Fetch.enable", { patterns: [{ urlPattern: `${ORIGIN}/api/*`, requestStage: "Request" }] }, sessionId);
  const s = SIZES[size];
  await cdp("Emulation.setDeviceMetricsOverride", s, sessionId);
  if (s.mobile) await cdp("Emulation.setTouchEmulationEnabled", { enabled: true, maxTouchPoints: 5 }, sessionId);
  if (theme) await cdp("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: theme }] }, sessionId);
  return tab;
}

/** Loads `url`, or reloads the page when `url` is null, and waits for the load event. */
async function navigate(tab, url) {
  const loaded = new Promise((ok) => {
    const l = (msg) => {
      if (msg.sessionId === tab.sessionId && msg.method === "Page.loadEventFired") {
        listeners.delete(l);
        ok();
      }
    };
    listeners.add(l);
    setTimeout(() => {
      listeners.delete(l);
      ok();
    }, 30000);
  });
  // A Page.navigate that changes only the fragment is a same-document navigation (no load
  // event, theme-init.js does not run again), so a fresh load after a localStorage change
  // is a reload.
  if (url == null) await cdp("Page.reload", { ignoreCache: false }, tab.sessionId);
  else await cdp("Page.navigate", { url }, tab.sessionId);
  await loaded;
}

async function shot(tab, file) {
  await tab.eval("document.fonts.ready.then(() => 1)", true).catch(() => {});
  const r = await cdp("Page.captureScreenshot", { format: "png" }, tab.sessionId);
  const buf = Buffer.from(r.data, "base64");
  writeFileSync(join(outDir, file), buf);
  const sha256 = createHash("sha256").update(buf).digest("hex");
  return { bytes: buf.length, sha256 };
}

/**
 * Navigates to an SPA hash route by clicking the real top-level studio tab link
 * (falling back to hashchange for subroutes) and waits until the router marks the
 * tab active (`aria-current="page"`) and the target view's landmark renders inside `<main>`.
 */
async function navigateSpaRoute(tab, route) {
  const expectedHref = route === "/" ? "#/" : `#${route}`;
  const landmark = ROUTE_LANDMARKS[route] ?? null;
  await tab.eval(`(() => {
    const target = ${JSON.stringify(expectedHref)};
    const link = document.querySelector('nav[aria-label="Primary studio tabs"] a[href="' + target + '"]');
    if (link) {
      link.click();
    } else {
      if (location.hash !== target) location.hash = target;
      window.dispatchEvent(new HashChangeEvent("hashchange"));
    }
    window.scrollTo(0, 0);
    return 1;
  })()`);

  const t0 = Date.now();
  while (Date.now() - t0 < settleMax) {
    const ready = await tab.eval(`(() => {
      const targetHref = ${JSON.stringify(expectedHref)};
      const landmark = ${JSON.stringify(landmark)};
      const main = document.querySelector("main");
      if (!main) return false;
      const skel = [...main.querySelectorAll('.og-skel,.qm-skel,[aria-busy=true]')].some((e) => e.getClientRects().length > 0);
      if (skel) return false;
      if (landmark) {
        const navActive = !!document.querySelector('nav[aria-label="Primary studio tabs"] a[href="' + landmark.href + '"][aria-current="page"]');
        if (!navActive) return false;
        if (landmark.selector && main.querySelector(landmark.selector)) return true;
        const headings = [...main.querySelectorAll("h1, h2")].map((e) => (e.textContent || "").trim());
        const mainText = main.innerText || "";
        return landmark.headings.some((h) => headings.some((t) => t.includes(h)) || mainText.includes(h));
      }
      const normHash = location.hash || "#/";
      return normHash === targetHref && main.innerText.trim().length > 20;
    })()`).catch(() => false);
    if (ready) return true;
    await sleep(150);
  }
  tab.issues.push({
    ctx: tab.ctx,
    kind: "route-nav",
    text: `view landmark for ${route} (${expectedHref}) did not appear within ${settleMax}ms`,
  });
  return false;
}

/** Waits until a view has its data: no skeletons, no API request in flight for 700 ms. */
async function settle(tab, minMs = 1200) {
  const t0 = Date.now();
  await sleep(minMs);
  let quietSince = Date.now();
  while (Date.now() - t0 < settleMax) {
    const busy = [...tab.inflight.values()].some((r) => r.url.includes("/api/") && Date.now() - r.t < 15000);
    const skel = await tab.eval(`[...document.querySelectorAll('.og-skel,.qm-skel,[aria-busy=true]')].filter((e) => e.getClientRects().length).length`).catch(() => 0);
    if (busy || skel) quietSince = Date.now();
    else if (Date.now() - quietSince >= 700) return Date.now() - t0;
    await sleep(150);
  }
  return Date.now() - t0;
}

/** What the page says is wrong: alerts, bad/warn callouts, error boundaries, sideways scroll. */
const PAGE_AUDIT = (width) => `(() => {
  const vis = (e) => e.getClientRects().length > 0;
  const txt = (e) => e.textContent.replace(/\\s+/g, " ").trim().slice(0, 240);
  const alerts = [...document.querySelectorAll('[role=alert], .qm-callout[data-tone=bad], .qm-callout[data-tone=warn], .og-callout[data-tone=bad], .og-callout[data-tone=warn]')].filter(vis).map(txt).filter(Boolean);
  const body = document.body.innerText;
  // Each suspicious word with the text around its first standalone occurrence.
  const letter = (c) => !!c && /[A-Za-z]/.test(c);
  const words = ["Something went wrong", "undefined", "NaN", "[object Object]", "Invalid Date", "null", "Infinity"]
    .map((w) => {
      for (let i = body.indexOf(w); i >= 0; i = body.indexOf(w, i + 1)) {
        if (!letter(body[i - 1]) && !letter(body[i + w.length])) return w + ' in "' + body.slice(Math.max(0, i - 40), i + w.length + 40).replace(/\\s+/g, " ") + '"';
      }
      return null;
    })
    .filter(Boolean);
  const sw = document.documentElement.scrollWidth;
  const wide = sw > ${width} ? "page is " + sw + "px wide in a ${width}px viewport" : "";
  const h1 = document.querySelector("main h1, main h2, h1")?.textContent?.trim() ?? "";
  const activeNav = document.querySelector('nav[aria-label="Primary studio tabs"] a[aria-current="page"]')?.textContent?.trim() ?? "";
  return { hash: location.hash, activeNav, h1, alerts: [...new Set(alerts)], suspicious: words, wide };
})()`;

// ---------------------------------------------------------------------------------------------
// 1. Sign-in page: cold (cache and service worker cleared) and warm (service worker)

const report = { base: BASE, startedAt: new Date().toISOString(), perf: {}, views: [], issues: [], writesBlocked: [], wsSent: [] };
const PAINT = `(() => { const n = performance.getEntriesByType("navigation")[0]; const p = Object.fromEntries(performance.getEntriesByType("paint").map((e) => [e.name, e.startTime])); return { fp: p["first-paint"] ?? null, fcp: p["first-contentful-paint"] ?? null, dcl: n?.domContentLoadedEventEnd ?? null, load: n?.loadEventEnd ?? null, sw: !!navigator.serviceWorker?.controller }; })()`;
const WAIT_FIELD = `new Promise((ok) => { const f = () => document.querySelector('input[type=password]') ? ok(performance.now()) : requestAnimationFrame(f); f(); setTimeout(() => ok(null), 20000); })`;

async function timeSignInPage(kind) {
  const tab = await openTab({ size: "desktop", theme: "light" });
  tab.ctx = `sign-in page (${kind})`;
  if (kind === "cold") {
    await cdp("Network.clearBrowserCache", {}, tab.sessionId);
    await cdp("Storage.clearDataForOrigin", { origin: ORIGIN, storageTypes: "service_workers,cache_storage" }, tab.sessionId);
  }
  tab.bytes = 0;
  await navigate(tab, `${BASE}/`);
  const field = await tab.eval(WAIT_FIELD, true);
  await sleep(300);
  const paint = await tab.eval(PAINT);
  // Let the service worker finish installing so the next warm load is served from it.
  await tab.eval("navigator.serviceWorker ? navigator.serviceWorker.ready.then(() => 1) : 0", true).catch(() => {});
  await sleep(kind === "cold" ? 1500 : 300);
  const out = { ...paint, field, bytes: tab.bytes, resources: tab.resources };
  report.issues.push(...tab.issues);
  await tab.close();
  return out;
}

const cold = [];
const warm = [];
for (let i = 0; i < samples; i++) {
  cold.push(await timeSignInPage("cold"));
  warm.push(await timeSignInPage("warm"));
}
const summarize = (xs) => ({
  fcp_ms: r1(median(xs.map((x) => x.fcp))),
  fcp_min_ms: r1(Math.min(...xs.map((x) => x.fcp ?? Infinity))),
  fcp_max_ms: r1(Math.max(...xs.map((x) => x.fcp ?? -Infinity))),
  password_field_ms: r1(median(xs.map((x) => x.field))),
  load_ms: r1(median(xs.map((x) => x.load))),
  bytes: median(xs.map((x) => x.bytes)),
  sw_controlling_after_load: xs.filter((x) => x.sw).length,
  resources_first_sample: xs[0].resources,
  n: xs.length,
});
report.perf.signInCold = summarize(cold);
report.perf.signInWarm = summarize(warm);

// Sign-in page screenshots, signed out, every size x theme.
for (const size of sizes)
  for (const theme of themes) {
    const tab = await openTab({ size, theme });
    tab.ctx = `/login ${size} ${theme}`;
    await navigate(tab, `${BASE}/`);
    await tab.eval(`localStorage.setItem("qm-theme-mode", ${JSON.stringify(theme)}); 1`);
    await navigate(tab, null);
    await tab.eval(WAIT_FIELD, true);
    await sleep(1500);
    const audit = await tab.eval(PAGE_AUDIT(SIZES[size].width));
    const file = `login-${size}-${theme}.png`;
    const meta = await shot(tab, file);
    report.views.push({ route: "/login", size, theme, file, ...meta, settle_ms: null, ...audit });
    report.issues.push(...tab.issues);
    await tab.close();
  }

// ---------------------------------------------------------------------------------------------
// 2. Sign in (warm sign-in page) and time it to a Status page with live data

const main = await openTab({ size: "desktop", theme: "light" });
main.ctx = "sign-in";
await navigate(main, `${BASE}/`);
await main.eval(`localStorage.setItem("qm-theme-mode", "light"); 1`);
await navigate(main, null);
await main.eval(WAIT_FIELD, true);
await sleep(500);
await main.eval(`(() => { const f = document.querySelector('input[type=password]'); f.focus(); return 1; })()`);
await cdp("Input.insertText", { text: PASSWORD }, main.sessionId);
main.bytes = 0;
main.resources = [];
main.wsOpenAt = main.wsFirstFrameAt = main.wsFirstRfAt = null;
main.wsFrames = main.wsBytes = 0;
const submitWall = Date.now();
main.authed = true; // a 401 after this point is a defect
const statusLive = await main.eval(
  `new Promise((ok) => {
    window.__qaT0 = performance.now();
    document.querySelector('input[type=password]').form.requestSubmit();
    let rendered = null;
    const f = () => {
      const onStatus = (location.hash === "" || location.hash === "#/" ) && !document.querySelector('input[type=password]');
      const loading = document.querySelector('[aria-label="Loading status"]');
      if (onStatus && !loading && document.querySelector("main")?.innerText.trim().length > 40) { rendered = performance.now() - window.__qaT0; return ok({ rendered }); }
      if (document.querySelector('#qm-login-error')) return ok({ error: document.querySelector('#qm-login-error').innerText });
      requestAnimationFrame(f);
    };
    f();
    setTimeout(() => ok({ timeout: true }), 30000);
  })`,
  true,
);
if (statusLive.error) {
  console.error(`sign-in refused: ${statusLive.error}`);
  process.exitCode = 1;
}
// Wait for the first rf_snapshot (it can arrive after the page first renders from the bootstrap).
for (let i = 0; i < 200 && main.wsFirstRfAt == null; i++) await sleep(50);
const rfWall = Date.now();
await sleep(3000);
report.perf.signIn = {
  submit_to_status_rendered_ms: r1(statusLive.rendered),
  submit_to_first_rf_snapshot_ms_wallclock: main.wsFirstRfAt != null ? rfWall - submitWall : null,
  ws_open_to_first_frame_ms: main.wsOpenAt != null && main.wsFirstFrameAt != null ? r1((main.wsFirstFrameAt - main.wsOpenAt) * 1000) : null,
  ws_open_to_first_rf_snapshot_ms: main.wsOpenAt != null && main.wsFirstRfAt != null ? r1((main.wsFirstRfAt - main.wsOpenAt) * 1000) : null,
  status_http_bytes_first_3s: main.bytes,
  ws_frames_first_3s: main.wsFrames,
  ws_payload_bytes_first_3s: main.wsBytes,
  ws_channels: [...main.wsChannels],
  status_resources: main.resources,
  first_rf_snapshot: main.firstRf ?? null,
};

// Optional hold on Status with one browser connected, sampling the daemon from /proc.
function procSample() {
  const r = spawnSync("ssh", [procSsh, "p=$(pidof cellcored); echo pids=$p; cat /proc/$p/stat; grep -E '^(VmRSS|VmHWM|Threads):' /proc/$p/status; echo up=$(cut -d' ' -f1 /proc/uptime)"], { encoding: "utf8", timeout: 20000 });
  const text = r.stdout || "";
  const pids = (text.match(/^pids=(.*)$/m)?.[1] ?? "").trim().split(/\s+/).filter(Boolean);
  const stat = text.split("\n").find((l) => /^\d+ \(/.test(l)) ?? "";
  const f = stat.slice(stat.lastIndexOf(")") + 2).split(" ");
  const kb = (k) => Number(text.match(new RegExp(`^${k}:\\s+(\\d+)`, "m"))?.[1] ?? NaN);
  return { pids, utime: Number(f[11]), stime: Number(f[12]), rssKb: kb("VmRSS"), hwmKb: kb("VmHWM"), threads: kb("Threads"), uptime: Number(text.match(/^up=([\d.]+)$/m)?.[1] ?? NaN) };
}
if (holdS > 0) {
  main.ctx = `/ hold ${holdS}s`;
  const frames0 = main.wsFrames;
  const bytes0 = main.wsBytes;
  const a = procSsh ? procSample() : null;
  await sleep(holdS * 1000);
  const b = procSsh ? procSample() : null;
  report.perf.hold = { seconds: holdS, ws_frames: main.wsFrames - frames0, ws_payload_bytes: main.wsBytes - bytes0 };
  if (a && b) {
    const ticks = b.utime + b.stime - (a.utime + a.stime);
    const wall = b.uptime - a.uptime;
    Object.assign(report.perf.hold, {
      daemon_pids: b.pids, cpu_ticks: ticks, wall_s: r1(wall), cpu_pct_one_core: r1((ticks / 100 / wall) * 100),
      rss_kb_start: a.rssKb, rss_kb_end: b.rssKb, hwm_kb: b.hwmKb, threads: b.threads,
    });
  }
}
report.issues.push(...main.issues);
main.issues = [];

// ---------------------------------------------------------------------------------------------
// 3. Every view, every size x theme. One tab per size x theme, hash navigation inside it (the
//    session cookie is shared by the browser profile).

for (const size of sizes)
  for (const theme of themes) {
    const tab = await openTab({ size, theme });
    tab.authed = true;
    tab.ctx = `boot ${size} ${theme}`;
    await navigate(tab, `${BASE}/`);
    await tab.eval(`localStorage.setItem("qm-theme-mode", ${JSON.stringify(theme)}); 1`);
    await navigate(tab, null);
    await settle(tab, 1500);
    for (const route of routes) {
      tab.ctx = `${route} ${size} ${theme}`;
      await navigateSpaRoute(tab, route);
      const settled = await settle(tab, 600);
      await sleep(300);
      const audit = await tab.eval(PAGE_AUDIT(SIZES[size].width)).catch((e) => ({ error: String(e) }));
      const file = `${shotName(route)}-${size}-${theme}.png`;
      const meta = await shot(tab, file);
      report.views.push({ route, size, theme, file, ...meta, settle_ms: settled, ...audit });
      process.stdout.write(`${file} (${meta.bytes} B, sha256:${meta.sha256.slice(0, 12)})\n`);
    }
    report.issues.push(...tab.issues);
    report.wsSent.push(...tab.wsSent);
    await tab.close();
  }

// ---------------------------------------------------------------------------------------------
// 4. Sign out through the Account menu, then confirm the session is gone

{
  const tab = await openTab({ size: "desktop", theme: "light" });
  tab.authed = true;
  tab.ctx = "sign-out";
  await navigate(tab, `${BASE}/#/`);
  await settle(tab, 1500);
  tab.authed = false; // from here a 401 and the socket closing are expected
  const clicked = await tab.eval(`(async () => {
    const btn = [...document.querySelectorAll('button')].find((b) => ['Account', 'Session menu'].includes(b.getAttribute('aria-label') || '') && b.getClientRects().length);
    if (!btn) return "no account menu";
    btn.click();
    await new Promise((r) => setTimeout(r, 300));
    const item = [...document.querySelectorAll('[role=menuitem], button')].find((e) => e.textContent.trim() === 'Sign out' && e.getClientRects().length);
    if (!item) return "no sign-out item";
    item.click();
    return "clicked";
  })()`, true);
  await sleep(2500);
  const after = await tab.eval(`fetch("/api/v1/auth/status", { credentials: "same-origin" }).then((r) => r.json()).then((j) => ({ hash: location.hash, loginShown: !!document.querySelector('input[type=password]'), status: j }))`, true).catch((e) => ({ error: String(e) }));
  report.signOut = { clicked, ...after };
  report.issues.push(...tab.issues);
  await tab.close();
}

for (const t of [main]) {
  report.wsSent.push(...t.wsSent);
  await t.close();
}

// ---------------------------------------------------------------------------------------------
// Report

// Writes a view makes by design, blocked here like any other: Antenna Aim takes a polling lease
// (POST /api/v1/cellular/align) while it is on screen and gives it back when it unmounts, which
// lands on the view visited after it.
const EXPECTED_WRITES = ["POST /api/v1/cellular/align"];
const expectedWrite = (i) => i.kind === "write-blocked" && EXPECTED_WRITES.includes(i.text);
report.writesBlocked = report.issues.filter((i) => i.kind === "write-blocked");
report.issues = report.issues.filter((i) => !expectedWrite(i));

// Self-check: flag duplicate SHA-256 PNG hashes across distinct tabs within the same viewport/theme.
report.duplicateScreenshots = [];
const byBucket = new Map();
for (const v of report.views) {
  if (v.route === "/login" || !v.sha256) continue;
  const bucket = `${v.size}:${v.theme}`;
  if (!byBucket.has(bucket)) byBucket.set(bucket, new Map());
  const hashes = byBucket.get(bucket);
  if (!hashes.has(v.sha256)) hashes.set(v.sha256, []);
  hashes.get(v.sha256).push(v);
}
for (const [bucket, hashes] of byBucket) {
  for (const [sha256, group] of hashes) {
    const distinctRoutes = [...new Set(group.map((v) => v.route))];
    if (distinctRoutes.length > 1) {
      const files = group.map((v) => v.file);
      report.duplicateScreenshots.push({ bucket, sha256, routes: distinctRoutes, files });
      report.issues.push({
        ctx: `${distinctRoutes.join(",")} ${bucket.replace(":", " ")}`,
        kind: "duplicate-screenshot",
        text: `identical PNG sha256 (${sha256.slice(0, 16)}) for routes ${distinctRoutes.join(", ")} (${files.join(", ")})`,
      });
    }
  }
}

report.finishedAt = new Date().toISOString();
writeFileSync(join(outDir, "report.json"), JSON.stringify(report, null, 2));

console.log("\n== perf");
console.log(JSON.stringify(report.perf, null, 2));
console.log("\n== sign-out", JSON.stringify(report.signOut));
const byText = new Map();
for (const i of report.issues) {
  const key = `${i.kind}  ${i.text.split("\n")[0]}`;
  if (!byText.has(key)) byText.set(key, new Set());
  byText.get(key).add(i.ctx.split(" ")[0]);
}
console.log(`\n== issues (${report.issues.length})`);
for (const [k, ctxs] of byText) console.log(`${k}\n    on: ${[...ctxs].join(", ")}`);
console.log("\n== view notes");
for (const v of report.views) {
  const notes = [...(v.alerts || []).map((a) => `alert: ${a}`), ...(v.suspicious || []).map((w) => `text contains "${w}"`), v.wide, v.error].filter(Boolean);
  if (notes.length) console.log(`${v.file}: ${notes.join(" | ")}`);
}

ws.close();
browser.kill();
await sleep(300);
rmSync(profile, { recursive: true, force: true });
process.exit(report.issues.length ? 1 : 0);
