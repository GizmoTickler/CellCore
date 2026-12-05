import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";
import { RELOAD_GUARD_MS, isChunkLoadError, isVersionSkew, mayAutoReload, shellNamesOtherBuild, skewReloadDue } from "../chunk-reload.ts";
import { createHydrateGate } from "../hydrate-gate.ts";
import { FRESH_FRAME_MS, mayPauseWhenHidden, wakeAction } from "../visibility-policy.ts";

test("stale-chunk errors are recognised across browsers", () => {
  assert.ok(isChunkLoadError(new TypeError("Failed to fetch dynamically imported module: https://gw/assets/CellularPage-abc.js")));
  assert.ok(isChunkLoadError(new TypeError("error loading dynamically imported module")));
  assert.ok(isChunkLoadError(new TypeError("Importing a module script failed.")));
  assert.ok(isChunkLoadError(new Error("Unable to preload CSS for /assets/x.css")));
  assert.ok(isChunkLoadError(new TypeError('Expected a JavaScript module script but the server responded with a MIME type of "text/html"')));
  assert.ok(!isChunkLoadError(new TypeError("Cannot read properties of undefined (reading 'rsrp')")));
  assert.ok(!isChunkLoadError(null));
});

test("automatic reload happens once per guard window, never in a loop", () => {
  const t = 1_800_000_000_000;
  assert.equal(mayAutoReload(null, t), true);
  assert.equal(mayAutoReload(t - 1_000, t), false);
  assert.equal(mayAutoReload(t - RELOAD_GUARD_MS - 1, t), true);
  assert.equal(mayAutoReload(Number.NaN, t), true);
});

test("version skew ignores unknown versions and a leading v", () => {
  assert.equal(isVersionSkew("2.1.1", "2.1.1"), false);
  assert.equal(isVersionSkew("2.1.1", "v2.1.1"), false);
  assert.equal(isVersionSkew("2.1.1", "2.2.0"), true);
  assert.equal(isVersionSkew("2.1.1", ""), false);
  assert.equal(isVersionSkew("2.1.1", null), false);
});

test("the socket pauses in a hidden tab unless background work needs it", () => {
  const idle = { speedtestRunning: false, alignActive: false, gatewayActionPending: false };
  assert.equal(mayPauseWhenHidden(idle), true);
  assert.equal(mayPauseWhenHidden({ ...idle, speedtestRunning: true }), false);
  assert.equal(mayPauseWhenHidden({ ...idle, alignActive: true }), false);
  assert.equal(mayPauseWhenHidden({ ...idle, gatewayActionPending: true }), false);
});

test("waking a healthy socket costs no requests", () => {
  const base = { socketOpen: true, socketConnecting: false, stale: false, frameAgeMs: 500, staleAfterMs: 8_000 };
  assert.equal(wakeAction(base), "none");
  assert.equal(wakeAction({ ...base, frameAgeMs: FRESH_FRAME_MS + 1 }), "rehydrate");
  assert.equal(wakeAction({ ...base, frameAgeMs: 9_000 }), "redial");
  assert.equal(wakeAction({ ...base, stale: true }), "redial");
  assert.equal(wakeAction({ ...base, socketOpen: false }), "reconnect");
  assert.equal(wakeAction({ ...base, socketOpen: false, socketConnecting: true }), "none");
});

test("a chunk failure reloads only when the gateway's shell names another build", () => {
  const shell = (entry) => `<!doctype html><html><head><script type="module" crossorigin src="./assets/${entry}"></script><link rel="stylesheet" href="./assets/index-aaa.css"></head><body><div id="root"></div></body></html>`;
  const running = "/assets/index-OLD123.js";
  assert.equal(shellNamesOtherBuild(shell("index-NEW456.js"), running), true);
  // same build: the chunk failed for another reason (network), no reload
  assert.equal(shellNamesOtherBuild(shell("index-OLD123.js"), running), false);
  // not the console's shell at all: an error page, a proxy sign-in page, an empty answer
  assert.equal(shellNamesOtherBuild("<html><body>502 Bad Gateway</body></html>", running), false);
  assert.equal(shellNamesOtherBuild("", running), false);
  // dev server or unknown entry: never reload on a guess
  assert.equal(shellNamesOtherBuild(shell("index-NEW456.js"), null), false);
});

test("a failed speculative bootstrap never swallows the real one", async () => {
  const calls = [];
  let failSpeculative;
  const gate = createHydrateGate((speculative) => {
    calls.push(speculative);
    if (speculative) return new Promise((_, reject) => (failSpeculative = reject));
    return Promise.resolve(true);
  });
  const spec = gate(true);
  const real = gate(false); // arrives while the speculative request is in flight
  const real2 = gate(false);
  assert.deepEqual(calls, [true]);
  failSpeculative(new Error("503"));
  await Promise.all([spec, real, real2]);
  // exactly one real request followed the failed speculative one
  assert.deepEqual(calls, [true, false]);
});

test("a successful speculative bootstrap is shared, and equal callers coalesce", async () => {
  const calls = [];
  let finish;
  const gate = createHydrateGate((speculative) => {
    calls.push(speculative);
    return new Promise((resolve) => (finish = resolve));
  });
  const spec = gate(true);
  const real = gate(false);
  finish(true);
  await Promise.all([spec, real]);
  assert.deepEqual(calls, [true]);

  const a = gate(false);
  const b = gate(false);
  const c = gate(true);
  finish(false); // a real attempt that failed is not retried by its waiters
  await Promise.all([a, b, c]);
  assert.deepEqual(calls, [true, false]);
  // and the gate is free again afterwards
  const d = gate(false);
  finish(true);
  await d;
  assert.deepEqual(calls, [true, false, false]);
});

/* ---- service worker: run src/sw.js against fakes ---- */

function loadServiceWorker({ network }) {
  const listeners = {};
  const stores = new Map();
  const cacheFor = (name) => {
    if (!stores.has(name)) stores.set(name, new Map());
    const m = stores.get(name);
    const key = (r) => new URL(typeof r === "string" ? r : r.url, "https://gw.test").pathname;
    return {
      match: async (r) => m.get(key(r))?.clone(),
      put: async (r, res) => void m.set(key(r), res),
      keys: m,
    };
  };
  const fetched = [];
  const registration = { unregistered: 0, unregister: async () => (registration.unregistered += 1, true) };
  const sandbox = {
    URL,
    Response,
    Request,
    Promise,
    Error,
    AbortController,
    setTimeout,
    clearTimeout,
    caches: { open: async (n) => cacheFor(n), keys: async () => [...stores.keys()], delete: async (n) => stores.delete(n) },
    fetch: async (req, init) => {
      const url = new URL(typeof req === "string" ? req : req.url, "https://gw.test");
      fetched.push(url.pathname);
      // a same-origin answer, as the browser would label it
      return Object.defineProperty(await network(url.pathname, init), "type", { value: "basic" });
    },
    self: {
      location: { origin: "https://gw.test" },
      addEventListener: (type, fn) => (listeners[type] = fn),
      registration,
      skipWaiting: async () => {},
      clients: { claim: async () => {} },
    },
  };
  const source = readFileSync(new URL("../../sw.js", import.meta.url), "utf8")
    .replace("__SW_VERSION__", "test")
    .replace('"__SW_PRECACHE__"', "[]");
  vm.runInNewContext(source, sandbox);
  const dispatch = (path, mode = "navigate") => {
    let answer = null;
    listeners.fetch({
      request: { method: "GET", url: `https://gw.test${path}`, mode },
      respondWith: (p) => (answer = p),
    });
    return answer;
  };
  const install = async () => {
    let done;
    listeners.install({ waitUntil: (p) => (done = p) });
    await done;
  };
  return { dispatch, install, fetched, registration, stores, shellCache: () => stores.get("cellcore-shell-test") };
}

const html = (body, status = 200) => new Response(body, { status, headers: { "content-type": "text/html; charset=utf-8" } });
/* A 3.x console shell carries the build marker (index.html). */
const shell3 = (body) => html(`<meta name="cellcore-shell" content="3" />${body}`);
const text3 = async (res) => (await res.text()).replace(/^<meta[^>]*>/, "");

test("service worker leaves LuCI and every other document alone", async () => {
  const sw = loadServiceWorker({ network: async (path) => (path === "/" ? shell3("SHELL") : html("LUCI")) });
  await sw.install();
  for (const path of ["/cgi-bin/luci", "/cgi-bin/luci/admin/status", "/luci-static/x.html", "/ubus", "/ubus/session", "/some/other/page"]) {
    assert.equal(sw.dispatch(path), null, `${path} must not be intercepted`);
  }
  assert.equal(sw.dispatch("/api/v1/auth/status", "cors"), null);
  // the cached shell is still the console's
  assert.equal(await text3(sw.shellCache().get("/").clone()), "SHELL");
});

test("service worker serves the cached shell when the gateway fails, and refreshes it when it answers", async () => {
  let mode = "ok";
  const sw = loadServiceWorker({
    network: async () => {
      if (mode === "down") throw new TypeError("Failed to fetch");
      if (mode === "5xx") return html("starting", 503);
      return shell3(mode === "ok" ? "SHELL v1" : "SHELL v2");
    },
  });
  await sw.install();
  mode = "down";
  assert.equal(await text3(await sw.dispatch("/")), "SHELL v1");
  mode = "5xx";
  assert.equal(await text3(await sw.dispatch("/index.html")), "SHELL v1");
  mode = "new";
  assert.equal(await text3(await sw.dispatch("/login.html")), "SHELL v2");
  assert.equal(await text3(sw.shellCache().get("/").clone()), "SHELL v2");
  assert.equal(sw.registration.unregistered, 0);
});

test("service worker removes itself when the gateway serves an older console (rollback to 2.1.1)", async () => {
  let console2 = false;
  const sw = loadServiceWorker({
    network: async () => (console2 ? html('<div id="root"></div><script type="module" src="./assets/index-old.js"></script>') : shell3("SHELL 3")),
  });
  await sw.install();
  // another, older cache name left by an earlier 3.x build goes too; foreign caches stay
  sw.stores.set("cellcore-shell-older", new Map());
  sw.stores.set("someone-else", new Map());
  console2 = true;
  const res = await sw.dispatch("/");
  assert.match(await res.text(), /index-old\.js/, "the older console is handed through, not the cached 3.x shell");
  assert.equal(sw.registration.unregistered, 1);
  assert.deepEqual([...sw.stores.keys()], ["someone-else"]);
  // a later navigation while the worker is still attached does the same, and caches nothing
  const again = await sw.dispatch("/index.html");
  assert.match(await again.text(), /index-old\.js/);
  assert.equal(sw.shellCache(), undefined);
});

test("service worker install does not cache a shell without the 3.x marker", async () => {
  const sw = loadServiceWorker({ network: async () => html("<html>2.1.1</html>") });
  await sw.install();
  assert.equal(sw.shellCache()?.get("/"), undefined);
});

test("version skew reloads once per daemon version, never in a loop", () => {
  assert.equal(skewReloadDue(true, "3.0.1", null), true, "first detection after the gateway came back");
  assert.equal(skewReloadDue(true, "3.0.1", "3.0.1"), false, "already tried for this version");
  assert.equal(skewReloadDue(true, "3.0.2", "3.0.1"), true, "a later upgrade is a new chance");
  assert.equal(skewReloadDue(false, "3.0.1", null), false);
  assert.equal(skewReloadDue(true, "", null), false);
  assert.equal(skewReloadDue(true, null, null), false);
});

test("service worker does not abort a slow navigation when no shell is cached", async () => {
  let sawSignal = "unset";
  const sw = loadServiceWorker({
    network: async (_path, init) => {
      sawSignal = init?.signal ?? null;
      return html("starting", 503);
    },
  });
  // no install: the cache is empty
  const res = await sw.dispatch("/");
  assert.equal(res.status, 503);
  assert.equal(sawSignal, null, "no abort timer may be armed without a cached shell");
  assert.equal(sw.shellCache()?.get("/"), undefined);
});
