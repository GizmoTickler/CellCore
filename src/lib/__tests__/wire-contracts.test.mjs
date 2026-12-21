import test from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(fileURLToPath(import.meta.url), "../../../..");
const SRC = join(ROOT, "src");
const CONTRACTS = JSON.parse(readFileSync(join(ROOT, "tests/fixtures/wire-contracts.json"), "utf8"));

function walkSrc(dir) {
  const out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walkSrc(p));
    else if ((p.endsWith(".ts") || p.endsWith(".tsx")) && !p.includes("__tests__")) out.push(p);
  }
  return out;
}

test("UI response field accesses match Rust wire-contracts.json", () => {
  assert.ok(Array.isArray(CONTRACTS.uiBindings) && CONTRACTS.uiBindings.length > 0);
  for (const binding of CONTRACTS.uiBindings) {
    const resp = CONTRACTS.responses[binding.endpoint];
    assert.ok(resp, `Missing contract response for ${binding.endpoint}`);
    const allowedTop = new Set(resp.keys);
    const nested = resp.nestedKeys ?? {};
    const txt = readFileSync(join(ROOT, binding.file), "utf8");
    const esc = binding.expr.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const propRe = new RegExp(
      `\\b${esc}(?:\\?\\.|\\.)([A-Za-z_][A-Za-z0-9_]*)(?:(?:\\?\\.|\\.)([A-Za-z_][A-Za-z0-9_]*))?`,
      "g"
    );
    let hits = 0;
    let m;
    while ((m = propRe.exec(txt))) {
      hits += 1;
      const top = m[1];
      const sub = m[2];
      assert.ok(
        allowedTop.has(top),
        `${binding.file}: ${binding.expr}.${top} is not in ${binding.endpoint} keys [${[...allowedTop].join(", ")}]`
      );
      if (sub && Array.isArray(nested[top])) {
        assert.ok(
          nested[top].includes(sub),
          `${binding.file}: ${binding.expr}.${top}.${sub} is not in ${binding.endpoint} nestedKeys.${top}`
        );
      }
    }
    assert.ok(hits > 0, `Expected at least one ${binding.expr}.* access in ${binding.file}`);
  }
});

test("no v4.2.0 wire-schema drift regressions exist in src/", () => {
  const files = walkSrc(SRC);
  for (const rule of CONTRACTS.forbiddenPatterns) {
    const re = new RegExp(rule.pattern);
    for (const file of files) {
      const txt = readFileSync(file, "utf8");
      assert.equal(re.test(txt), false, `${relative(ROOT, file)}: ${rule.reason}`);
    }
  }
});

test("HTTP 428 confirmation flow accepts both confirm and requiredConfirm", () => {
  const clientTxt = readFileSync(join(SRC, "lib/api/client.ts"), "utf8");
  assert.match(clientTxt, /data\?\.confirm/);
  assert.match(clientTxt, /data\?\.requiredConfirm/);
});

test("typed TypeScript API interfaces cover critical wire-contract fields", () => {
  const sysApi = readFileSync(join(SRC, "lib/api/system.ts"), "utf8");
  for (const key of ["installedVersion", "availableVersion", "daemonVersion", "updateAvailable", "zones", "ntp", "servers", "passwordAuth", "rootPasswordAuth"]) {
    assert.ok(new RegExp(`\\b${key}\\b`).test(sysApi), `src/lib/api/system.ts missing typed field ${key}`);
  }
  const dpApi = readFileSync(join(SRC, "lib/api/dataplane.ts"), "utf8");
  for (const key of ["ipv4", "ipv6", "rules", "interfaces", "staticRoutes", "action: \"up\" | \"down\" | \"renew\""]) {
    assert.ok(dpApi.includes(key), `src/lib/api/dataplane.ts missing typed contract ${key}`);
  }
});

test("dev mock fixtures match wire-contracts.json keys for covered endpoints", async () => {
  const { viewRoutes } = await import("../../../scripts/dev/fixtures/views.mjs");
  const { sysadminRoutes } = await import("../../../scripts/dev/fixtures/system-admin.mjs");
  const ctx = { now: Date.now(), version: "4.3.0", scenario: "normal", url: new URL("http://localhost/") };
  const evalRoute = (handler) => (typeof handler === "function" ? handler(ctx) : handler);

  const pairs = [
    ["GET /api/v1/system/ota", evalRoute(viewRoutes["/api/v1/system/ota"])],
    ["GET /api/v1/admin/system", evalRoute(sysadminRoutes["/api/v1/admin/system"])],
    ["GET /api/v1/admin/system/timezones", evalRoute(sysadminRoutes["/api/v1/admin/system/timezones"])],
    ["GET /api/v1/admin/access", evalRoute(sysadminRoutes["/api/v1/admin/access"])],
    ["GET /api/v1/admin/network/interfaces", evalRoute(sysadminRoutes["/api/v1/admin/network/interfaces"])],
    ["GET /api/v1/admin/network/routes", evalRoute(sysadminRoutes["/api/v1/admin/network/routes"])],
    ["GET /api/v1/admin/network/static-routes", evalRoute(sysadminRoutes["/api/v1/admin/network/static-routes"])],
    ["GET /api/v1/security/audit", evalRoute(sysadminRoutes["/api/v1/security/audit"])],
    // v4.3.0 endpoints
    ["GET /api/v1/cellular/esim", evalRoute(viewRoutes["/api/v1/cellular/esim"])],
    ["GET /api/v1/cellular/gnss", evalRoute(viewRoutes["/api/v1/cellular/gnss"])],
    ["GET /api/v1/cellular/ussd", evalRoute(viewRoutes["/api/v1/cellular/ussd"])],
    ["GET /api/v1/dataplane/shaper", evalRoute(viewRoutes["/api/v1/dataplane/shaper"])],
    ["GET /api/v1/dataplane/clat", evalRoute(viewRoutes["/api/v1/dataplane/clat"])],
    ["GET /api/v1/dataplane/slices", evalRoute(viewRoutes["/api/v1/dataplane/slices"])],
    ["GET /api/v1/system/usb-gadget", evalRoute(sysadminRoutes["/api/v1/system/usb-gadget"])],
    ["GET /api/v1/vpn/wireguard", evalRoute(viewRoutes["/api/v1/vpn/wireguard"])],
  ];

  const v43NestedChecked = new Set([
    "GET /api/v1/cellular/esim",
    "GET /api/v1/cellular/gnss",
    "GET /api/v1/cellular/ussd",
    "GET /api/v1/dataplane/shaper",
    "GET /api/v1/dataplane/clat",
    "GET /api/v1/dataplane/slices",
    "GET /api/v1/system/usb-gadget",
    "GET /api/v1/vpn/wireguard",
  ]);

  for (const [endpoint, payload] of pairs) {
    const spec = CONTRACTS.responses[endpoint];
    assert.ok(spec, `Missing wire-contracts.json entry for ${endpoint}`);
    for (const k of spec.keys) {
      assert.ok(k in payload, `Mock fixture for ${endpoint} missing key ${k}`);
    }
    if (v43NestedChecked.has(endpoint) && spec.nestedKeys) {
      for (const [path, reqKeys] of Object.entries(spec.nestedKeys)) {
        if (path.endsWith("[]")) {
          const arrKey = path.slice(0, -2);
          assert.ok(Array.isArray(payload[arrKey]) && payload[arrKey].length > 0, `Mock fixture for ${endpoint} expected non-empty array ${arrKey}`);
          for (const nk of reqKeys) {
            assert.ok(nk in payload[arrKey][0], `Mock fixture for ${endpoint} (${path}) missing nested key ${nk}`);
          }
        } else {
          assert.ok(payload[path] && typeof payload[path] === "object", `Mock fixture for ${endpoint} expected object ${path}`);
          for (const nk of reqKeys) {
            assert.ok(nk in payload[path], `Mock fixture for ${endpoint} (${path}) missing nested key ${nk}`);
          }
        }
      }
    }
  }
});

// Keys the daemon leaves out when they have no value; every other key is always there.
const OPTIONAL = new Set(["engine", "rf"]);

test("the dev mock answers with exactly the daemon's keys (strictResponses)", async () => {
  const { createMockServer } = await import("../../../scripts/dev/mock-server.mjs");
  const { server } = createMockServer({ quiet: true });
  await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
  const base = `http://127.0.0.1:${server.address().port}`;
  const headers = { "content-type": "application/json", cookie: "mock_auth=1; mock_scenario=online" };
  try {
    const run = await fetch(`${base}/api/v1/admin/diag/run`, { method: "POST", headers, body: '{"tool":"ping","host":"1.1.1.1"}' });
    const { id } = await run.json();
    const drift = [];
    for (const [endpoint, spec] of Object.entries(CONTRACTS.strictResponses)) {
      const res = await fetch(base + endpoint.slice(4).replace("{id}", id), { headers });
      assert.equal(res.status, 200, endpoint);
      const body = await res.json();
      for (const [at, want] of Object.entries(spec)) {
        const node = at ? body[at] : body;
        const got = Object.keys((Array.isArray(node) ? node[0] : node) ?? {});
        const extra = got.filter((k) => !want.includes(k) && !OPTIONAL.has(k));
        const missing = want.filter((k) => !got.includes(k));
        if (extra.length || missing.length) drift.push(`${endpoint} [${at}] extra: ${extra} missing: ${missing}`);
      }
    }
    assert.deepEqual(drift, []);
  } finally {
    server.closeAllConnections?.();
    server.close();
  }
});
