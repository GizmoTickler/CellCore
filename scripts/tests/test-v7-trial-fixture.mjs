import test from "node:test";
import assert from "node:assert/strict";
import { createMockServer } from "../dev/mock-server.mjs";

let server;
let baseUrl = "";

test.before(async () => {
  server = createMockServer({ quiet: true }).server;
  await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

test.after(() => {
  server.closeAllConnections?.();
  server.close();
});

async function post(scenario, path, body, rawBody) {
  const res = await fetch(`${baseUrl}${path}`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      cookie: `mock_auth=1; mock_scenario=${scenario}`,
    },
    body: rawBody ?? (body === undefined ? undefined : JSON.stringify(body)),
  });
  return { status: res.status, data: await res.json() };
}

async function get(scenario, path) {
  const res = await fetch(`${baseUrl}${path}`, {
    headers: { cookie: `mock_auth=1; mock_scenario=${scenario}` },
  });
  return { status: res.status, data: await res.json() };
}

test("trial fixture enforces reviewToken precondition and rejects stale tokens with 409 trial_changed", async () => {
  const r0 = await get("trial", "/api/v1/cellular/revert");
  assert.equal(r0.status, 200);
  assert.equal(r0.data.recoveryBlocked, false);
  const tok1 = r0.data.pendingRevert.reviewToken;
  assert.ok(tok1);

  // Stale reviewToken fails 409 trial_changed without consuming trial
  const stale = await post("trial", "/api/v1/cellular/revert/confirm", { reviewToken: "stale:0:tok" });
  assert.equal(stale.status, 409);
  assert.equal(stale.data.code, "trial_changed");
  assert.equal(stale.data.pendingRevert.reviewToken, tok1);

  // Merging a mode change advances revision and invalidates prior token
  const merged = await post("trial", "/api/v1/cellular/mode", { modePref: "NR5G", commitConfirm: true });
  assert.equal(merged.status, 200);
  const tok2 = merged.data.pendingRevert.reviewToken;
  assert.notEqual(tok2, tok1);

  const oldCancel = await post("trial", "/api/v1/cellular/revert/cancel", { reviewToken: tok1 });
  assert.equal(oldCancel.status, 409);
  assert.equal(oldCancel.data.code, "trial_changed");

  // Fresh token confirms cleanly
  const ok = await post("trial", "/api/v1/cellular/revert/confirm", { reviewToken: tok2 });
  assert.equal(ok.status, 200);
  assert.equal(ok.data.confirmed, true);
  assert.equal(ok.data.pendingRevert, null);
});

test("trial fixture rejects malformed/unknown trial JSON bodies with 400 while allowing empty/{}", async () => {
  await post("trial", "/api/v1/cellular/bands", { lteBands: ["66"], nsaNr5gBands: ["41"], nr5gBands: ["41"], commitConfirm: true });
  for (const raw of ["[true]", "null", '{"unknown":1}', '{"reviewToken":"   "}', '{"force":true}']) {
    const path = raw === '{"force":true}' ? "/api/v1/cellular/revert/cancel" : "/api/v1/cellular/revert/confirm";
    const bad = await post("trial", path, undefined, raw);
    assert.equal(bad.status, 400, `expected 400 for ${path} ${raw}`);
  }
  const emptyOk = await post("trial", "/api/v1/cellular/revert/confirm", undefined, "{}");
  assert.equal(emptyOk.status, 200);
  assert.equal(emptyOk.data.confirmed, true);
});

test("trial fixture models cleanupOnly, recoveryBlocked, and 507 rollback_storage", async () => {
  const rec = await get("recovery-blocked", "/api/v1/cellular/revert");
  assert.equal(rec.status, 200);
  assert.equal(rec.data.recoveryBlocked, true);
  const blockedPost = await post("recovery-blocked", "/api/v1/cellular/bands", { lteBands: ["2"], nsaNr5gBands: ["41"], nr5gBands: ["41"], commitConfirm: true });
  assert.equal(blockedPost.status, 409);

  const cln = await get("cleanup-only", "/api/v1/cellular/revert");
  assert.equal(cln.data.pendingRevert.cleanupOnly, true);
  const keepBlocked = await post("cleanup-only", "/api/v1/cellular/revert/confirm", { reviewToken: cln.data.pendingRevert.reviewToken });
  assert.equal(keepBlocked.status, 409);
  assert.equal(keepBlocked.data.code, "cleanup_only");

  const s507 = await post("storage-507", "/api/v1/cellular/revert/cancel", {});
  assert.equal(s507.status, 507);
  assert.equal(s507.data.code, "rollback_storage");
  assert.equal(s507.data.pendingRevert.cleanupOnly, true);
});
