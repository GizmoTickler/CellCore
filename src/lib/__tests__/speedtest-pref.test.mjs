import test from "node:test";
import assert from "node:assert/strict";
import { normalizeSpeedtestPref, speedtestStartBody } from "../speedtest-pref.ts";

test("speed test preference: Cloudflare unless Ookla was chosen; bad server numbers mean auto", () => {
  assert.deepEqual(normalizeSpeedtestPref(null), { engine: "cloudflare", serverId: null });
  assert.deepEqual(normalizeSpeedtestPref({ engine: "fast" }), { engine: "cloudflare", serverId: null });
  assert.deepEqual(normalizeSpeedtestPref({ engine: "ookla", serverId: 63372 }), { engine: "ookla", serverId: 63372 });
  for (const bad of [-1, 0, 1.5, "63372", null]) {
    assert.deepEqual(normalizeSpeedtestPref({ engine: "ookla", serverId: bad }), { engine: "ookla", serverId: null });
  }
});

test("speed test start body", () => {
  assert.equal(speedtestStartBody({ engine: "cloudflare", serverId: 5 }), "{}");
  assert.equal(speedtestStartBody({ engine: "ookla", serverId: null }), '{"engine":"ookla"}');
  assert.equal(speedtestStartBody({ engine: "ookla", serverId: 7 }), '{"engine":"ookla","serverId":7}');
  // No localStorage under node: the default.
  assert.equal(speedtestStartBody(), "{}");
});
