import test from "node:test";
import assert from "node:assert/strict";
import { normalizeSpeedtestPref, speedtestStartBody } from "../speedtest-pref.ts";

test("speed test preference: Cloudflare unless M-Lab was chosen; the retired Ookla choice falls back", () => {
  assert.deepEqual(normalizeSpeedtestPref(null), { engine: "cloudflare" });
  assert.deepEqual(normalizeSpeedtestPref({ engine: "fast" }), { engine: "cloudflare" });
  assert.deepEqual(normalizeSpeedtestPref({ engine: "ookla", serverId: 63372 }), { engine: "cloudflare" });
  assert.deepEqual(normalizeSpeedtestPref({ engine: "mlab" }), { engine: "mlab" });
  assert.deepEqual(normalizeSpeedtestPref({ engine: "cloudflare-http" }), { engine: "cloudflare-http" });
});

test("speed test start body", () => {
  assert.equal(speedtestStartBody({ engine: "cloudflare" }), "{}");
  assert.equal(speedtestStartBody({ engine: "mlab" }), '{"engine":"mlab"}');
  assert.equal(speedtestStartBody({ engine: "cloudflare-http" }), '{"engine":"cloudflare-http"}');
  // No localStorage under node: the default.
  assert.equal(speedtestStartBody(), "{}");
});
