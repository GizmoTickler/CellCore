import test from "node:test";
import assert from "node:assert/strict";
import { linkVerdict, ratLabel, sessionState, summarizeProbes } from "../link-verdict.ts";

const NOW = 1_800_000_000_000;
const probes = (pattern, latency = 40) =>
  [...pattern].map((c, i, all) => ({ ok: c === "1", latency: c === "1" ? latency : 0, ts: NOW - (all.length - i) * 5_000 }));

const healthy = {
  wsStatus: "connected",
  stale: false,
  everConnected: true,
  hydrated: true,
  hasServing: true,
  rat: "NR5G-SA",
  operator: "T-Mobile",
  band: "n41",
  session: "up",
  cfun: 1,
  rsrp: -88,
  sinr: 14,
  probes: probes("1111111111"),
  probeHost: "1.1.1.1",
  now: NOW,
  failoverActive: false,
};

test("healthy link is Online and names path and quality", () => {
  const v = linkVerdict(healthy);
  assert.equal(v.state, "online");
  assert.equal(v.headline, "Online");
  assert.equal(v.tone, "good");
  assert.match(v.detail, /Strong 5G SA signal on T-Mobile, 40 ms/);
  assert.equal(v.path.value, "5G SA · n41");
  assert.match(v.path.sub, /standby/);
  assert.equal(v.internet.value, "40 ms");
  assert.equal(v.lossPct, 0);
});

test("strong cell without a data session is No internet, not a signal verdict", () => {
  const v = linkVerdict({ ...healthy, rsrp: -75, sinr: 25, session: "down", probes: [] });
  assert.equal(v.state, "offline");
  assert.equal(v.headline, "No internet");
  assert.match(v.detail, /no data session/);
  assert.equal(v.session.value, "No session");
  assert.equal(v.signal.value, "Excellent");
});

test("total probe loss on an attached bearer is No internet", () => {
  const v = linkVerdict({ ...healthy, probes: probes("1111000") });
  assert.equal(v.state, "offline");
  assert.match(v.detail, /last 3 probes to 1\.1\.1\.1 got no reply/);
  assert.equal(v.internet.value, "No reply");
});

test("a single failed probe does not flash No internet", () => {
  const v = linkVerdict({ ...healthy, probes: probes("1111111110") });
  assert.equal(v.state, "online");
  assert.equal(v.lossPct, 10);
});

test("no probe data yet never claims an outage or invents a latency", () => {
  const v = linkVerdict({ ...healthy, probes: [] });
  assert.equal(v.state, "online");
  assert.equal(v.internet.value, "Not measured");
  assert.equal(v.latencyMs, null);
  assert.match(v.detail, /probe has not reported yet/);
});

test("stale probes are ignored", () => {
  const old = probes("000").map((p) => ({ ...p, ts: NOW - 20 * 60_000 }));
  assert.equal(summarizeProbes(old, NOW).count, 0);
  assert.equal(linkVerdict({ ...healthy, probes: old }).state, "online");
});

test("packet loss and latency degrade the verdict", () => {
  const lossy = linkVerdict({ ...healthy, probes: probes("1101101011") });
  assert.equal(lossy.state, "degraded");
  assert.equal(lossy.headline, "Unstable connection");
  assert.equal(lossy.lossPct, 30);
  const slow = linkVerdict({ ...healthy, probes: probes("1111111111", 450) });
  assert.equal(slow.state, "degraded");
  assert.equal(slow.headline, "Slow connection");
});

test("weak signal qualifies an otherwise working link", () => {
  const v = linkVerdict({ ...healthy, rsrp: -80, sinr: -4 });
  assert.equal(v.state, "degraded");
  assert.equal(v.headline, "Online, weak signal");
  assert.equal(v.signal.tier, "weak");
});

test("radio off and no service come before any signal talk", () => {
  assert.equal(linkVerdict({ ...healthy, cfun: 0 }).state, "radio-off");
  const ns = linkVerdict({ ...healthy, hasServing: false, rsrp: null, sinr: null });
  assert.equal(ns.state, "no-service");
  assert.equal(ns.signal.value, "No reading");
  assert.equal(ns.path.value, "No cell");
});

test("a modem that does not answer is not reported as searching for a network", () => {
  // What the daemon publishes when every AT command timed out: no cell, operator unknown.
  const v = linkVerdict({ ...healthy, modemAnswering: false, hasServing: false, operator: "", rsrp: null, sinr: null, cfun: 1, session: "unknown" });
  assert.equal(v.state, "modem-silent");
  assert.equal(v.headline, "Modem not answering");
  assert.doesNotMatch(v.detail, /searching/i);
  assert.equal(v.path.value, "Unknown");
  // Even a stale "connected" snapshot does not read as Online while the modem is silent.
  assert.equal(linkVerdict({ ...healthy, modemAnswering: false }).state, "modem-silent");
  // Unknown (no poll yet) and answering change nothing.
  assert.equal(linkVerdict({ ...healthy, modemAnswering: null }).state, "online");
  assert.equal(linkVerdict({ ...healthy, hasServing: false, modemAnswering: true }).state, "no-service");
});

test("console reachability is reported as such and never as a link outage", () => {
  assert.equal(linkVerdict({ ...healthy, stale: true }).state, "console-stale");
  assert.equal(linkVerdict({ ...healthy, wsStatus: "connecting" }).headline, "Reconnecting…");
  assert.equal(linkVerdict({ ...healthy, wsStatus: "connecting", everConnected: false }).headline, "Connecting…");
  const down = linkVerdict({ ...healthy, wsStatus: "disconnected" });
  assert.equal(down.state, "console-down");
  assert.equal(down.live, false);
  assert.match(down.detail, /says nothing about the cellular link/);
});

test("before the first report the verdict is Checking, not an invented state", () => {
  const v = linkVerdict({ ...healthy, hydrated: false, hasServing: false, probes: [] });
  assert.equal(v.state, "checking");
  assert.equal(v.tone, "muted");
});

test("failover role is shown on the path, unknown role is not guessed", () => {
  assert.match(linkVerdict({ ...healthy, failoverActive: true }).path.sub, /carrying failover traffic/);
  assert.equal(linkVerdict({ ...healthy, failoverActive: null }).path.sub, "T-Mobile");
});

test("ratLabel never invents 5G", () => {
  assert.equal(ratLabel(null), "Cellular");
  assert.equal(ratLabel("UNKNOWN"), "Cellular");
  assert.equal(ratLabel("LTE"), "LTE");
  assert.equal(ratLabel("NR5G-SA"), "5G SA");
  assert.equal(ratLabel("NR5G-NSA"), "5G NSA");
});

test("the data session is looked for on every bearer, not only the first", () => {
  assert.equal(sessionState(undefined), "unknown");
  assert.equal(sessionState([]), "unknown");
  assert.equal(sessionState([{ status: "DISCONNECTED" }]), "down");
  assert.equal(sessionState([{ status: "DISCONNECTED" }, { status: "connected" }]), "up");
  assert.equal(sessionState([{ status: "DISCONNECTED" }, { status: "", ipv4: "10.0.0.2" }]), "up");
  assert.equal(sessionState([{ status: null, ipv6: "2607::1" }]), "up");
});

test("answered probes outrank a missing or disconnected bearer report", () => {
  for (const session of ["unknown", "down"]) {
    const v = linkVerdict({ ...healthy, session });
    assert.equal(v.state, "online", session);
    assert.equal(v.headline, "Online");
    assert.notEqual(v.session.tone, "bad");
    assert.notEqual(v.session.value, "No session");
    assert.match(v.detail, /did not report a data session/);
  }
});

test("a missing bearer report alone never says No internet", () => {
  const v = linkVerdict({ ...healthy, session: "unknown", probes: [] });
  assert.equal(v.state, "degraded");
  assert.equal(v.tone, "warn");
  assert.equal(v.headline, "Connection not confirmed");
  assert.equal(v.session.value, "Not reported");
  // one lost probe on top of a missing report is still not an outage
  const w = linkVerdict({ ...healthy, session: "unknown", probes: probes("1110") });
  assert.equal(w.state, "degraded");
  // three in a row is
  const x = linkVerdict({ ...healthy, session: "unknown", probes: probes("1000") });
  assert.equal(x.state, "offline");
  assert.doesNotMatch(x.detail, /data session is up/);
});

test("one or two failed probes are never enough for No internet", () => {
  for (const pattern of ["0", "00"]) {
    const v = linkVerdict({ ...healthy, probes: probes(pattern) });
    assert.equal(v.state, "degraded", pattern);
    assert.equal(v.headline, "Unstable connection");
    assert.equal(v.internet.tone, "warn");
    assert.equal(v.internet.value, "No reply yet");
    assert.match(v.detail, /waiting for more/);
  }
  const three = linkVerdict({ ...healthy, probes: probes("000") });
  assert.equal(three.state, "offline");
  assert.equal(three.internet.value, "No reply");
});
