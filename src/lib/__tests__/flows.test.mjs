import test from "node:test";
import assert from "node:assert/strict";
import { DEFAULT_LIMITS, advanceReconnect, startReconnect } from "../reconnect-policy.ts";
import { KEEP_WINDOW_S, REVERT_SLACK_S, decodePending, encodePending, revertPhase, revertTarget, sameBandSettings, secondsLeft } from "../keep-or-revert.ts";
import { passwordProblems } from "../setup-state.ts";

test("reconnect: waits while the gateway still answers, then sees it go down and come back", () => {
  let p = startReconnect(0);
  p = advanceReconnect(p, true, 2_000);
  assert.equal(p.phase, "waiting");
  p = advanceReconnect(p, false, 4_000);
  assert.equal(p.phase, "down");
  assert.equal(p.downAt, 4_000);
  p = advanceReconnect(p, false, 30_000);
  assert.equal(p.phase, "down");
  assert.equal(p.downAt, 4_000);
  p = advanceReconnect(p, true, 60_000);
  assert.equal(p.phase, "back");
  // Terminal: a later failed probe does not reopen the overlay.
  assert.equal(advanceReconnect(p, false, 62_000).phase, "back");
});

test("reconnect: a restart faster than the probe interval counts as back after the grace period", () => {
  let p = startReconnect(0);
  p = advanceReconnect(p, true, DEFAULT_LIMITS.graceMs - 1);
  assert.equal(p.phase, "waiting");
  p = advanceReconnect(p, true, DEFAULT_LIMITS.graceMs);
  assert.equal(p.phase, "back");
});

test("reconnect: times out, and still recovers if the gateway answers later", () => {
  let p = startReconnect(0);
  p = advanceReconnect(p, false, 10_000);
  p = advanceReconnect(p, false, DEFAULT_LIMITS.timeoutMs);
  assert.equal(p.phase, "timeout");
  p = advanceReconnect(p, true, DEFAULT_LIMITS.timeoutMs + 5_000);
  assert.equal(p.phase, "back");
});

test("keep-or-revert: countdown clamps at zero", () => {
  assert.equal(secondsLeft(1_000, 1_000), KEEP_WINDOW_S);
  assert.equal(secondsLeft(1_000, 1_999), KEEP_WINDOW_S);
  assert.equal(secondsLeft(1_000, 2_000), KEEP_WINDOW_S - 1);
  assert.equal(secondsLeft(0, KEEP_WINDOW_S * 1000), 0);
  assert.equal(secondsLeft(0, KEEP_WINDOW_S * 1000 + 60_000), 0);
});

test("keep-or-revert: no revert target unless the previous state is fully known", () => {
  const bands = { lteBands: ["2", "66"], nsaNr5gBands: ["41"], nr5gBands: ["41", "71"] };
  const mode = { modePref: "AUTO", nr5gDisableMode: 0 };
  assert.deepEqual(revertTarget(bands, mode), { ...bands, ...mode });
  assert.equal(revertTarget(undefined, mode), null);
  assert.equal(revertTarget(bands, undefined), null);
  assert.equal(revertTarget(bands, { modePref: "", nr5gDisableMode: 0 }), null);
  assert.equal(revertTarget(bands, { modePref: "AUTO" }), null);
  // An empty band list would lock the modem out of every band: never restore that.
  assert.equal(revertTarget({ lteBands: [], nsaNr5gBands: [], nr5gBands: [] }, mode), null);
  assert.equal(revertTarget({}, mode), null);
});

test("keep-or-revert: band order does not count as a change", () => {
  const a = { lteBands: ["2", "66"], nsaNr5gBands: ["41"], nr5gBands: ["41", "71"], modePref: "AUTO", nr5gDisableMode: 0 };
  assert.equal(sameBandSettings(a, { ...a, lteBands: ["66", "2"] }), true);
  assert.equal(sameBandSettings(a, { ...a, lteBands: ["66"] }), false);
  assert.equal(sameBandSettings(a, { ...a, modePref: "LTE" }), false);
  assert.equal(sameBandSettings(a, { ...a, nr5gDisableMode: 1 }), false);
});

test("password rules", () => {
  assert.deepEqual(passwordProblems("longenough1", "longenough1", "old-password"), []);
  assert.equal(passwordProblems("short", "short", "old").length, 1);
  assert.ok(passwordProblems("longenough1", "longenough2", "old").some((m) => m.includes("match")));
  // an empty confirmation must block the change: this is also the SSH root password
  assert.equal(passwordProblems("longenough1", "", "old").length, 1);
  assert.match(passwordProblems("longenough1", "", "old")[0], /second time/);
  assert.deepEqual(passwordProblems("", "", ""), ["Use at least 8 characters."]);
  assert.ok(passwordProblems("same-password", "same-password", "same-password").some((m) => m.includes("same")));
});

test("keep-or-revert: the automatic restore fires at the deadline, never long after it", () => {
  const W = KEEP_WINDOW_S * 1000;
  const S = REVERT_SLACK_S * 1000;
  assert.equal(revertPhase(0, 0), "counting");
  assert.equal(revertPhase(0, W - 1), "counting");
  assert.equal(revertPhase(0, W), "due");
  assert.equal(revertPhase(0, W + S), "due");
  // a phone that was locked, a closed lid, a reload minutes later: ask, do not act
  assert.equal(revertPhase(0, W + S + 1), "missed");
  assert.equal(revertPhase(0, W + 3_600_000), "missed");
  // a clock that jumped far backwards cannot be trusted
  assert.equal(revertPhase(10 * W, 0), "missed");
  // small skew is tolerated
  assert.equal(revertPhase(1_000, 0), "counting");
});

test("keep-or-revert: a pending confirmation survives a reload only when it is complete", () => {
  const pending = {
    startedAt: 1_800_000_000_000,
    previous: { lteBands: ["2", "66"], nsaNr5gBands: [], nr5gBands: ["41"], modePref: "AUTO", nr5gDisableMode: 0 },
  };
  assert.deepEqual(decodePending(encodePending(pending)), pending);
  assert.equal(decodePending(null), null);
  assert.equal(decodePending(""), null);
  assert.equal(decodePending("{not json"), null);
  assert.equal(decodePending("null"), null);
  assert.equal(decodePending(JSON.stringify({ ...pending, startedAt: "soon" })), null);
  assert.equal(decodePending(JSON.stringify({ startedAt: 1 })), null);
  // a partial target could strand the modem: refuse it
  assert.equal(decodePending(JSON.stringify({ ...pending, previous: { ...pending.previous, modePref: "" } })), null);
  assert.equal(decodePending(JSON.stringify({ ...pending, previous: { ...pending.previous, nr5gDisableMode: undefined } })), null);
  assert.equal(decodePending(JSON.stringify({ ...pending, previous: { ...pending.previous, lteBands: [], nr5gBands: [] } })), null);
  assert.equal(decodePending(JSON.stringify({ ...pending, previous: { ...pending.previous, lteBands: [2, 66] } })), null);
});
