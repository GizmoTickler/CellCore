import test from "node:test";
import assert from "node:assert/strict";
import { DEFAULT_LIMITS, advanceReconnect, startReconnect } from "../reconnect-policy.ts";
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

test("reconnect: a hand-over after the gateway went away reloads on the first answer", () => {
  let p = startReconnect(0, true);
  assert.equal(p.phase, "down");
  p = advanceReconnect(p, true, 2_000);
  assert.equal(p.phase, "back", "no grace period: it was seen down already");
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
