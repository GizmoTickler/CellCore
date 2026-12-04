import test from "node:test";
import assert from "node:assert/strict";
import {
  MIN_FRAME_MS,
  TRANSITION_MS,
  alignStart,
  easeOutCubic,
  lerpInto,
  maxDrawsPerTransition,
  sanitizeSeries,
  seriesScale,
  transitionProgress,
} from "../osc-transition.ts";
import { RELOAD_GUARD_MS, isChunkLoadError, isVersionSkew, mayAutoReload } from "../chunk-reload.ts";
import { FRESH_FRAME_MS, mayPauseWhenHidden, wakeAction } from "../visibility-policy.ts";

test("a waveform transition is bounded and ends exactly on the target", () => {
  assert.equal(transitionProgress(1000, 1000), 0);
  assert.equal(transitionProgress(1000, 1000 + TRANSITION_MS), 1);
  assert.equal(transitionProgress(1000, 5000), 1);
  assert.equal(easeOutCubic(0), 0);
  assert.equal(easeOutCubic(1), 1);
  assert.equal(easeOutCubic(7), 1);
  const out = [];
  lerpInto(out, [0, 10, 20], [10, 10, 0], easeOutCubic(1));
  assert.deepEqual(out, [10, 10, 0]);
  lerpInto(out, [0, 10, 20], [10, 10, 0], 0);
  assert.deepEqual(out, [0, 10, 20]);
});

test("draws per 1 Hz sample stay far below a display-rate loop", () => {
  const draws = maxDrawsPerTransition();
  assert.ok(draws <= 12, `expected at most 12 draws per sample, got ${draws}`);
  assert.ok(TRANSITION_MS < 500, "the transition must finish well inside the 1 s sample period");
  assert.ok(MIN_FRAME_MS >= 30);
});

test("alignStart shapes the previous curve like the next series", () => {
  // first data: no transition source
  assert.deepEqual(alignStart([], [1, 2, 3]), [1, 2, 3]);
  // one appended sample grows out of the previous tip
  assert.deepEqual(alignStart([1, 2, 3], [1, 2, 3, 9]), [1, 2, 3, 3]);
  // capped window slides by one
  assert.deepEqual(alignStart([1, 2, 3], [2, 3, 9]), [2, 3, 3]);
  // arbitrary length change is resampled
  assert.deepEqual(alignStart([0, 10, 20, 30, 40], [0, 0, 0]), [0, 20, 40]);
});

test("series sanitising and scale", () => {
  assert.deepEqual(sanitizeSeries([1, Number.NaN, -5, Infinity, 2]), [1, 0, 0, 0, 2]);
  assert.equal(seriesScale([]), 1e-3);
  assert.ok(Math.abs(seriesScale([0, 100]) - 112) < 1e-9);
});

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
