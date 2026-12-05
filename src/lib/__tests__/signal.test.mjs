import test from "node:test";
import assert from "node:assert/strict";
import {
  describeBands,
  metricTone,
  overallTier,
  signalBars,
  signalColorClass,
  signalPercent,
  tierOf,
  worseTier,
} from "../signal.ts";

test("RSRP tiers use one table at every boundary", () => {
  assert.equal(tierOf("rsrp", -85), "excellent");
  assert.equal(tierOf("rsrp", -85.1), "strong");
  assert.equal(tierOf("rsrp", -98), "strong");
  assert.equal(tierOf("rsrp", -99), "fair");
  assert.equal(tierOf("rsrp", -108), "fair");
  assert.equal(tierOf("rsrp", -110), "weak");
});

test("a missing reading has no tier, tone muted, zero bars and zero percent", () => {
  assert.equal(tierOf("rsrp", null), null);
  assert.equal(tierOf("sinr", undefined), null);
  assert.equal(tierOf("rsrq", Number.NaN), null);
  assert.equal(metricTone("rsrp", null), "muted");
  assert.equal(signalBars(null, 20), 0);
  assert.equal(signalPercent("rsrp", null), 0);
  assert.equal(signalColorClass("sinr", null), "text-muted");
});

test("overall tier is the worse of RSRP and SINR", () => {
  // Loud but unusable: previously reported as Fair.
  assert.equal(overallTier(-80, -4), "weak");
  assert.equal(overallTier(-80, 20), "excellent");
  assert.equal(overallTier(-80, 9), "strong");
  assert.equal(overallTier(-80, 3), "fair");
  assert.equal(overallTier(-112, 25), "weak");
  // Without SINR the RSRP tier stands alone.
  assert.equal(overallTier(-90, null), "strong");
  assert.equal(overallTier(null, 20), null);
});

test("bars, colour and tier agree for the readings the audit cited", () => {
  // -110 dBm: was Weak in the hero, 1 bar in the header and saffron text elsewhere.
  assert.equal(overallTier(-110, null), "weak");
  assert.equal(signalBars(-110, null), 1);
  assert.equal(signalColorClass("rsrp", -110), "text-crimson-ink");
  // -99 dBm: was Fair in the hero but jade text elsewhere.
  assert.equal(overallTier(-99, null), "fair");
  assert.equal(signalBars(-99, null), 2);
  assert.equal(signalColorClass("rsrp", -99), "text-saffron-ink");
});

test("SINR and RSRQ have their own bands", () => {
  assert.equal(tierOf("sinr", 15), "excellent");
  assert.equal(tierOf("sinr", 8), "strong");
  assert.equal(tierOf("sinr", 0), "fair");
  assert.equal(tierOf("sinr", -0.5), "weak");
  assert.equal(tierOf("rsrq", -10), "excellent");
  assert.equal(tierOf("rsrq", -15), "strong");
  assert.equal(tierOf("rsrq", -20), "fair");
  assert.equal(tierOf("rsrq", -21), "weak");
});

test("worseTier and percent clamp", () => {
  assert.equal(worseTier("excellent", "fair"), "fair");
  assert.equal(worseTier("weak", "strong"), "weak");
  assert.equal(signalPercent("rsrp", -70), 100);
  assert.equal(signalPercent("rsrp", -60), 100);
  assert.equal(signalPercent("rsrp", -140), 4);
  assert.equal(signalPercent("rsrp", -100), 50);
});

test("glossary text is generated from the table", () => {
  assert.match(describeBands("rsrp"), /−98 dBm or better is strong; below −108 dBm is weak/);
  assert.match(describeBands("sinr"), /8 dB or better is strong; below 0 dB is weak/);
});
