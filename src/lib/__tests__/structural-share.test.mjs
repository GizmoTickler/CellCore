import test from "node:test";
import assert from "node:assert/strict";
import { mergeModemFrame, replaceEqualDeep } from "../structural-share.ts";

const modem = () => ({
  updatedAt: 1,
  operator: "T-Mobile",
  serving: { rat: "NR5G-SA", pci: 101, rsrp: -90, band: "n41" },
  carriers: [
    { role: "PCC", arfcn: 520110, band: "n41", pci: 101, rsrp: -90 },
    { role: "SCC", arfcn: 126270, band: "n71", pci: 202, rsrp: -100 },
  ],
  mimo: { rsrp: [-90, -92, null, null], rsrq: [-11, -12, null, null], sinr: [12, 10, null, null], rat: "NR5G" },
  bearers: [{ iface: "rmnet_data0", cid: 1, ipType: "IPV4V6", status: "connected", apn: "fast.t-mobile.com", ipv4: "10.0.0.2" }],
  timeAdvance: { nr5gMeters: 450, activeMeters: 450 },
  thermals: [{ sensor: "modem", celsius: 41 }],
  identity: { model: "RM551E-GL", cfun: 1, simSlot: 1, maskedImei: "35xxxx" },
});

test("replaceEqualDeep returns prev when deeply equal", () => {
  const a = modem();
  const b = modem();
  assert.equal(replaceEqualDeep(a, b), a);
});

test("replaceEqualDeep keeps identity of unchanged sub-trees", () => {
  const a = modem();
  const b = modem();
  b.updatedAt = 2;
  b.carriers[1].rsrp = -101;
  const out = replaceEqualDeep(a, b);
  assert.notEqual(out, a);
  assert.deepEqual(out, b);
  assert.equal(out.serving, a.serving);
  assert.equal(out.mimo, a.mimo);
  assert.equal(out.identity, a.identity);
  assert.notEqual(out.carriers, a.carriers);
  assert.equal(out.carriers[0], a.carriers[0]);
  assert.notEqual(out.carriers[1], a.carriers[1]);
});

test("replaceEqualDeep notices added, removed and resized members", () => {
  assert.deepEqual(replaceEqualDeep([1, 2], [1, 2, 3]), [1, 2, 3]);
  assert.deepEqual(replaceEqualDeep([1, 2, 3], [1, 2]), [1, 2]);
  const prev = { a: 1 };
  const next = { b: 1 };
  assert.equal(replaceEqualDeep(prev, next), next);
  const withUndef = { a: 1, b: undefined };
  assert.equal(replaceEqualDeep({ a: 1, c: undefined }, withUndef), withUndef);
  assert.equal(replaceEqualDeep(null, prev), prev);
  assert.equal(replaceEqualDeep(prev, null), null);
  assert.equal(replaceEqualDeep({ a: [1] }, { a: { 0: 1 } }).a.length, undefined);
});

test("mergeModemFrame keeps omitted delta keys from the previous snapshot", () => {
  const prev = modem();
  const frame = modem();
  delete frame.identity;
  delete frame.thermals;
  delete frame.bearers;
  delete frame.timeAdvance;
  frame.updatedAt = 2;
  frame.serving.rsrp = -89;
  const out = mergeModemFrame(prev, frame);
  assert.equal(out.identity, prev.identity);
  assert.equal(out.thermals, prev.thermals);
  assert.equal(out.bearers, prev.bearers);
  assert.equal(out.timeAdvance, prev.timeAdvance);
  assert.equal(out.mimo, prev.mimo);
  assert.equal(out.updatedAt, 2);
  assert.equal(out.serving.rsrp, -89);
});

test("mergeModemFrame takes present delta keys from the frame", () => {
  const prev = modem();
  const frame = modem();
  frame.thermals = [{ sensor: "modem", celsius: 55 }];
  frame.bearers = [];
  const out = mergeModemFrame(prev, frame);
  assert.equal(out.thermals[0].celsius, 55);
  assert.deepEqual(out.bearers, []);
  assert.equal(out.identity, prev.identity);
});

test("mergeModemFrame fills omitted keys with safe empties when there is no previous snapshot", () => {
  const frame = modem();
  delete frame.identity;
  delete frame.thermals;
  delete frame.bearers;
  delete frame.timeAdvance;
  const out = mergeModemFrame(null, frame);
  assert.deepEqual(out.thermals, []);
  assert.deepEqual(out.bearers, []);
  assert.deepEqual(out.timeAdvance, {});
  assert.equal(typeof out.identity.model, "string");
  // Unknown functionality level must not read as "radio off".
  assert.equal(out.identity.cfun, 1);
  assert.equal(out.operator, "T-Mobile");
});

test("mergeModemFrame returns the previous snapshot for an identical frame", () => {
  const prev = modem();
  const frame = modem();
  delete frame.identity;
  assert.equal(mergeModemFrame(prev, frame), prev);
});
