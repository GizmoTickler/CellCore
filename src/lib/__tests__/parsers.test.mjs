import test from "node:test";
import assert from "node:assert/strict";
import { parseMimoSignal } from "../parsers.ts";

test("per-antenna readings name their RAT, and no RAT is guessed without a cell", () => {
  const r = "+QRSRP: -93,-101,-92,-92,NR5G\r\nOK";
  assert.equal(parseMimoSignal(r, "", "").rat, "NR5G");
  assert.equal(parseMimoSignal("+QRSRP: -95,-98,-101,-103,LTE", "", "").rat, "LTE");
  assert.equal(parseMimoSignal("OK", "+CME ERROR: 30", "").rat, null);
});
