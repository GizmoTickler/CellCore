import test from "node:test";
import assert from "node:assert/strict";
import { airCipher } from "../air-cipher.ts";

test("a null cipher is bad only in a connection, and never good", () => {
  assert.equal(airCipher(null).tone, "neutral");
  for (const cipherName of ["EEA0 (Null)", "NEA0 (Null)", "NEA0"]) {
    assert.deepEqual(airCipher({ cipherName, nullCipherAlert: false }), { alert: false, label: "None (idle)", tone: "neutral" });
    assert.deepEqual(airCipher({ cipherName, nullCipherAlert: true }), { alert: true, label: cipherName, tone: "bad" });
  }
  assert.equal(airCipher({ cipherName: "128-NEA2 (AES-CTR)", nullCipherAlert: false }).tone, "good");
});
