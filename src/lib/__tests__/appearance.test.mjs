import assert from "node:assert/strict";
import test from "node:test";
import { nextThemeMode, normalizeThemeMode } from "../appearance.ts";

test("theme mode falls back to legacy key when new key is absent", () => {
  assert.equal(normalizeThemeMode("light", "dark"), "light");
  assert.equal(normalizeThemeMode("dark", "light"), "dark");
  assert.equal(normalizeThemeMode(null, "light"), "light");
  assert.equal(normalizeThemeMode(null, "dark"), "dark");
  assert.equal(normalizeThemeMode(null, null), "auto");
  assert.equal(normalizeThemeMode("bogus", "light"), "auto");
});

test("nextThemeMode cycles Light -> Dark -> Auto -> Light", () => {
  assert.equal(nextThemeMode("light"), "dark");
  assert.equal(nextThemeMode("dark"), "auto");
  assert.equal(nextThemeMode("auto"), "light");
});
