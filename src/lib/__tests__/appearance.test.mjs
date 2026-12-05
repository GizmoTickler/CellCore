import test from "node:test";
import assert from "node:assert/strict";
import { appearanceOf, fromAppearance, nextThemeMode, normalizeMotion, normalizeSkin, normalizeThemeMode, skinForcesDark } from "../appearance.ts";

test("retired skins migrate: true-black looks become Black, the rest become the default", () => {
  for (const s of ["obsidian", "phosphor", "black"]) assert.equal(normalizeSkin(s), "black");
  for (const s of ["default", "aurora", "glass", "sunset", "", null, undefined, "nonsense"]) assert.equal(normalizeSkin(s), "default");
  assert.equal(skinForcesDark("black"), true);
  assert.equal(skinForcesDark("default"), false);
});

test("theme mode: a saved choice wins, the legacy key is the fallback, otherwise follow the device", () => {
  assert.equal(normalizeThemeMode("dark"), "dark");
  assert.equal(normalizeThemeMode("light", "dark"), "light");
  assert.equal(normalizeThemeMode(null, "dark"), "dark");
  assert.equal(normalizeThemeMode(undefined, "light"), "light");
  assert.equal(normalizeThemeMode("auto", "dark"), "auto");
  assert.equal(normalizeThemeMode(null, null), "auto");
  assert.equal(normalizeThemeMode("sepia"), "auto");
});

test("motion: 'full' no longer exists and becomes balanced; unknown means not chosen", () => {
  assert.equal(normalizeMotion("full"), "balanced");
  assert.equal(normalizeMotion("balanced"), "balanced");
  assert.equal(normalizeMotion("reduced"), "reduced");
  assert.equal(normalizeMotion(null), null);
  assert.equal(normalizeMotion("wild"), null);
});

test("appearance round-trips through mode and skin", () => {
  for (const a of ["light", "dark", "black", "auto"]) {
    const { mode, skin } = fromAppearance(a);
    assert.equal(appearanceOf(mode, skin), a);
  }
  assert.deepEqual(fromAppearance("black"), { mode: "dark", skin: "black" });
});

test("the toggle cycles Light, Dark, Auto", () => {
  assert.equal(nextThemeMode("light"), "dark");
  assert.equal(nextThemeMode("dark"), "auto");
  assert.equal(nextThemeMode("auto"), "light");
});
