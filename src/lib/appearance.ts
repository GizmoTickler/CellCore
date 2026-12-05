/**
 * Appearance choices and how saved values from earlier versions map onto them.
 * Pure module (no DOM, no store): unit-tested with `node --test`, mirrored by public/theme-init.js.
 */
export type Skin = "default" | "black";
export type ThemeMode = "auto" | "light" | "dark";
export type MotionQuality = "balanced" | "reduced";
/** What the Appearance control offers: three themes, or follow the device. */
export type Appearance = "light" | "dark" | "black" | "auto";

/** Earlier true-black looks. They become "Black"; every other retired skin becomes the default. */
const BLACK_SKINS = new Set(["black", "obsidian", "phosphor"]);

export function normalizeSkin(value: string | null | undefined): Skin {
  return value != null && BLACK_SKINS.has(value) ? "black" : "default";
}

/** A skin that only exists in dark, so a saved "light" mode cannot apply to it. */
export function skinForcesDark(skin: Skin): boolean {
  return skin === "black";
}

export function normalizeThemeMode(value: string | null | undefined, legacy?: string | null): ThemeMode {
  if (value === "dark" || value === "light") return value;
  if (value == null && (legacy === "dark" || legacy === "light")) return legacy;
  return "auto";
}

/** "full" (ambient animation) no longer exists; it becomes "balanced". Unknown means "not chosen". */
export function normalizeMotion(value: string | null | undefined): MotionQuality | null {
  if (value === "reduced") return "reduced";
  if (value === "balanced" || value === "full") return "balanced";
  return null;
}

export function appearanceOf(mode: ThemeMode, skin: Skin): Appearance {
  if (skin === "black") return "black";
  return mode;
}

export function fromAppearance(a: Appearance): { mode: ThemeMode; skin: Skin } {
  if (a === "black") return { mode: "dark", skin: "black" };
  return { mode: a, skin: "default" };
}

/** Light > Dark > Auto, the order the top-bar toggle cycles through. */
export function nextThemeMode(mode: ThemeMode): ThemeMode {
  return mode === "light" ? "dark" : mode === "dark" ? "auto" : "light";
}
