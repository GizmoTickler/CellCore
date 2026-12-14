/**
 * Theme mode choices and legacy migration helpers.
 * Pure module (no DOM, no store): unit-tested with `node --test`, mirrored by public/theme-init.js.
 */
export type ThemeMode = "auto" | "light" | "dark";

export function normalizeThemeMode(value: string | null | undefined, legacy?: string | null): ThemeMode {
  if (value === "dark" || value === "light") return value;
  if (value == null && (legacy === "dark" || legacy === "light")) return legacy;
  return "auto";
}

/** Light > Dark > Auto, the order the top-bar toggle cycles through. */
export function nextThemeMode(mode: ThemeMode): ThemeMode {
  return mode === "light" ? "dark" : mode === "dark" ? "auto" : "light";
}
