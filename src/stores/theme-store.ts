import { create } from "zustand";

import skinsHref from "../styles/skins.css?url";

type Theme = "dark" | "light";
/** "auto" follows the operating system's colour scheme. */
export type ThemeMode = "auto" | Theme;
export type Layout = "rail" | "top" | "dock";
export type LayoutPref = "auto" | Layout;
export type Density = "cozy" | "compact";
export type MotionQuality = "full" | "balanced" | "reduced";
export type Skin = "prism" | "midnight" | "swiss" | "ember" | "obsidian" | "phosphor";

export interface SkinMeta {
  id: Skin;
  label: string;
  short: string;
  hint: string;
  swatch: string;
  layout: Layout;
  density: Density;
  /** The skin has a single dark look and ignores the light/dark mode. */
  darkOnly?: boolean;
}

/**
 * Prism is the product's theme: a light and a dark mode that follow the OS. The other five are
 * alternates that share its tokens, type and components and change colour only (Ember also brings
 * its own display face). Their stylesheet is loaded only when one of them is selected.
 */
export const SKINS: SkinMeta[] = [
  { id: "prism", label: "Prism", short: "Prism", hint: "The default. Light and dark, follows your device", swatch: "linear-gradient(135deg,#0f9f78,#0e9bb3 52%,#6d3fd0)", layout: "rail", density: "cozy" },
  { id: "midnight", label: "Midnight", short: "Midnight", hint: "Instrument-panel navy with a cyan accent", swatch: "linear-gradient(118deg,#22d3ee,#3b82f6 48%,#8b5cf6)", layout: "rail", density: "cozy" },
  { id: "ember", label: "Ember", short: "Ember", hint: "Warm paper and a serif display face", swatch: "linear-gradient(118deg,#ffb627,#ff6a2c 46%,#e0336f)", layout: "rail", density: "cozy" },
  { id: "swiss", label: "Swiss Mono", short: "Swiss", hint: "Black and white with one signal accent", swatch: "linear-gradient(135deg,#0a0a0a 50%,#ff3b1f 50%)", layout: "top", density: "compact" },
  { id: "obsidian", label: "Obsidian", short: "Obsidian", hint: "True black for OLED screens", swatch: "linear-gradient(135deg,#000000 45%,#10b981 75%,#06b6d4)", darkOnly: true, layout: "rail", density: "compact" },
  { id: "phosphor", label: "Phosphor", short: "Phosphor", hint: "Green-screen terminal", swatch: "repeating-linear-gradient(0deg,#39ff6a 0 2px,#062a0e 2px 4px)", darkOnly: true, layout: "dock", density: "compact" },
];

/** Skins removed in v3 and the closest one that remains, so a saved preference keeps a similar look. */
const RETIRED_SKINS: Record<string, Skin> = {
  aurora: "prism",
  synthwave: "midnight",
  blueprint: "midnight",
  tokyo: "midnight",
  nord: "midnight",
  catppuccin: "midnight",
  forest: "ember",
  brutal: "swiss",
  radar: "phosphor",
};

export function normalizeSkin(value: string | null | undefined): Skin {
  if (!value) return "prism";
  if (SKINS.some((s) => s.id === value)) return value as Skin;
  return RETIRED_SKINS[value] ?? "prism";
}

export const LAYOUTS: Array<{ id: LayoutPref; label: string; hint: string }> = [
  { id: "auto", label: "Theme default", hint: "Use the layout the theme was designed with" },
  { id: "rail", label: "Sidebar", hint: "Left rail with live link capsule" },
  { id: "top", label: "Top bar", hint: "Horizontal navigation, full-width content" },
  { id: "dock", label: "Dock", hint: "Slim icon dock and a status line" },
];

export function skinMeta(skin: Skin) {
  return SKINS.find((s) => s.id === skin) ?? SKINS[0];
}

export function resolveLayout(skin: Skin, pref: LayoutPref): Layout {
  return pref === "auto" ? skinMeta(skin).layout : pref;
}

interface ThemeState {
  /** The mode in effect (resolved from `themeMode` and the OS). */
  theme: Theme;
  themeMode: ThemeMode;
  skin: Skin;
  layoutPref: LayoutPref;
  motionQuality: MotionQuality;
  hudSfx: boolean;
  haptics: boolean;
  setLayoutPref: (pref: LayoutPref) => void;
  setThemeMode: (mode: ThemeMode) => void;
  setTheme: (theme: Theme) => void;
  toggleTheme: () => void;
  setSkin: (skin: Skin) => void;
  setMotionQuality: (q: MotionQuality) => void;
  setHudSfx: (on: boolean) => void;
  setHaptics: (on: boolean) => void;
}

/** Keep these keys in step with public/theme-init.js, which applies them before first paint. */
const THEME_MODE_STORAGE_KEY = "qm-theme-mode";
const LEGACY_THEME_STORAGE_KEY = "qm-theme-v32";
const SKIN_STORAGE_KEY = "qm-skin";
const LAYOUT_STORAGE_KEY = "qm-layout";
const MOTION_STORAGE_KEY = "qm-motion";
const HUD_SFX_STORAGE_KEY = "qm-hud-sfx";
const HAPTICS_STORAGE_KEY = "qm-haptics";
const SKINS_LINK_ID = "qm-skins";
const MOTION_QUALITIES: ReadonlyArray<MotionQuality> = ["full", "balanced", "reduced"];

function store(key: string, value: string) {
  try {
    localStorage.setItem(key, value);
  } catch {
    // ignore storage quota / private mode
  }
}

function read(key: string): string | null {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}

function media(query: string): MediaQueryList | null {
  return typeof window !== "undefined" && typeof window.matchMedia === "function" ? window.matchMedia(query) : null;
}

function osTheme(): Theme {
  return media("(prefers-color-scheme: dark)")?.matches ? "dark" : "light";
}

function resolveTheme(mode: ThemeMode): Theme {
  return mode === "auto" ? osTheme() : mode;
}

/** Without a saved choice: no animation if the OS asks for that, no ambient loops on touch devices. */
function defaultMotion(): MotionQuality {
  if (media("(prefers-reduced-motion: reduce)")?.matches) return "reduced";
  if (media("(pointer: coarse)")?.matches) return "balanced";
  return "full";
}

function syncThemeColorMeta() {
  if (typeof document === "undefined" || typeof window === "undefined") return;
  const apply = () => {
    const paper = window.getComputedStyle(document.documentElement).getPropertyValue("--qm-paper").trim();
    if (!paper) return;
    let meta = document.querySelector<HTMLMetaElement>('meta[name="theme-color"]');
    if (!meta) {
      meta = document.createElement("meta");
      meta.name = "theme-color";
      document.head.appendChild(meta);
    }
    meta.content = paper;
  };
  apply();
  window.requestAnimationFrame(apply);
}

/** The alternate skins live in their own stylesheet; add it the first time one is selected. */
function ensureSkinStylesheet(skin: Skin) {
  if (skin === "prism" || typeof document === "undefined") return;
  if (document.getElementById(SKINS_LINK_ID)) return;
  const link = document.createElement("link");
  link.id = SKINS_LINK_ID;
  link.rel = "stylesheet";
  link.href = skinsHref;
  link.addEventListener("load", syncThemeColorMeta, { once: true });
  document.head.appendChild(link);
}

function applyDom(theme: Theme, skin: Skin, pref: LayoutPref) {
  if (typeof document === "undefined") return;
  ensureSkinStylesheet(skin);
  const root = document.documentElement;
  root.dataset.skin = skin;
  root.dataset.layout = resolveLayout(skin, pref);
  root.dataset.density = skinMeta(skin).density;
  root.classList.toggle("dark", theme === "dark" || Boolean(skinMeta(skin).darkOnly));
  syncThemeColorMeta();
}

function applyDomMotion(q: MotionQuality) {
  if (typeof document === "undefined") return;
  document.documentElement.dataset.motion = q;
}

const initialSkin: Skin = normalizeSkin(read(SKIN_STORAGE_KEY));

const initialThemeMode: ThemeMode = (() => {
  const v = read(THEME_MODE_STORAGE_KEY);
  if (v === "dark" || v === "light") return v;
  if (v == null) {
    // Builds before v3 stored an explicit light/dark choice under the legacy key: carry it over
    // instead of silently flipping the console to the OS preference after the update.
    const legacy = read(LEGACY_THEME_STORAGE_KEY);
    if (legacy === "dark" || legacy === "light") {
      store(THEME_MODE_STORAGE_KEY, legacy);
      return legacy;
    }
  }
  return "auto";
})();

const initialLayoutPref: LayoutPref = (() => {
  const v = read(LAYOUT_STORAGE_KEY);
  return LAYOUTS.some((l) => l.id === v) ? (v as LayoutPref) : "auto";
})();

const storedMotion = read(MOTION_STORAGE_KEY);
const motionChosen = MOTION_QUALITIES.includes(storedMotion as MotionQuality);
const initialMotionQuality: MotionQuality = motionChosen ? (storedMotion as MotionQuality) : defaultMotion();

const flag = (key: string) => {
  const v = read(key);
  return v === "true" || v === "1";
};

applyDom(resolveTheme(initialThemeMode), initialSkin, initialLayoutPref);
applyDomMotion(initialMotionQuality);

export const useThemeStore = create<ThemeState>((set, get) => ({
  theme: resolveTheme(initialThemeMode),
  themeMode: initialThemeMode,
  skin: initialSkin,
  layoutPref: initialLayoutPref,
  motionQuality: initialMotionQuality,
  hudSfx: flag(HUD_SFX_STORAGE_KEY),
  haptics: flag(HAPTICS_STORAGE_KEY),
  setLayoutPref: (layoutPref) => {
    store(LAYOUT_STORAGE_KEY, layoutPref);
    applyDom(get().theme, get().skin, layoutPref);
    set({ layoutPref });
  },
  setThemeMode: (themeMode) => {
    const theme = resolveTheme(themeMode);
    store(THEME_MODE_STORAGE_KEY, themeMode);
    applyDom(theme, get().skin, get().layoutPref);
    set({ themeMode, theme });
  },
  setTheme: (theme) => get().setThemeMode(theme),
  toggleTheme: () => get().setThemeMode(get().theme === "dark" ? "light" : "dark"),
  setSkin: (skin) => {
    store(SKIN_STORAGE_KEY, skin);
    applyDom(get().theme, skin, get().layoutPref);
    set({ skin });
  },
  setMotionQuality: (motionQuality) => {
    store(MOTION_STORAGE_KEY, motionQuality);
    applyDomMotion(motionQuality);
    set({ motionQuality });
  },
  setHudSfx: (hudSfx) => {
    store(HUD_SFX_STORAGE_KEY, hudSfx ? "true" : "false");
    set({ hudSfx });
  },
  setHaptics: (haptics) => {
    store(HAPTICS_STORAGE_KEY, haptics ? "true" : "false");
    set({ haptics });
  },
}));

if (typeof window !== "undefined") {
  window.addEventListener("load", syncThemeColorMeta, { once: true });
  // Follow the OS while the mode is "auto", and the OS motion preference until a quality is chosen.
  media("(prefers-color-scheme: dark)")?.addEventListener("change", () => {
    const st = useThemeStore.getState();
    if (st.themeMode !== "auto") return;
    const theme = osTheme();
    applyDom(theme, st.skin, st.layoutPref);
    useThemeStore.setState({ theme });
  });
  media("(prefers-reduced-motion: reduce)")?.addEventListener("change", () => {
    if (read(MOTION_STORAGE_KEY)) return;
    const motionQuality = defaultMotion();
    applyDomMotion(motionQuality);
    useThemeStore.setState({ motionQuality });
  });
}
