import { create } from "zustand";
import {
  appearanceOf,
  fromAppearance,
  nextThemeMode,
  normalizeMotion,
  normalizeSkin,
  normalizeThemeMode,
  skinForcesDark,
  type Appearance,
  type MotionQuality,
  type Skin,
  type ThemeMode,
} from "../lib/appearance.ts";

export type { Appearance, MotionQuality, Skin, ThemeMode };
type Theme = "dark" | "light";

export const APPEARANCES: Array<{ id: Appearance; label: string; hint: string }> = [
  { id: "light", label: "Light", hint: "Paper ground, dark ink" },
  { id: "dark", label: "Dark", hint: "Graphite ground" },
  { id: "black", label: "Black", hint: "True black for OLED screens" },
  { id: "auto", label: "Auto", hint: "Follow this device" },
];

interface ThemeState {
  /** The mode in effect (resolved from `themeMode`, the skin and the OS). */
  theme: Theme;
  themeMode: ThemeMode;
  skin: Skin;
  motionQuality: MotionQuality;
  haptics: boolean;
  setThemeMode: (mode: ThemeMode) => void;
  setTheme: (theme: Theme) => void;
  /** Light > Dark > Auto. */
  cycleThemeMode: () => void;
  toggleTheme: () => void;
  setSkin: (skin: Skin) => void;
  setAppearance: (a: Appearance) => void;
  setMotionQuality: (q: MotionQuality) => void;
  setHaptics: (on: boolean) => void;
}

/** Keep these keys in step with public/theme-init.js, which applies them before first paint. */
const THEME_MODE_STORAGE_KEY = "qm-theme-mode";
const LEGACY_THEME_STORAGE_KEY = "qm-theme-v32";
const SKIN_STORAGE_KEY = "qm-skin";
const MOTION_STORAGE_KEY = "qm-motion";
const HAPTICS_STORAGE_KEY = "qm-haptics";
/** Settings that no longer exist (layout presets, interface sounds); cleared on first load. */
const RETIRED_KEYS = ["qm-layout", "qm-density", "qm-hud-sfx"];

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

function resolveTheme(mode: ThemeMode, skin: Skin): Theme {
  if (skinForcesDark(skin)) return "dark";
  return mode === "auto" ? osTheme() : mode;
}

function defaultMotion(): MotionQuality {
  return media("(prefers-reduced-motion: reduce)")?.matches ? "reduced" : "balanced";
}

function resolveThemeColor(): string {
  const root = document.documentElement;
  if (root.dataset.sunlight === "1") return "#000000";
  return root.classList.contains("dark") ? "#07090E" : "#F3F5F9";
}

export function syncThemeColorMeta() {
  if (typeof document === "undefined" || typeof window === "undefined") return;
  const color = resolveThemeColor();
  const metas = Array.from(document.querySelectorAll<HTMLMetaElement>('meta[name="theme-color"]'));
  let primary = metas[0];
  if (!primary) {
    primary = document.createElement("meta");
    primary.name = "theme-color";
    document.head.appendChild(primary);
  }
  primary.removeAttribute("media");
  if (primary.content !== color) primary.content = color;
  for (let i = 1; i < metas.length; i++) {
    metas[i].remove();
  }
}

function applyDom(theme: Theme, skin: Skin) {
  if (typeof document === "undefined") return;
  const root = document.documentElement;
  root.dataset.skin = skin;
  root.classList.toggle("dark", theme === "dark");
  syncThemeColorMeta();
}

function applyDomMotion(q: MotionQuality) {
  if (typeof document === "undefined") return;
  document.documentElement.dataset.motion = q;
}

const storedSkin = read(SKIN_STORAGE_KEY);
const initialSkin: Skin = normalizeSkin(storedSkin);
// A saved skin that no longer exists is rewritten once, so the stored value is always a real one.
if (storedSkin != null && storedSkin !== initialSkin) store(SKIN_STORAGE_KEY, initialSkin);

const initialThemeMode: ThemeMode = (() => {
  const stored = read(THEME_MODE_STORAGE_KEY);
  const mode = skinForcesDark(initialSkin) ? "dark" : normalizeThemeMode(stored, read(LEGACY_THEME_STORAGE_KEY));
  // Builds before v3 stored an explicit light/dark choice under the legacy key: carry it over
  // instead of silently flipping the console to the OS preference after the update.
  if (mode !== "auto" && stored !== mode) store(THEME_MODE_STORAGE_KEY, mode);
  return mode;
})();

const chosenMotion = normalizeMotion(read(MOTION_STORAGE_KEY));
const initialMotionQuality: MotionQuality = chosenMotion ?? defaultMotion();

try {
  for (const key of RETIRED_KEYS) localStorage.removeItem(key);
} catch {
  // private mode
}

const flag = (key: string) => {
  const v = read(key);
  return v === "true" || v === "1";
};

applyDom(resolveTheme(initialThemeMode, initialSkin), initialSkin);
applyDomMotion(initialMotionQuality);

export const useThemeStore = create<ThemeState>((set, get) => ({
  theme: resolveTheme(initialThemeMode, initialSkin),
  themeMode: initialThemeMode,
  skin: initialSkin,
  motionQuality: initialMotionQuality,
  haptics: flag(HAPTICS_STORAGE_KEY),
  setThemeMode: (themeMode) => {
    // Choosing Light or Auto leaves "Black", which exists only in dark.
    const skin: Skin = themeMode === "dark" ? get().skin : "default";
    const theme = resolveTheme(themeMode, skin);
    store(THEME_MODE_STORAGE_KEY, themeMode);
    store(SKIN_STORAGE_KEY, skin);
    applyDom(theme, skin);
    set({ themeMode, theme, skin });
  },
  setTheme: (theme) => get().setThemeMode(theme),
  cycleThemeMode: () => get().setThemeMode(nextThemeMode(get().themeMode)),
  toggleTheme: () => get().setThemeMode(get().theme === "dark" ? "light" : "dark"),
  setSkin: (skin) => {
    const themeMode: ThemeMode = skinForcesDark(skin) ? "dark" : get().themeMode;
    const theme = resolveTheme(themeMode, skin);
    store(SKIN_STORAGE_KEY, skin);
    store(THEME_MODE_STORAGE_KEY, themeMode);
    applyDom(theme, skin);
    set({ skin, themeMode, theme });
  },
  setAppearance: (a) => {
    const { mode, skin } = fromAppearance(a);
    const theme = resolveTheme(mode, skin);
    store(THEME_MODE_STORAGE_KEY, mode);
    store(SKIN_STORAGE_KEY, skin);
    applyDom(theme, skin);
    set({ themeMode: mode, skin, theme });
  },
  setMotionQuality: (motionQuality) => {
    store(MOTION_STORAGE_KEY, motionQuality);
    applyDomMotion(motionQuality);
    set({ motionQuality });
  },
  setHaptics: (haptics) => {
    store(HAPTICS_STORAGE_KEY, haptics ? "true" : "false");
    set({ haptics });
  },
}));

export function useAppearance(): Appearance {
  return useThemeStore((s) => appearanceOf(s.themeMode, s.skin));
}

if (typeof window !== "undefined") {
  window.addEventListener("load", syncThemeColorMeta, { once: true });
  if (typeof MutationObserver !== "undefined" && typeof document !== "undefined") {
    const mo = new MutationObserver(() => syncThemeColorMeta());
    mo.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["data-sunlight", "class", "data-skin"],
    });
  }
  // Follow the OS while the mode is "auto", and the OS motion preference until one is chosen.
  media("(prefers-color-scheme: dark)")?.addEventListener("change", () => {
    const st = useThemeStore.getState();
    if (st.themeMode !== "auto") return;
    const theme = osTheme();
    applyDom(theme, st.skin);
    useThemeStore.setState({ theme });
  });
  media("(prefers-reduced-motion: reduce)")?.addEventListener("change", () => {
    if (normalizeMotion(read(MOTION_STORAGE_KEY))) return;
    const motionQuality = defaultMotion();
    applyDomMotion(motionQuality);
    useThemeStore.setState({ motionQuality });
  });
}
