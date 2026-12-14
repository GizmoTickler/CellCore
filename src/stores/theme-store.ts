import { create } from "zustand";
import { nextThemeMode, normalizeThemeMode, type ThemeMode } from "../lib/appearance.ts";

export type { ThemeMode };
type Theme = "dark" | "light";

interface ThemeState {
  theme: Theme;
  themeMode: ThemeMode;
  setThemeMode: (mode: ThemeMode) => void;
  cycleThemeMode: () => void;
  toggleTheme: () => void;
}

/** Keep these keys in step with public/theme-init.js, which applies them before first paint. */
const THEME_MODE_STORAGE_KEY = "qm-theme-mode";
const LEGACY_THEME_STORAGE_KEY = "qm-theme-v32";
const RETIRED_KEYS = ["qm-layout", "qm-density", "qm-hud-sfx", "qm-skin", "qm-motion"];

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

function applyDom(theme: Theme) {
  if (typeof document === "undefined") return;
  document.documentElement.classList.toggle("dark", theme === "dark");
  syncThemeColorMeta();
}

const initialThemeMode: ThemeMode = (() => {
  const stored = read(THEME_MODE_STORAGE_KEY);
  const mode = normalizeThemeMode(stored, read(LEGACY_THEME_STORAGE_KEY));
  if (mode !== "auto" && stored !== mode) store(THEME_MODE_STORAGE_KEY, mode);
  return mode;
})();

try {
  for (const key of RETIRED_KEYS) localStorage.removeItem(key);
} catch {
  // private mode
}

applyDom(resolveTheme(initialThemeMode));

export const useThemeStore = create<ThemeState>((set, get) => ({
  theme: resolveTheme(initialThemeMode),
  themeMode: initialThemeMode,
  setThemeMode: (themeMode) => {
    const theme = resolveTheme(themeMode);
    store(THEME_MODE_STORAGE_KEY, themeMode);
    applyDom(theme);
    set({ themeMode, theme });
  },
  cycleThemeMode: () => get().setThemeMode(nextThemeMode(get().themeMode)),
  toggleTheme: () => get().setThemeMode(get().theme === "dark" ? "light" : "dark"),
}));

if (typeof window !== "undefined") {
  window.addEventListener("load", syncThemeColorMeta, { once: true });
  if (typeof MutationObserver !== "undefined" && typeof document !== "undefined") {
    const mo = new MutationObserver(() => syncThemeColorMeta());
    mo.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["data-sunlight", "class"],
    });
  }
  media("(prefers-color-scheme: dark)")?.addEventListener("change", () => {
    const st = useThemeStore.getState();
    if (st.themeMode !== "auto") return;
    const theme = osTheme();
    applyDom(theme);
    useThemeStore.setState({ theme });
  });
}
