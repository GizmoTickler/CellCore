import { create } from "zustand";

/** The bottom console dock: which tool is showing, whether it is open and how tall it is. */
export type DockTab = "at" | "events" | "logs" | "speedtest" | "diag" | "monitors";

export const DOCK_BAR_PX = 56;
export const DOCK_MIN_PX = 200;
const DEFAULT_PX = 360;
const KEY = "cellcore.dock-height";

/** Room left above the dock so the omnibar and some of the page always stay visible. */
export function maxDockHeight(viewport = typeof window !== "undefined" ? window.innerHeight : 900): number {
  return Math.max(DOCK_MIN_PX, Math.round(viewport - DOCK_BAR_PX - 150));
}

export function clampDockHeight(px: number, viewport?: number): number {
  const v = Number.isFinite(px) ? px : DEFAULT_PX;
  return Math.round(Math.min(maxDockHeight(viewport), Math.max(DOCK_MIN_PX, v)));
}

function loadHeight(): number {
  try {
    const raw = globalThis.localStorage?.getItem(KEY);
    return raw ? Number(raw) || DEFAULT_PX : DEFAULT_PX;
  } catch {
    return DEFAULT_PX;
  }
}

interface DockState {
  open: boolean;
  tab: DockTab;
  /** Preferred height of the panel body; clamped to the viewport where it is drawn. */
  height: number;
  show: (tab?: DockTab) => void;
  close: () => void;
  setHeight: (px: number) => void;
}

export const useDockStore = create<DockState>((set) => ({
  open: false,
  tab: "at",
  height: loadHeight(),
  show: (tab) => set((s) => ({ open: true, tab: tab ?? s.tab })),
  close: () => set({ open: false }),
  setHeight: (px) => {
    const height = clampDockHeight(px);
    set({ height });
    try {
      globalThis.localStorage?.setItem(KEY, String(height));
    } catch {
      /* private mode: kept for this page only */
    }
  },
}));

/** Hash sub-routes (and the v3 bookmarks mapped onto them) that open a dock tool. */
export const DOCK_ROUTES: Record<string, DockTab> = {
  "tray-at": "at",
  "tray-events": "events",
  "tray-logs": "logs",
  "tray-speedtest": "speedtest",
  "tray-diag": "diag",
  "tray-latency": "monitors",
};
