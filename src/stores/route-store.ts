import { useCallback, useEffect, useRef } from "react";
import { create } from "zustand";
import type { AppRoute } from "@/types/cellcore";

/**
 * Orbital Glass Studio v2 hash router.
 * Canonical routes: `/`, `/radio`, `/aim`, `/network`, `/tunnels`, `/appliance`, `/login`.
 * Backward-compatible redirects preserve all v3 `#/cellular/*`, `#/network/*`,
 * `#/diagnostics/*`, `#/system/*`, and `#/admin/*` bookmarks.
 */
export type Section = Exclude<AppRoute, "/login">;

export interface ParsedRoute {
  section: Section | "/login";
  sub: string | null;
}

const SECTIONS: Section[] = ["/", "/radio", "/aim", "/network", "/tunnels", "/appliance"];

const LEGACY_MAP: Record<string, ParsedRoute> = {
  "/cellular": { section: "/radio", sub: null },
  "/cellular/align": { section: "/aim", sub: null },
  "/cellular/profiles": { section: "/network", sub: "profiles" },
  "/cellular/bands": { section: "/radio", sub: "bands" },
  "/cellular/lock": { section: "/radio", sub: "lock" },
  "/cellular/scan": { section: "/radio", sub: "scan" },
  "/cellular/tuning": { section: "/radio", sub: "phy" },
  "/network/warp": { section: "/tunnels", sub: "warp" },
  "/network/tailscale": { section: "/tunnels", sub: "tailscale" },
  "/network/lan": { section: "/network", sub: "lan" },
  "/network/policy": { section: "/network", sub: "lan" },
  "/network/usage": { section: "/network", sub: "usage" },
  "/network/dataplane": { section: "/network", sub: "dataplane" },
  "/diagnostics": { section: "/", sub: "tray-at" },
  "/diagnostics/speedtest": { section: "/", sub: "tray-speedtest" },
  "/diagnostics/health": { section: "/appliance", sub: "linkwatch" },
  "/diagnostics/latency": { section: "/", sub: "tray-latency" },
  "/diagnostics/at": { section: "/", sub: "tray-at" },
  "/diagnostics/sms": { section: "/appliance", sub: "sms" },
  "/diagnostics/events": { section: "/", sub: "tray-events" },
  "/system": { section: "/appliance", sub: null },
  "/system/hardware": { section: "/appliance", sub: "os" },
  "/system/internals": { section: "/appliance", sub: "os" },
  "/system/logs": { section: "/", sub: "tray-logs" },
  "/system/alerts": { section: "/appliance", sub: "alerts" },
  "/system/ota": { section: "/appliance", sub: "ota" },
  "/system/backup": { section: "/appliance", sub: "backup" },
  "/system/security": { section: "/appliance", sub: "security" },
  "/system/prefs": { section: "/appliance", sub: "prefs" },
  "/admin": { section: "/appliance", sub: "admin" },
  "/admin/firewall": { section: "/network", sub: "firewall" },
  "/admin/dhcp": { section: "/network", sub: "dhcp" },
  "/admin/status": { section: "/network", sub: "routes" },
  "/admin/mwan3": { section: "/network", sub: "routes" },
  "/admin/tools": { section: "/", sub: "tray-diag" },
  "/admin/backup": { section: "/appliance", sub: "backup" },
  "/admin/system": { section: "/appliance", sub: "admin" },
  "/admin/access": { section: "/appliance", sub: "security" },
  "/admin/services": { section: "/appliance", sub: "admin" },
  "/admin/cron": { section: "/appliance", sub: "admin" },
  "/admin/processes": { section: "/appliance", sub: "admin" },
  "/admin/software": { section: "/appliance", sub: "ota" },
};

export function parseHash(hash = typeof window !== "undefined" ? window.location.hash : "#/"): ParsedRoute {
  const raw = hash.replace(/^#/, "") || "/";
  if (raw.startsWith("/login")) return { section: "/login", sub: null };
  const parts = raw.split("/").filter(Boolean);
  const full = `/${parts.slice(0, 2).join("/")}`;
  const head = `/${parts[0] ?? ""}`;
  if (LEGACY_MAP[full]) return LEGACY_MAP[full];
  if (LEGACY_MAP[head]) return LEGACY_MAP[head];
  const section = SECTIONS.includes(head as Section) ? (head as Section) : "/";
  const sub = section === "/" ? (parts[0] ? parts[0] : null) : (parts[1] ?? null);
  return { section, sub };
}

export function hrefFor(section: Section, sub?: string | null): string {
  if (section === "/") return "#/";
  return sub ? `#${section}/${sub}` : `#${section}`;
}

export function navigate(section: Section, sub?: string | null) {
  const next = hrefFor(section, sub);
  if (window.location.hash !== next) window.location.hash = next;
  useRouteStore.getState().sync();
}

interface RouteState extends ParsedRoute {
  sync: () => void;
}

export const useRouteStore = create<RouteState>((set) => ({
  ...parseHash(),
  sync: () => set(parseHash()),
}));

if (typeof window !== "undefined") {
  window.addEventListener("hashchange", () => useRouteStore.getState().sync());
}

export function useSubRoute<T extends string>(
  section: Section,
  allowed: readonly T[],
  fallback: T
): [T, (next: T) => void] {
  const routed = useRouteStore((s) => (s.section === section ? s.sub : undefined));
  const lastSub = useRef<string | null>(routed ?? null);
  useEffect(() => {
    if (routed !== undefined) lastSub.current = routed;
  }, [routed]);
  const current = routed === undefined ? lastSub.current : routed;
  const value = (current && (allowed as readonly string[]).includes(current) ? current : fallback) as T;
  const set = useCallback((next: T) => navigate(section, next), [section]);
  return [value, set];
}
