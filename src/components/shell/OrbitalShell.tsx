import React, { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Command, LogOut, Moon, RefreshCw, ShieldAlert, Sun } from "lucide-react";
import { BrandMark, Menu } from "@/components/ui";
import { exitSafeMode, getCellularCapabilities, logoutSession, refreshModem } from "@/lib/api";
import { NAV } from "@/lib/nav";
import { cn } from "@/lib/utils";
import { useAuthStore } from "@/stores/auth-store";
import { useGatewayStore } from "@/stores/gateway-store";
import { useObsStore } from "@/stores/obs-store";
import { useReconnectStore } from "@/stores/reconnect-store";
import { navigate, useRouteStore, type Section } from "@/stores/route-store";
import { useThemeStore } from "@/stores/theme-store";
import { useToastStore } from "@/stores/toast-store";
import { useWsStore } from "@/stores/ws-store";
import { CommandIntentPalette } from "./CommandIntentPalette";
import { CommitConfirmBanner } from "./CommitConfirmBanner";
import { ConsolePillTray, type TrayTab } from "./ConsolePillTray";
import { FailoverOverrideSheet } from "./FailoverOverrideSheet";
import { StatusPill } from "./OrbitalPrimitives";
import { TotpStepUpSheet } from "./TotpStepUpSheet";

export function OrbitalShell({ route, children }: { route: Section; children: React.ReactNode }) {
  const modem = useWsStore((s) => s.modem);
  const wsVersion = useWsStore((s) => s.version);
  const wsConnected = useWsStore((s) => s.status === "connected");
  const failover = useObsStore((s) => s.failover);
  const safeMode = useGatewayStore((s) => s.safeMode);
  const clearAuth = useAuthStore((s) => s.clearAuth);
  const disconnectWs = useWsStore((s) => s.disconnect);
  const themeMode = useThemeStore((s) => s.theme);
  const toggleTheme = useThemeStore((s) => s.toggleTheme);
  const pushToast = useToastStore((s) => s.push);
  const routeSub = useRouteStore((s) => s.sub);

  const [paletteOpen, setPaletteOpen] = useState(false);
  const [trayOpen, setTrayOpen] = useState(false);
  const [trayTab, setTrayTab] = useState<TrayTab>("at");

  const capsQ = useQuery({
    queryKey: ["cellular-capabilities"],
    queryFn: getCellularCapabilities,
    staleTime: 300_000,
    retry: false,
  });

  useEffect(() => {
    if (route !== "/" || !routeSub) return;
    if (routeSub === "tray-at") { setTrayTab("at"); setTrayOpen(true); }
    else if (routeSub === "tray-events") { setTrayTab("events"); setTrayOpen(true); }
    else if (routeSub === "tray-speedtest") { setTrayTab("speedtest"); setTrayOpen(true); }
    else if (routeSub === "tray-diag") { setTrayTab("diag"); setTrayOpen(true); }
  }, [route, routeSub]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const hostname = typeof window !== "undefined" ? window.location.hostname : "cellcore";
  const mfr = capsQ.data?.manufacturer || modem?.identity?.manufacturer || "";
  const rawModel = capsQ.data?.model || modem?.identity?.model || "Modem";
  const model = mfr && !rawModel.toLowerCase().includes(mfr.toLowerCase()) ? `${mfr} ${rawModel}` : rawModel;
  const appVer = capsQ.data?.version || wsVersion || (typeof __APP_VERSION__ !== "undefined" ? __APP_VERSION__ : "5.0.0");
  const verLabel = appVer.startsWith("v") ? appVer : `v${appVer}`;
  const rat = modem?.serving?.rat || (wsConnected ? "SEARCH" : "OFFLINE");
  const caCount = modem?.carriers?.length ?? 0;
  const failoverRole = failover?.active ? "ACTIVE" : "STANDBY";

  async function onSignOut() {
    try {
      await logoutSession();
    } catch {
      // clear local auth regardless
    } finally {
      disconnectWs();
      clearAuth();
      window.location.hash = "#/login";
    }
  }

  return (
    <div className="min-h-dvh bg-paper text-ink">
      <a href="#main-content" className="sr-only-focusable fixed left-3 top-3 z-[100] rounded-lg bg-accent px-3 py-1.5 text-xs font-semibold text-on-accent">
        Skip to content
      </a>

      {/* Floating Top Glass Omnibar (Glass island #1) */}
      <header className="og-top-mask sticky top-0 z-30 px-2 pt-[max(0.5rem,env(safe-area-inset-top))] pb-1 sm:px-4 sm:pt-[max(0.75rem,env(safe-area-inset-top))]">
        <div className="og-glass mx-auto flex max-w-[1600px] flex-col gap-2 rounded-2xl px-3 py-2 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex items-center justify-between gap-2">
            <a
              href="#/"
              onClick={(e) => {
                e.preventDefault();
                navigate("/");
              }}
              className="flex min-w-0 items-center gap-2 text-left"
            >
              <BrandMark className="h-5 w-5" />
              <span className="truncate text-xs font-semibold tracking-[-0.01em] text-ink">
                CellCore {verLabel}
                <span className="hidden text-muted sm:inline"> · {hostname} · {model}</span>
              </span>
            </a>

            <div className="flex items-center gap-1.5 lg:hidden">
              <StatusPill tone={wsConnected ? "accent" : "bad"} dot mono>
                {rat}{caCount > 1 ? ` ${caCount}CA` : ""}
              </StatusPill>
              <button
                type="button"
                onClick={() => setPaletteOpen(true)}
                aria-label="Open command palette"
                className="og-btn og-btn-ghost og-btn-sm !px-2"
              >
                <Command className="h-3.5 w-3.5" aria-hidden />
              </button>
              <button
                type="button"
                onClick={toggleTheme}
                aria-label="Toggle theme"
                className="og-btn og-btn-ghost og-btn-sm !px-2"
              >
                {themeMode === "light" ? <Moon className="h-3.5 w-3.5" aria-hidden /> : <Sun className="h-3.5 w-3.5" aria-hidden />}
              </button>
            </div>
          </div>

          {/* 6 Top-Level Studio Tabs */}
          <nav aria-label="Primary studio tabs" className="grid grid-cols-6 gap-1 sm:flex sm:items-center sm:gap-1">
            {NAV.map((tab) => {
              const active = route === tab.route;
              return (
                <a
                  key={tab.route}
                  href={tab.route === "/" ? "#/" : `#${tab.route}`}
                  aria-label={tab.label}
                  title={tab.label}
                  aria-current={active ? "page" : undefined}
                  onClick={(e) => {
                    e.preventDefault();
                    navigate(tab.route);
                  }}
                  className={cn(
                    "inline-flex h-8 min-w-0 items-center justify-center rounded-xl px-1 text-[11px] font-medium transition sm:shrink-0 sm:px-3 sm:text-xs",
                    active ? "bg-accent text-on-accent shadow-xs" : "text-ink-2 hover:bg-fill hover:text-ink"
                  )}
                >
                  <span className="truncate sm:hidden">{tab.shortLabel}</span>
                  <span className="hidden sm:inline">{tab.label}</span>
                </a>
              );
            })}
          </nav>

          {/* Desktop Right Status Pills & Actions */}
          <div className="hidden shrink-0 items-center gap-1.5 lg:flex">
            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              aria-label="Run intent or AT… ⌘K (Open command palette)"
              className="og-btn og-btn-sm gap-2 text-xs text-muted"
            >
              <span>Run intent or AT…</span>
              <kbd className="rounded border border-rule bg-fill px-1.5 py-0.5 font-mono text-[10px] text-ink-2">⌘K</kbd>
            </button>
            <StatusPill tone={wsConnected ? "accent" : "bad"} dot mono>
              {rat}{caCount > 1 ? ` · ${caCount}CA` : ""}
            </StatusPill>
            <StatusPill tone={failoverRole === "ACTIVE" ? "warn" : "good"} mono>
              {failoverRole}
            </StatusPill>
            <button
              type="button"
              onClick={toggleTheme}
              aria-label="Toggle Obsidian Dark and Ceramic Quartz Light theme"
              className="og-btn og-btn-ghost og-btn-sm !px-2"
            >
              {themeMode === "light" ? <Moon className="h-4 w-4" aria-hidden /> : <Sun className="h-4 w-4" aria-hidden />}
            </button>
            <Menu
              label="Session menu"
              trigger={<span className="text-xs font-semibold">Session</span>}
              className="og-btn og-btn-sm"
              items={[
                {
                  label: "Refresh Modem Telemetry",
                  icon: <RefreshCw className="h-3.5 w-3.5" aria-hidden />,
                  onSelect: () => {
                    void refreshModem()
                      .then(() => pushToast("Modem refresh triggered", "success"))
                      .catch((e) => pushToast("Refresh failed", "error", String(e)));
                  },
                },
                {
                  label: "Sign out",
                  icon: <LogOut className="h-3.5 w-3.5" aria-hidden />,
                  danger: true,
                  onSelect: () => void onSignOut(),
                },
              ]}
            />
          </div>
        </div>

        {/* Safe Mode Notice */}
        {safeMode?.active && (
          <div className="mx-auto mt-2 flex max-w-[1600px] items-center justify-between gap-2 rounded-xl border border-bad/40 bg-bad-soft px-4 py-2 text-xs text-bad-ink">
            <span className="flex items-center gap-2 font-medium">
              <ShieldAlert className="h-4 w-4 shrink-0" aria-hidden />
              Safe mode is active — automatic radio mutations are paused.
            </span>
            <button
              type="button"
              onClick={() =>
                void exitSafeMode()
                  .then((res) => {
                    useGatewayStore.getState().ingest({ safeMode: { ...safeMode, active: false }, ...res });
                    useReconnectStore.getState().begin({
                      title: "Exiting safe mode",
                      detail: "Re-enabling full daemon telemetry and radio control loops.",
                    });
                    pushToast("Exited safe mode", "success");
                  })
                  .catch((e) => pushToast("Could not exit safe mode", "error", String(e)))
              }
              className="og-btn og-btn-sm"
            >
              Exit Safe Mode
            </button>
          </div>
        )}

        {/* Single Unified Top CommitConfirmBanner (Glass island #2 when active) */}
        <CommitConfirmBanner />
      </header>

      {/* Main Studio Canvas with mobile clearance for bottom ConsolePillTray */}
      <main
        id="main-content"
        className={cn(
          "mx-auto max-w-[1600px] px-2 sm:px-4",
          route === "/aim" ? "pt-3 pb-20 sm:pt-4 sm:pb-24" : "pt-4 pb-32 sm:pb-24"
        )}
      >
        {children}
      </main>

      {/* Persistent 52px Collapsible ConsolePillTray (Glass island #3) */}
      <ConsolePillTray
        open={trayOpen}
        activeTab={trayTab}
        onToggle={() => setTrayOpen((v) => !v)}
        onSelectTab={(t) => setTrayTab(t)}
      />

      {/* Right-hand Command Intent Palette & Global TOTP Step-Up Sheet */}
      <CommandIntentPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        onOpenTray={(t) => {
          setTrayTab(t);
          setTrayOpen(true);
        }}
      />
      <TotpStepUpSheet />
      <FailoverOverrideSheet />
    </div>
  );
}
