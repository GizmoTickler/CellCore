import React, { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Command, LogOut, Moon, RefreshCw, ShieldAlert, Sun, SunMoon, User } from "lucide-react";
import { BrandMark, Menu } from "@/components/ui";
import { exitSafeMode, getCellularCapabilities, logoutSession, refreshModem } from "@/lib/api";
import { NAV } from "@/lib/nav";
import { useLinkVerdict } from "@/lib/use-link-verdict";
import { cn } from "@/lib/utils";
import { useAuthStore } from "@/stores/auth-store";
import { DOCK_ROUTES, useDockStore } from "@/stores/dock-store";
import { safeModeReason } from "@/lib/setup-state";
import { useGatewayStore } from "@/stores/gateway-store";
import { useObsStore } from "@/stores/obs-store";
import { useReconnectStore } from "@/stores/reconnect-store";
import { navigate, useRouteStore, type Section } from "@/stores/route-store";
import { useThemeStore } from "@/stores/theme-store";
import { useToastStore } from "@/stores/toast-store";
import { useWsStore } from "@/stores/ws-store";
import { CommandIntentPalette } from "./CommandIntentPalette";
import { CommitConfirmBanner } from "./CommitConfirmBanner";
import { ConsoleDock } from "./console/ConsoleDock";
import { FailoverOverrideSheet } from "./FailoverOverrideSheet";
import { StatusPill } from "./OrbitalPrimitives";
import { TotpStepUpSheet } from "./TotpStepUpSheet";

export function OrbitalShell({ route, children }: { route: Section; children: React.ReactNode }) {
  const servingRat = useWsStore((s) => s.modem?.serving?.rat ?? "");
  const caCount = useWsStore((s) => s.modem?.carriers?.length ?? 0);
  const modemMfr = useWsStore((s) => s.modem?.identity?.manufacturer ?? "");
  const modemModel = useWsStore((s) => s.modem?.identity?.model ?? "");
  const wsVersion = useWsStore((s) => s.version);
  const wsConnected = useWsStore((s) => s.status === "connected");
  const wsStale = useWsStore((s) => s.stale);
  const failover = useObsStore((s) => s.failover);
  const safeMode = useGatewayStore((s) => s.safeMode);
  const clearAuth = useAuthStore((s) => s.clearAuth);
  const disconnectWs = useWsStore((s) => s.disconnect);
  const themeMode = useThemeStore((s) => s.themeMode);
  const cycleThemeMode = useThemeStore((s) => s.cycleThemeMode);
  const pushToast = useToastStore((s) => s.push);
  const routeSub = useRouteStore((s) => s.sub);

  const [paletteOpen, setPaletteOpen] = useState(false);

  const capsQ = useQuery({
    queryKey: ["cellular-capabilities"],
    queryFn: getCellularCapabilities,
    staleTime: 300_000,
    retry: false,
  });

  useEffect(() => {
    const tool = route === "/" && routeSub ? DOCK_ROUTES[routeSub] : undefined;
    if (tool) useDockStore.getState().show(tool);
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
  const mfr = capsQ.data?.manufacturer || modemMfr || "";
  const rawModel = capsQ.data?.model || modemModel || "Modem";
  const model = mfr && !rawModel.toLowerCase().includes(mfr.toLowerCase()) ? `${mfr} ${rawModel}` : rawModel;
  const appVer = capsQ.data?.version || wsVersion || (typeof __APP_VERSION__ !== "undefined" ? __APP_VERSION__ : "5.0.0");
  const verLabel = appVer.startsWith("v") ? appVer : `v${appVer}`;
  const rat = !wsConnected ? "OFFLINE" : wsStale ? "STALE" : servingRat || "SEARCH";
  const failoverRole = failover == null ? "UNKNOWN" : failover.active ? "ACTIVE" : "STANDBY";
  const verdict = useLinkVerdict();
  const verdictPillTone = verdict.tone === "muted" ? "neutral" : verdict.tone;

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

  const sessionMenuHeader = (
    <div className="space-y-0.5">
      <div className="truncate font-semibold text-ink">CellCore {verLabel}</div>
      <div className="truncate font-mono text-[10px] text-muted">
        {hostname} · {model}
      </div>
    </div>
  );

  const ThemeIcon = themeMode === "light" ? Sun : themeMode === "dark" ? Moon : SunMoon;
  const themeLabel = `Theme: ${themeMode === "auto" ? "same as this device" : themeMode}. Press to change`;
  const sessionMenuItems = [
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
  ];

  return (
    <div className="min-h-dvh bg-paper text-ink">
      <a href="#main-content" className="sr-only-focusable fixed left-3 top-3 z-[100] rounded-lg bg-accent px-3 py-1.5 text-xs font-semibold text-on-accent">
        Skip to content
      </a>

      {/* Floating Top Glass Omnibar (Glass island #1) */}
      <header className="og-top-mask pointer-events-none sticky top-0 z-30 px-2 pt-[max(0.5rem,env(safe-area-inset-top))] pb-1 sm:px-4 sm:pt-[max(0.75rem,env(safe-area-inset-top))]">
        <div className="og-glass pointer-events-auto mx-auto flex max-w-[1600px] flex-wrap items-center justify-between gap-x-2 gap-y-1.5 rounded-2xl px-3 py-1.5 sm:gap-y-2 sm:py-2 xl:flex-nowrap">
          <div className="order-1 flex w-full min-w-0 items-center justify-between gap-2 lg:w-auto lg:shrink">
            <a
              href="#/"
              title={`CellCore ${verLabel} · ${hostname} · ${model}`}
              onClick={(e) => {
                e.preventDefault();
                navigate("/");
              }}
              className="flex min-w-0 items-center gap-2 text-left"
            >
              <BrandMark className="h-5 w-5 shrink-0" />
              <span className="flex min-w-0 items-center text-xs font-semibold tracking-[-0.01em] text-ink">
                <span className="truncate whitespace-nowrap lg:shrink-0">CellCore {verLabel}</span>
                <span className="ml-1 hidden min-w-0 truncate text-muted 2xl:inline">· {hostname} · {model}</span>
              </span>
            </a>

            <div className="flex shrink-0 items-center gap-1 lg:hidden">
              <StatusPill
                tone={verdictPillTone}
                dot
                mono
                data-testid="mobile-header-verdict-pill"
                data-verdict-state={verdict.state}
                title={`${verdict.headline} — ${verdict.detail}`}
                className="max-w-[104px] truncate !px-2 !py-0.5 text-[10px]"
              >
                {verdict.live ? `${rat}${caCount > 1 ? ` ${caCount}CA` : ""}` : verdict.dockLabel}
              </StatusPill>
              <button
                type="button"
                onClick={() => setPaletteOpen(true)}
                aria-label="Open command palette"
                className="og-btn og-btn-ghost og-btn-sm !min-h-9 !min-w-9 !px-0"
              >
                <Command className="h-3.5 w-3.5" aria-hidden />
              </button>
              <button
                type="button"
                onClick={cycleThemeMode}
                aria-label={themeLabel}
                title={themeLabel}
                className="og-btn og-btn-ghost og-btn-sm !min-h-9 !min-w-9 !px-0"
              >
                <ThemeIcon className="h-3.5 w-3.5" aria-hidden />
              </button>
              <Menu
                label="Session menu"
                header={sessionMenuHeader}
                trigger={<User className="h-3.5 w-3.5" aria-hidden />}
                className="og-btn og-btn-ghost og-btn-sm !min-h-9 !min-w-9 !px-0"
                items={sessionMenuItems}
              />
            </div>
          </div>

          {/* 6 Top-Level Studio Tabs */}
          <nav
            aria-label="Primary studio tabs"
            className="order-3 grid w-full grid-cols-6 gap-1 md:flex md:items-center md:gap-1 xl:order-2 xl:w-auto xl:shrink-0"
          >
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
                    "inline-flex h-8 min-w-0 items-center justify-center whitespace-nowrap rounded-xl px-1 text-[11px] font-medium transition md:shrink-0 md:px-2.5 md:text-xs xl:px-3",
                    active ? "bg-accent text-on-accent shadow-xs" : "text-ink-2 hover:bg-fill hover:text-ink"
                  )}
                >
                  <span className="truncate md:hidden">{tab.shortLabel}</span>
                  <span className="hidden md:inline">{tab.label}</span>
                </a>
              );
            })}
          </nav>

          {/* Desktop Right Status Pills & Actions */}
          <div className="order-2 hidden shrink-0 items-center gap-1.5 lg:flex xl:order-3">
            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              title="Search pages and commands (⌘K)"
              className="og-btn og-btn-sm gap-1.5 text-xs text-muted xl:gap-2"
            >
              <Command className="h-3.5 w-3.5 xl:hidden" aria-hidden />
              <span className="hidden xl:inline 2xl:hidden">Search…</span>
              <span className="hidden 2xl:inline">Search commands…</span>
              <span className="sr-only"> Open command palette</span>
              <kbd className="rounded border border-rule bg-fill px-1.5 py-0.5 font-mono text-[10px] text-ink-2">⌘K</kbd>
            </button>
            <StatusPill
              tone={verdictPillTone}
              dot
              mono
              data-testid="header-verdict-pill"
              data-verdict-state={verdict.state}
              title={`${verdict.headline} — ${verdict.detail}`}
            >
              {verdict.dockLabel} · {rat}{caCount > 1 ? ` · ${caCount}CA` : ""}
            </StatusPill>
            <StatusPill tone={failoverRole === "ACTIVE" ? "warn" : "good"} mono>
              {failoverRole}
            </StatusPill>
            <button
              type="button"
              onClick={cycleThemeMode}
              aria-label={themeLabel}
              title={themeLabel}
              className="og-btn og-btn-ghost og-btn-sm !px-2"
            >
              <ThemeIcon className="h-4 w-4" aria-hidden />
            </button>
            <Menu
              label="Session menu"
              header={sessionMenuHeader}
              trigger={<span className="text-xs font-semibold">Session</span>}
              className="og-btn og-btn-sm"
              items={sessionMenuItems}
            />
          </div>
        </div>

        {/* Safe Mode Notice */}
        {safeMode?.active && (
          <div className="pointer-events-auto mx-auto mt-2 flex max-w-[1600px] items-center justify-between gap-2 rounded-xl border border-bad/40 bg-bad-soft px-4 py-2 text-xs text-bad-ink">
            <span className="flex items-center gap-2 font-medium">
              <ShieldAlert className="h-4 w-4 shrink-0" aria-hidden />
              Safe mode. {safeModeReason(safeMode)}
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
        <div className="contents [&>*]:pointer-events-auto">
          <CommitConfirmBanner />
        </div>
      </header>

      {/* Main Studio Canvas ; its bottom padding follows the console dock */}
      <main
        id="main-content"
        className={cn("og-main mx-auto max-w-[1600px] px-2 sm:px-4", route === "/aim" ? "og-main-tight pt-3 sm:pt-4" : "pt-4")}
      >
        {children}
      </main>

      {/* Bottom console dock (Glass island #3) */}
      <ConsoleDock />

      {/* Right-hand Command Intent Palette & Global TOTP Step-Up Sheet */}
      <CommandIntentPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
      />
      <TotpStepUpSheet />
      <FailoverOverrideSheet />
    </div>
  );
}
