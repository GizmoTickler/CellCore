import React, { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, Compass, Copy, FileDown, Gauge, Loader2, Lock, LogOut, Menu, Moon, Palette, Power, RefreshCw, Search, ShieldAlert, Sparkles, Sun, Terminal, X } from "lucide-react";
import { apiFetch, confirmFirmwareAbSlot, getFirmwareAbStatus } from "../lib/api";
import { disruptiveFetch, isCancelled } from "../lib/disruptive";
import { playHudNav } from "../lib/hud-fx";
import { importWithReload, isVersionSkew } from "../lib/chunk-reload.ts";
import { ratLabel } from "../lib/link-verdict.ts";
import { useLinkVerdict } from "../lib/use-link-verdict";
import { useUiStore } from "../stores/ui-store";
import { setupDismissed, setupDone } from "../lib/setup-state.ts";
import { useReconnectStore } from "../stores/reconnect-store";
import { useSpringPill } from "../lib/motion";
import { NAV, sectionFor, subFor } from "../lib/nav";
import { cn, copyToClipboard, formatBitrate, formatBytes, formatDuration } from "../lib/utils";
import { useAuthStore } from "../stores/auth-store";
import { hrefFor, useRouteStore, type Section } from "../stores/route-store";
import { LAYOUTS, resolveLayout, SKINS, skinMeta, useThemeStore, type MotionQuality } from "../stores/theme-store";
import { useToastStore } from "../stores/toast-store";
import { useWsStore } from "../stores/ws-store";
import type { AppRoute, FirmwareAbStatus, OverviewPulse } from "../types/cellcore";
import type { PaletteAction } from "./CommandPalette";
import { NavIcon } from "./NavIcon";
import { APP_VERSION, BrandLogo, BrandMark, Button, Kbd, LiveDot, Modal, SignalBars } from "./ui";

const CommandPalette = lazy(importWithReload(() => import("./CommandPalette").then((m) => ({ default: m.CommandPalette }))));
const AppearanceDialog = lazy(importWithReload(() => import("./AppearanceDialog")));
const SetupWizard = lazy(importWithReload(() => import("./SetupWizard")));
const SetupPrompt = lazy(importWithReload(() => import("./SetupWizard").then((m) => ({ default: m.SetupPrompt }))));
import { FailoverBadge, FailoverConfirmHost, FailoverWarning, useFailoverActive } from "./obs";
import { useObsStore } from "../stores/obs-store";

export type NavRoute = AppRoute;

/* ───────────────────────── Live link bits ───────────────────────── */

/** Everything the chrome shows about the link, from the one shared verdict. */
function useLink() {
  const verdict = useLinkVerdict();
  const operator = useWsStore((s) => s.modem?.operator || null);
  const serving = useWsStore((s) => s.modem?.serving ?? null);
  const carrierCount = useWsStore((s) => s.modem?.carriers?.length ?? 0);
  // No traffic sample yet means "unknown", not zero.
  const measured = useWsStore((s) => s.traffic.history.length > 0);
  const rxBps = useWsStore((s) => (measured ? s.traffic.rxBps : null));
  const txBps = useWsStore((s) => (measured ? s.traffic.txBps : null));
  const attached = verdict.path.value !== "No cell";
  // "5G SA · n41 · 3 carriers"; nothing is filled in for a field the modem did not report.
  const path = attached
    ? [ratLabel(serving?.rat), serving?.band, carrierCount > 1 ? `${carrierCount} carriers` : null].filter(Boolean).join(" · ")
    : null;
  return { verdict, operator, serving, rxBps, txBps, path };
}

/** Full capsule for the sidebar. */
function LinkCapsule() {
  const { verdict, operator, serving, rxBps, txBps, path } = useLink();
  return (
    <div className="rounded-2xl border border-line bg-surface p-3.5 qm-tabular">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0">
          <LiveDot tone={verdict.tone} />
          <span className="text-[13px] font-bold text-ink truncate" role="status">
            {verdict.headline}
          </span>
        </div>
        <SignalBars rsrp={serving?.rsrp} sinr={serving?.sinr} />
      </div>
      <div className="mt-1 text-[11.5px] text-muted truncate">{[operator, path].filter(Boolean).join(" · ") || verdict.session.value}</div>
      <FailoverBadge compact className="mt-2" />
      <div className="mt-3 grid grid-cols-2 gap-2">
        <div className="rounded-xl bg-jade-soft px-2.5 py-1.5">
          <div className="text-[10px] font-bold uppercase tracking-wider text-jade-ink">Down</div>
          <div className="text-[13px] font-bold text-jade-ink">{formatBitrate(rxBps)}</div>
        </div>
        <div className="rounded-xl bg-berry-soft px-2.5 py-1.5">
          <div className="text-[10px] font-bold uppercase tracking-wider text-berry-ink">Up</div>
          <div className="text-[13px] font-bold text-berry-ink">{formatBitrate(txBps)}</div>
        </div>
      </div>
    </div>
  );
}

/** Pill for top bars and phones. */
function LinkPill({ className }: { className?: string }) {
  const { verdict, serving, rxBps, txBps } = useLink();
  const failover = useFailoverActive();
  const problem = verdict.state !== "online";
  return (
    <a
      href="#/"
      title={failover ? "Carrying failover traffic" : verdict.headline}
      aria-label={`Link status: ${verdict.headline}. Open Status.`}
      className={cn("qm-touch flex items-center gap-2 whitespace-nowrap rounded-full border border-line bg-surface px-3 py-1.5 text-[12px] font-semibold text-ink qm-tabular", failover && "border-saffron/60", className)}
    >
      {failover && <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-saffron-ink" aria-hidden />}
      <LiveDot tone={verdict.tone} className="hidden sm:inline-block" />
      {/* Phones: the failover shield takes the signal bars' place to keep the header on one line. */}
      <SignalBars rsrp={serving?.rsrp} sinr={serving?.sinr} className={failover ? "hidden sm:inline-flex" : undefined} />
      {problem ? (
        <span className={verdict.tone === "crimson" ? "text-crimson-ink" : "text-saffron-ink"}>{verdict.headline}</span>
      ) : (
        <>
          {serving?.band && <span className="hidden min-[400px]:inline">{serving.band}</span>}
          <span className="text-jade-ink">↓{formatBitrate(rxBps)}</span>
          <span className="hidden xl:inline text-berry-ink">↑{formatBitrate(txBps)}</span>
        </>
      )}
    </a>
  );
}

/** The clock ticks once a second; as its own leaf it re-renders nothing else. */
function Clock() {
  const [now, setNow] = useState(() => new Date());
  useEffect(() => {
    const t = window.setInterval(() => setNow(new Date()), 1000);
    return () => window.clearInterval(t);
  }, []);
  return <span className="text-muted">{now.toLocaleTimeString([], { hour12: false })}</span>;
}

/** Status line for the dock layout: a terminal-style readout across the top. */
function StatusLine({ onSearch }: { onSearch: () => void }) {
  const { verdict, operator, serving, rxBps, txBps, path } = useLink();
  const failover = useFailoverActive();
  const cells = [
    verdict.headline,
    operator,
    path,
    serving?.rsrp != null ? `RSRP ${serving.rsrp}` : null,
    serving?.sinr != null ? `SINR ${serving.sinr}` : null,
  ].filter(Boolean);
  return (
    <div className="qm-chrome sticky top-0 z-20 hidden lg:flex items-center gap-4 border-b border-line px-8 h-10 text-[12px] font-mono qm-tabular">
      <LiveDot tone={verdict.tone} />
      <div className="flex items-center gap-3 text-ink-2 min-w-0 truncate">
        {cells.map((c, i) => (
          <React.Fragment key={i}>
            {i > 0 && <span className="text-line-strong">/</span>}
            <span className={i === 0 ? "font-bold text-ink" : undefined}>{c}</span>
          </React.Fragment>
        ))}
      </div>
      <div className="ml-auto flex items-center gap-4">
        {failover && <span className="font-bold text-saffron-ink">FAILOVER</span>}
        <span className="text-jade-ink">↓ {formatBitrate(rxBps)}</span>
        <span className="text-berry-ink">↑ {formatBitrate(txBps)}</span>
        <button type="button" onClick={onSearch} className="flex items-center gap-1.5 text-muted hover:text-ink cursor-pointer" aria-label="Search and commands">
          <Search className="h-3.5 w-3.5" /> <Kbd>⌘K</Kbd>
        </button>
        <Clock />
      </div>
    </div>
  );
}

/* ───────────────────────── Appearance ───────────────────────── */

function Swatch({ bg, className }: { bg: string; className?: string }) {
  return <span className={cn("block rounded-lg ring-1 ring-black/10", className)} style={{ background: bg }} />;
}

function AppearanceButton({ onClick, compact = false }: { onClick: () => void; compact?: boolean }) {
  const skin = useThemeStore((s) => s.skin);
  const meta = skinMeta(skin);
  if (compact) {
    return (
      <Button variant="ghost" size="sm" className="px-2" onClick={onClick} aria-label="Appearance" title={`Appearance: ${meta.label}`}>
        <Swatch bg={meta.swatch} className="h-4 w-4 rounded-md" />
      </Button>
    );
  }
  return (
    <button
      type="button"
      onClick={onClick}
      className="flex w-full items-center gap-2.5 rounded-xl border border-line bg-surface/60 px-2.5 py-2 text-left hover:border-line-strong transition cursor-pointer"
    >
      <Swatch bg={meta.swatch} className="h-7 w-7" />
      <span className="min-w-0 flex-1">
        <span className="block text-[12.5px] font-bold text-ink truncate">{meta.label}</span>
        <span className="block text-[11px] text-muted">Appearance</span>
      </span>
      <Palette className="h-4 w-4 text-muted" />
    </button>
  );
}

const MOTION_HINT: Record<MotionQuality, string> = {
  full: "All animation, including ambient loops",
  balanced: "Transitions only, no ambient loops",
  reduced: "No animation",
};

/* ───────────────────────── Global Actionable Status Banners ───────────────────────── */

const GlobalStatusBanners = React.memo(function GlobalStatusBanners() {
  const qc = useQueryClient();
  const toast = useToastStore((s) => s.push);
  const failover = useObsStore((s) => s.failover);
  const rxBps = useWsStore((s) => s.traffic.rxBps);
  const txBps = useWsStore((s) => s.traffic.txBps);
  const modemBypassed = useWsStore((s) =>
    Boolean((s.modem as (typeof s.modem & { cellLockBypassed?: boolean }) | null)?.cellLockBypassed)
  );
  const daemonVersion = useWsStore((s) => s.version);
  const versionSkew = isVersionSkew(APP_VERSION, daemonVersion);
  const [confirmingSlot, setConfirmingSlot] = useState(false);
  const [nowSec, setNowSec] = useState(() => Math.floor(Date.now() / 1000));

  const abQuery = useQuery<FirmwareAbStatus>({
    queryKey: ["firmware-ab"],
    queryFn: getFirmwareAbStatus,
    staleTime: 60_000,
    refetchInterval: 60_000,
    retry: false,
  });

  const pulseQuery = useQuery<OverviewPulse>({
    queryKey: ["overview-pulse"],
    queryFn: () => apiFetch<OverviewPulse>("/api/v1/overview/pulse"),
    staleTime: 25_000,
    refetchInterval: 30_000,
    retry: false,
  });

  const failoverActive = Boolean(failover?.active);
  useEffect(() => {
    if (!failoverActive) return;
    setNowSec(Math.floor(Date.now() / 1000));
    const t = window.setInterval(() => setNowSec(Math.floor(Date.now() / 1000)), 5_000);
    return () => window.clearInterval(t);
  }, [failoverActive]);

  const trialBootActive = abQuery.data?.trialBootActive === true;
  const activeSlotLabel = abQuery.data?.activeSlot
    ? abQuery.data.activeSlot.replace(/^_/, "").toUpperCase()
    : "active";
  const cellLockBypassed = modemBypassed || Boolean(pulseQuery.data?.cellLock?.bypassed);
  const bypassReason = pulseQuery.data?.cellLock?.bypassReason?.trim() || "";

  async function handleConfirmSlot() {
    if (confirmingSlot) return;
    setConfirmingSlot(true);
    try {
      await confirmFirmwareAbSlot();
      await qc.invalidateQueries({ queryKey: ["firmware-ab"] });
      toast("Active firmware slot confirmed", "success", `Slot ${activeSlotLabel} marked permanently bootable.`);
    } catch (e) {
      toast("Could not confirm slot", "error", e instanceof Error ? e.message : undefined);
    } finally {
      setConfirmingSlot(false);
    }
  }

  if (!trialBootActive && !failoverActive && !cellLockBypassed && !versionSkew) {
    return null;
  }

  const liveBps = rxBps + txBps > 0 ? rxBps + txBps : (failover?.avgBps ?? 0);
  const epBytes = failover?.episode?.bytes ?? null;
  const epDuration =
    failover?.episode?.startedAt != null
      ? formatDuration(Math.max(0, nowSec - failover.episode.startedAt))
      : null;

  return (
    <div
      role="region"
      aria-label="Critical gateway status"
      className="border-b border-line bg-paper"
    >
      <div className="divide-y divide-line/60">
        {versionSkew && (
          <div role="status" className="flex flex-wrap items-center justify-between gap-2.5 bg-ember-soft px-4 py-2 text-[12.5px] text-ember-ink sm:px-6 lg:px-10">
            <span className="font-semibold">
              The gateway is running CellCore {daemonVersion}; this tab still has {APP_VERSION}. Reload to use the matching console.
            </span>
            <Button variant="secondary" size="sm" onClick={() => window.location.reload()}>
              <RefreshCw className="h-3.5 w-3.5" /> Reload
            </Button>
          </div>
        )}
        {trialBootActive && (
          <div
            role="status"
            className="qm-scan-alert flex flex-wrap items-center justify-between gap-2.5 bg-saffron-soft/85 px-4 py-2 text-[12.5px] text-saffron-ink sm:px-6 lg:px-10"
          >
            <div className="flex items-center gap-2 min-w-0">
              <AlertTriangle className="h-4 w-4 shrink-0" />
              <span className="font-semibold">
                Trial boot on firmware slot {activeSlotLabel}. Confirm it once the link is stable, or the modem returns to the previous slot at the next restart.
              </span>
            </div>
            <div className="flex flex-wrap items-center gap-1.5 shrink-0">
              <Button
                variant="secondary"
                size="sm"
                className="h-7 px-2.5 text-[11.5px]"
                onClick={() => void handleConfirmSlot()}
                disabled={confirmingSlot}
              >
                {confirmingSlot ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <CheckCircle2 className="h-3.5 w-3.5" />
                )}
                {confirmingSlot ? "Confirming…" : "Keep this slot"}
              </Button>
              <a
                href={hrefFor("/system", "ota")}
                className="inline-flex h-7 items-center rounded-full border border-saffron/40 bg-surface/80 px-2.5 text-[11.5px] font-semibold text-saffron-ink hover:bg-surface transition"
              >
                Open Updates
              </a>
            </div>
          </div>
        )}

        {failoverActive && (
          <div
            role="status"
            className="qm-scan-alert flex flex-wrap items-center justify-between gap-2 bg-saffron-soft/65 px-4 py-1.5 text-[12px] text-saffron-ink sm:px-6 lg:px-10 qm-tabular"
          >
            <div className="flex items-center gap-2 min-w-0">
              <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
              <span className="font-bold">Carrying failover traffic</span>
              <span>· {formatBitrate(liveBps)}</span>
              {epBytes != null && (
                <span>
                  · {formatBytes(epBytes, 1)}
                  {epDuration ? ` (${epDuration})` : ""}
                </span>
              )}
            </div>
            <a
              href={hrefFor("/diagnostics", "events")}
              className="shrink-0 text-[11.5px] font-bold underline decoration-saffron/50 underline-offset-2 hover:decoration-current"
            >
              View events →
            </a>
          </div>
        )}

        {cellLockBypassed && (
          <div
            role="alert"
            style={{ "--qm-alert-color": "var(--qm-crimson)" } as React.CSSProperties}
            className="qm-scan-alert flex flex-wrap items-center justify-between gap-2 bg-crimson-soft/80 px-4 py-1.5 text-[12px] text-crimson-ink sm:px-6 lg:px-10"
          >
            <div className="flex items-center gap-2 min-w-0">
              <Lock className="h-3.5 w-3.5 shrink-0" />
              <span className="font-semibold">
                Cell lock released automatically
                {bypassReason ? `: ${bypassReason}` : " because the locked cell stopped working. The modem is choosing cells on its own."}
              </span>
            </div>
            <a
              href={hrefFor("/cellular", "lock")}
              className="inline-flex h-7 shrink-0 items-center rounded-full border border-crimson/40 bg-surface/80 px-2.5 text-[11.5px] font-semibold text-crimson-ink hover:bg-surface transition"
            >
              Open Cell Lock
            </a>
          </div>
        )}
      </div>
    </div>
  );
});

/* ───────────────────────── Live WS Alerts Strip ───────────────────────── */

function AlertsStrip() {
  const alerts = useWsStore((s) => s.alerts);
  const dismissAlert = useWsStore((s) => s.dismissAlert);
  const clearAlerts = useWsStore((s) => s.clearAlerts);

  if (alerts.length === 0) return null;

  return (
    <div className="space-y-2" role="region" aria-label="Live gateway alerts">
      {alerts.slice(0, 3).map((a, idx) => {
        const isCritical = a.type === "cell-lock-alert" || /bypass|fail|down|error|critical|ssr/i.test(a.message);
        return (
          <div
            key={`${a.type}-${a.timestamp}-${idx}`}
            role="alert"
            className={cn(
              "flex items-start gap-2.5 rounded-2xl border px-3.5 py-2.5 text-[12.5px] leading-snug qm-rise",
              isCritical
                ? "border-crimson/45 bg-crimson-soft text-crimson-ink"
                : "border-saffron/45 bg-saffron-soft text-saffron-ink"
            )}
          >
            {isCritical ? (
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
            ) : (
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
            )}
            <div className="min-w-0 flex-1">
              <span className="font-bold uppercase tracking-wide text-[10.5px] mr-2 opacity-85">
                {a.type.replace(/-/g, " ")}
              </span>
              <span className="font-medium break-words">{a.message}</span>
              {a.timestamp && (
                <span className="ml-2 text-[11px] opacity-75 qm-tabular">{a.timestamp}</span>
              )}
            </div>
            <div className="flex items-center gap-1 shrink-0">
              {idx === 0 && alerts.length > 1 && (
                <button
                  type="button"
                  onClick={clearAlerts}
                  className="qm-touch inline-flex items-center rounded-full px-2 py-0.5 text-[11px] font-semibold hover:bg-ink/10 cursor-pointer"
                >
                  Clear all ({alerts.length})
                </button>
              )}
              <button
                type="button"
                onClick={() => dismissAlert(idx)}
                aria-label="Dismiss alert"
                className="qm-touch inline-flex items-center justify-center rounded-full p-1 hover:bg-ink/10 cursor-pointer"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        );
      })}
    </div>
  );
}

/** Loads the setup reminder (and with it the guide's chunk) only for a browser that still needs it. */
function SetupPromptGate() {
  // Only once the gateway has answered: a guide offered over a console that cannot reach the
  // gateway is noise.
  const hydrated = useWsStore((s) => s.hydrated && s.status === "connected");
  const required = useWsStore((s) => Boolean((s.settings as { setupRequired?: boolean } | null)?.setupRequired));
  const [pending] = useState(() => !setupDone() && !setupDismissed());
  if (!hydrated) return null;
  return pending || (required && !setupDone()) ? <SetupPrompt /> : null;
}

/* ───────────────────────── Shell ───────────────────────── */

export function AppShell({ route, children }: { route: NavRoute; onNavigate?: (r: NavRoute) => void; children: React.ReactNode }) {
  const [rebootModal, setRebootModal] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const appearanceOpen = useUiStore((s) => s.appearanceOpen);
  const openAppearance = useUiStore((s) => s.openAppearance);
  const closeAppearance = useUiStore((s) => s.closeAppearance);
  const setupOpen = useUiStore((s) => s.setupOpen);
  const openSetup = useUiStore((s) => s.openSetup);
  const closeSetup = useUiStore((s) => s.closeSetup);
  const setAppearanceOpen = (open: boolean) => (open ? openAppearance() : closeAppearance());
  const [moreOpen, setMoreOpen] = useState(false);
  const [paletteLoaded, setPaletteLoaded] = useState(false);
  const [rebooting, setRebooting] = useState(false);
  const topNavRef = useRef<HTMLElement>(null);
  const mobileNavRef = useRef<HTMLDivElement>(null);

  const theme = useThemeStore((s) => s.theme);
  const toggleTheme = useThemeStore((s) => s.toggleTheme);
  const skin = useThemeStore((s) => s.skin);
  const setSkin = useThemeStore((s) => s.setSkin);
  const layoutPref = useThemeStore((s) => s.layoutPref);
  const setLayoutPref = useThemeStore((s) => s.setLayoutPref);
  const motionQuality = useThemeStore((s) => s.motionQuality);
  const setMotionQuality = useThemeStore((s) => s.setMotionQuality);
  const layout = resolveLayout(skin, layoutPref);
  const darkOnly = Boolean(skinMeta(skin).darkOnly);
  const topPill = useSpringPill(topNavRef, '[aria-current="page"]', [route, layout, skin]);
  const mobilePill = useSpringPill(mobileNavRef, '[data-mobile-pill="true"]', [route, layout]);
  const clearAuth = useAuthStore((s) => s.clearAuth);
  const sub = useRouteStore((s) => s.sub);
  const toast = useToastStore((s) => s.push);

  const publicIp = useWsStore((s) => s.modem?.publicIp ?? null);
  const modelName = useWsStore((s) => s.modem?.identity?.model || undefined);
  const hydrateBootstrap = useWsStore((s) => s.hydrateBootstrap);

  useEffect(() => {
    if (paletteOpen) setPaletteLoaded(true);
  }, [paletteOpen]);

  // Each view has its own document title, and keyboard / screen-reader focus moves to the new
  // view's heading after a navigation (not on first load, where it would steal focus).
  const firstRoute = useRef(true);
  useEffect(() => {
    const sec = sectionFor(route as Section);
    const view = sec.subs.length ? subFor(route as Section, sub) : null;
    document.title = `${view ? `${view.label} · ` : ""}${sec.label} · CellCore`;
    setMoreOpen(false);
    if (firstRoute.current) {
      firstRoute.current = false;
      return;
    }
    const id = window.requestAnimationFrame(() => {
      document.querySelector<HTMLElement>("[data-route-heading]")?.focus({ preventScroll: true });
    });
    return () => window.cancelAnimationFrame(id);
  }, [route, sub]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      const typing = target && (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.isContentEditable);
      if ((e.key === "k" || e.key === "K") && (e.metaKey || e.ctrlKey)) {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      } else if (e.key === "/" && !typing) {
        e.preventDefault();
        setPaletteOpen(true);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const onLogout = useCallback(async () => {
    try {
      await apiFetch("/api/v1/auth/logout", { method: "POST", body: "{}" });
    } catch {
      // always clear client state
    } finally {
      clearAuth();
    }
  }, [clearAuth]);

  async function handleReboot() {
    setRebooting(true);
    try {
      await disruptiveFetch("reboot", "/api/v1/system/reboot", { method: "POST", body: JSON.stringify({ confirm: true }) }, { confirmed: true });
      useReconnectStore.getState().begin({
        title: "Restarting the gateway",
        detail: "The cellular link and this console go down for about a minute while the gateway restarts.",
      });
    } catch (err) {
      if (!isCancelled(err)) toast("Reboot failed", "error", err instanceof Error ? err.message : undefined);
    } finally {
      setRebooting(false);
      setRebootModal(false);
    }
  }

  const actions = useMemo<PaletteAction[]>(
    () => [
      {
        id: "speedtest",
        label: "Run a speedtest",
        hint: "Native Cloudflare throughput + loaded latency grade",
        keywords: "speed test bandwidth cloudflare bufferbloat",
        icon: <Gauge className="h-4 w-4" />,
        run: () => {
          window.location.hash = hrefFor("/diagnostics", "speedtest");
          disruptiveFetch("speedtest", "/api/v1/speedtest/start", { method: "POST", body: "{}" })
            .then(() => toast("Speedtest started", "success"))
            .catch((e) => {
              if (!isCancelled(e)) toast("Speedtest failed to start", "error", e instanceof Error ? e.message : undefined);
            });
        },
      },
      {
        id: "refresh",
        label: "Refresh radio telemetry",
        hint: "Re-poll serving cell, carriers and MIMO",
        keywords: "reload rf signal",
        icon: <RefreshCw className="h-4 w-4" />,
        run: () => {
          apiFetch("/api/v1/modem/refresh", { method: "POST", body: "{}" })
            .then(() => hydrateBootstrap())
            .then(() => toast("Telemetry refreshed", "success"))
            .catch(() => toast("Refresh failed", "error"));
        },
      },
      {
        id: "at",
        label: "Open AT console",
        hint: "Send a raw AT command",
        keywords: "terminal",
        icon: <Terminal className="h-4 w-4" />,
        run: () => (window.location.hash = hrefFor("/diagnostics", "at")),
      },
      {
        id: "diagnostic-snapshot",
        label: "Download diagnostic snapshot",
        hint: "Redacted JSON bundle (zero IMEI, ICCID, or tokens)",
        keywords: "diagnostics snapshot export bundle debug json support redacted",
        icon: <FileDown className="h-4 w-4" />,
        run: () => {
          toast("Capturing diagnostic snapshot…", "info");
          apiFetch<unknown>("/api/v1/diagnostics/snapshot")
            .then((data) => {
              const now = new Date();
              const pad = (n: number) => String(n).padStart(2, "0");
              const filename = `cellcore-diag-${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}-${pad(now.getHours())}${pad(now.getMinutes())}.json`;
              const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
              const url = URL.createObjectURL(blob);
              const a = document.createElement("a");
              a.href = url;
              a.download = filename;
              document.body.appendChild(a);
              a.click();
              document.body.removeChild(a);
              URL.revokeObjectURL(url);
              toast("Diagnostic snapshot downloaded", "success", `${filename} · Redacted (zero IMEI, ICCID, or tokens)`);
            })
            .catch((e) => {
              toast("Diagnostic snapshot failed", "error", e instanceof Error ? e.message : "Could not capture snapshot");
            });
        },
      },
      {
        id: "copy-ip",
        label: "Copy public IP",
        hint: publicIp ?? "Not known yet",
        keywords: "address wan",
        icon: <Copy className="h-4 w-4" />,
        run: () => {
          if (publicIp) void copyToClipboard(publicIp).then(() => toast("Public IP copied", "success", publicIp));
        },
      },
      {
        id: "appearance",
        label: "Appearance…",
        hint: "Theme, light/dark and layout",
        keywords: "theme skin layout look style",
        icon: <Palette className="h-4 w-4" />,
        run: () => setAppearanceOpen(true),
      },
      ...SKINS.map((sk) => ({
        id: `skin-${sk.id}`,
        label: `Theme: ${sk.label}${sk.id === skin ? " (current)" : ""}`,
        hint: sk.hint,
        keywords: "theme skin style look palette design",
        icon: <Palette className="h-4 w-4" />,
        run: () => setSkin(sk.id),
      })),
      ...LAYOUTS.map((l) => ({
        id: `layout-${l.id}`,
        label: `Layout: ${l.label}${l.id === layoutPref ? " (current)" : ""}`,
        hint: l.hint,
        keywords: "layout navigation sidebar topbar dock",
        icon: <Palette className="h-4 w-4" />,
        run: () => setLayoutPref(l.id),
      })),
      ...(!darkOnly
        ? [
            {
              id: "theme",
              label: theme === "dark" ? "Switch to light mode" : "Switch to dark mode",
              keywords: "theme dark light mode",
              icon: theme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />,
              run: toggleTheme,
            },
          ]
        : []),
      {
        id: "motion-quality",
        label: `Cycle motion quality (current: ${motionQuality})`,
        hint: "Full → Balanced → Reduced",
        keywords: "motion animation spring reduced battery performance quality",
        icon: <Sparkles className="h-4 w-4" />,
        run: () => {
          const order: MotionQuality[] = ["full", "balanced", "reduced"];
          const next = order[(order.indexOf(motionQuality) + 1) % order.length];
          setMotionQuality(next);
          toast(`Motion: ${next}`, "info", MOTION_HINT[next]);
        },
      },
      {
        id: "setup",
        label: "Setup guide…",
        hint: "Password, SIM and APN, antenna aiming",
        keywords: "setup onboarding wizard first run guide apn password",
        icon: <Compass className="h-4 w-4" />,
        run: openSetup,
      },
      {
        id: "reboot",
        label: "Restart the gateway…",
        hint: "Asks for confirmation",
        keywords: "restart power",
        icon: <Power className="h-4 w-4" />,
        tone: "danger",
        run: () => setRebootModal(true),
      },
      { id: "logout", label: "Sign out", keywords: "logout", icon: <LogOut className="h-4 w-4" />, run: () => void onLogout() },
    ],
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [darkOnly, hydrateBootstrap, layoutPref, motionQuality, onLogout, openSetup, publicIp, setLayoutPref, setMotionQuality, setSkin, skin, theme, toast, toggleTheme]
  );

  const activeSection = sectionFor(route as Section);
  const mobileTabs = NAV.filter((sec) => !sec.mobileMore);
  const moreSections = NAV.filter((sec) => sec.mobileMore);
  const moreActive = Boolean(activeSection.mobileMore);
  const subActive = (secRoute: Section, id: string, idx: number) => {
    const sec = sectionFor(secRoute);
    return sub === id || (!sec.subs.some((x) => x.id === sub) && idx === 0);
  };
  const modeButton = !darkOnly && (
    <Button variant="ghost" size="sm" className="px-2.5" onClick={toggleTheme} aria-label={theme === "dark" ? "Switch to light mode" : "Switch to dark mode"} title="Light / dark">
      {theme === "dark" ? <Sun className="h-4 w-4 text-saffron" /> : <Moon className="h-4 w-4" />}
    </Button>
  );

  /* ── Sidebar layout ── */
  const rail = (
    <aside className="hidden lg:flex lg:w-[264px] shrink-0 flex-col gap-4 sticky top-0 h-screen px-4 py-5 border-r border-line/70">
      <a href="#/" className="px-1">
        <BrandLogo subtitle={modelName} />
      </a>
      <LinkCapsule />
      <button
        type="button"
        onClick={() => setPaletteOpen(true)}
        className="flex items-center gap-2 rounded-xl border border-line bg-surface/60 px-3 py-2 text-[12.5px] text-muted hover:border-line-strong hover:text-ink transition cursor-pointer"
      >
        <Search className="h-3.5 w-3.5" />
        <span className="flex-1 text-left">Jump to…</span>
        <Kbd>⌘K</Kbd>
      </button>
      <nav className="flex-1 overflow-y-auto -mx-1 px-1 space-y-0.5" aria-label="Primary">
        {NAV.map((sec) => {
          const active = sec.route === route;
          return (
            <div key={sec.route}>
              <a
                href={hrefFor(sec.route)}
                aria-current={active ? "page" : undefined}
                onClick={() => {
                  if (!active) playHudNav();
                }}
                className={cn(
                  "group flex items-center gap-3 rounded-xl px-3 py-2 text-[14px] font-semibold transition",
                  active ? "bg-surface text-ink shadow-[var(--qm-shadow)]" : "text-ink-2 hover:bg-surface/70 hover:text-ink"
                )}
              >
                <span className={cn("flex h-7 w-7 items-center justify-center rounded-lg transition", active ? "qm-sun text-on-ember" : "bg-sunk text-muted group-hover:text-ember-ink")}>
                  <NavIcon name={sec.icon} className="h-4 w-4" />
                </span>
                {sec.label}
              </a>
              {active && sec.subs.length > 0 && (
                <div className="ml-[1.6rem] mt-1 mb-2 border-l border-line pl-3 space-y-0.5">
                  {sec.subs.map((s, i) => {
                    const on = subActive(sec.route, s.id, i);
                    return (
                      <a
                        key={s.id}
                        href={hrefFor(sec.route, s.id)}
                        onClick={() => {
                          if (!on) playHudNav();
                        }}
                        className={cn("relative block rounded-lg px-2.5 py-1.5 text-[13px] transition", on ? "font-bold text-ember-ink bg-ember-soft" : "font-medium text-muted hover:text-ink")}
                      >
                        {on && <span className="absolute -left-[13.5px] top-1.5 bottom-1.5 w-[3px] rounded-full qm-sun" />}
                        {s.label}
                      </a>
                    );
                  })}
                </div>
              )}
            </div>
          );
        })}
      </nav>
      <AppearanceButton onClick={() => setAppearanceOpen(true)} />
      <div className="flex items-center gap-1 border-t border-line/70 pt-3">
        {modeButton}
        <Button variant="ghost" size="sm" className="px-2.5 text-crimson-ink" onClick={() => setRebootModal(true)} aria-label="Restart the gateway" title="Restart the gateway">
          <Power className="h-4 w-4" />
        </Button>
        <Button variant="ghost" size="sm" className="ml-auto" onClick={onLogout}>
          <LogOut className="h-3.5 w-3.5" />
          Sign out
        </Button>
      </div>
    </aside>
  );

  /* ── Top-bar layout ── */
  const topbar = (
    <header className="qm-chrome qm-chrome-blur hidden lg:block sticky top-0 z-30 border-b border-line">
      {/* Budgeted so the row never overflows at >= 1024 px (lg) with every section (Admin included) and a
          long link readout: below xl the brand collapses to its mark; only the active section shows its
          label (every item keeps aria-label/title); the link pill and the nav may shrink, never the buttons. */}
      <div className="mx-auto flex h-16 max-w-[1360px] items-center gap-3 px-5 xl:gap-5 xl:px-8">
        <a href="#/" className="shrink-0" aria-label="CellCore" title="CellCore">
          <span className="xl:hidden">
            <BrandLogo compact />
          </span>
          <span className="hidden xl:block">
            <BrandLogo />
          </span>
        </a>
        <nav ref={topNavRef} className="relative flex min-w-0 items-center gap-1" aria-label="Primary">
          <span
            ref={topPill.pillRef}
            aria-hidden
            className="qm-glass-pill pointer-events-none absolute left-0 top-0 rounded-full"
            style={topPill.style}
          />
          {NAV.map((sec) => {
            const active = sec.route === route;
            return (
              <a
                key={sec.route}
                href={hrefFor(sec.route)}
                aria-current={active ? "page" : undefined}
                aria-label={sec.label}
                title={sec.label}
                onClick={() => {
                  if (!active) playHudNav();
                }}
                className={cn(
                  "relative z-[1] flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full px-2.5 py-2 text-[13px] font-bold transition-colors xl:gap-2 xl:px-3.5 xl:text-[13.5px]",
                  active
                    ? topPill.ready
                      ? "text-ink"
                      : "bg-ink text-paper"
                    : "text-ink-2 hover:bg-sunk/70 hover:text-ink"
                )}
              >
                <NavIcon name={sec.icon} className="h-4 w-4 shrink-0" />
                <span className="xl:hidden">{sec.short}</span>
                <span className="hidden xl:inline">{sec.label}</span>
              </a>
            );
          })}
        </nav>
        <div className="ml-auto flex min-w-0 items-center gap-1.5 [&>*:not(:first-child)]:shrink-0">
          <LinkPill className="min-w-0 overflow-hidden" />
          <button
            type="button"
            onClick={() => setPaletteOpen(true)}
            className="flex items-center gap-2 rounded-full border border-line px-3 py-1.5 text-[12.5px] text-muted hover:text-ink hover:border-line-strong transition cursor-pointer"
          >
            <Search className="h-3.5 w-3.5" /> <Kbd>⌘K</Kbd>
          </button>
          <AppearanceButton compact onClick={() => setAppearanceOpen(true)} />
          {modeButton}
          <Button variant="ghost" size="sm" className="px-2.5 text-crimson-ink" onClick={() => setRebootModal(true)} aria-label="Restart the gateway" title="Restart the gateway">
            <Power className="h-4 w-4" />
          </Button>
          <Button variant="ghost" size="sm" className="px-2.5" onClick={onLogout} aria-label="Sign out" title="Sign out">
            <LogOut className="h-4 w-4" />
          </Button>
        </div>
      </div>
      {activeSection.subs.length > 0 && (
        <div className="border-t border-line/70">
          <nav className="mx-auto flex max-w-[1360px] flex-wrap items-center gap-x-6 px-6 xl:px-8" aria-label={`${activeSection.label} sections`}>
            {activeSection.subs.map((s, i) => {
              const on = subActive(activeSection.route, s.id, i);
              return (
                <a
                  key={s.id}
                  href={hrefFor(activeSection.route, s.id)}
                  onClick={() => {
                    if (!on) playHudNav();
                  }}
                  className={cn(
                    "relative shrink-0 whitespace-nowrap py-2.5 text-[13px] font-semibold transition",
                    on ? "text-ink" : "text-muted hover:text-ink"
                  )}
                >
                  {s.label}
                  {on && <span className="absolute inset-x-0 -bottom-px h-[3px] rounded-full qm-sun" />}
                </a>
              );
            })}
          </nav>
        </div>
      )}
    </header>
  );

  /* ── Dock layout ── */
  const dock = (
    <aside className="hidden lg:flex w-[84px] shrink-0 flex-col items-center gap-2 sticky top-0 h-screen py-4 border-r border-line bg-surface/50">
      <a href="#/" className="mb-3" title="CellCore">
        <BrandMark />
      </a>
      <nav className="flex flex-col items-center gap-1" aria-label="Primary">
        {NAV.map((sec) => {
          const active = sec.route === route;
          return (
            <a
              key={sec.route}
              href={hrefFor(sec.route)}
              aria-current={active ? "page" : undefined}
              title={sec.hint}
              onClick={() => {
                if (!active) playHudNav();
              }}
              className={cn("flex w-[68px] flex-col items-center gap-1 rounded-xl py-2 text-[10.5px] font-bold transition", active ? "text-ink" : "text-muted hover:text-ink")}
            >
              <span className={cn("flex h-9 w-9 items-center justify-center rounded-xl transition", active ? "qm-sun text-on-ember shadow-[var(--qm-shadow-pop)]" : "bg-sunk")}>
                <NavIcon name={sec.icon} className="h-[1.1rem] w-[1.1rem]" />
              </span>
              {sec.short}
            </a>
          );
        })}
      </nav>
      <div className="mt-auto flex flex-col items-center gap-1">
        <Button variant="ghost" size="sm" className="px-2.5" onClick={() => setPaletteOpen(true)} aria-label="Search" title="Jump to… (⌘K)">
          <Search className="h-4 w-4" />
        </Button>
        <AppearanceButton compact onClick={() => setAppearanceOpen(true)} />
        {modeButton}
        <Button variant="ghost" size="sm" className="px-2.5 text-crimson-ink" onClick={() => setRebootModal(true)} aria-label="Restart the gateway" title="Restart the gateway">
          <Power className="h-4 w-4" />
        </Button>
        <Button variant="ghost" size="sm" className="px-2.5" onClick={onLogout} aria-label="Sign out" title="Sign out">
          <LogOut className="h-4 w-4" />
        </Button>
      </div>
    </aside>
  );

  return (
    <div className={cn("min-h-screen", layout !== "top" && "lg:flex")}>
      {layout === "rail" && rail}
      {layout === "dock" && dock}
      {layout === "top" && topbar}

      {/* Phones: compact top bar (all layouts) */}
      <header className="qm-chrome lg:hidden sticky top-0 z-30 flex items-center justify-between gap-2 border-b border-line/70 px-4 pt-[calc(0.5rem+env(safe-area-inset-top))] pb-2">
        <a href="#/" className="flex min-w-0 items-center gap-2" aria-label="CellCore, go to Status">
          <BrandMark className="h-8 w-8" />
          <span className="qm-display truncate text-[1.05rem]">{activeSection.label}</span>
        </a>
        <div className="flex items-center gap-1">
          <LinkPill />
          <Button variant="ghost" size="sm" className="px-2" onClick={() => setPaletteOpen(true)} aria-label="Search and commands">
            <Search className="h-4 w-4" />
          </Button>
        </div>
      </header>

      <main className="min-w-0 flex-1">
        {layout === "dock" && <StatusLine onSearch={() => setPaletteOpen(true)} />}
        <GlobalStatusBanners />
        <div className={cn("px-4 sm:px-6 lg:px-10 pt-5 pb-28 lg:pb-12", layout === "rail" ? "lg:pt-9" : "lg:pt-8")}>
          <div className={cn("mx-auto w-full space-y-6", layout === "rail" ? "max-w-[1240px]" : "max-w-[1320px]")}>
            <AlertsStrip />
            <div key={route} className="space-y-6 qm-page-enter">
              {children}
            </div>
          </div>
        </div>
      </main>

      {/* Phones: bottom tab bar (all layouts) */}
      <nav className="lg:hidden fixed bottom-0 inset-x-0 z-30 border-t border-line bg-surface pb-[env(safe-area-inset-bottom)]" aria-label="Primary">
        <div ref={mobileNavRef} className="relative grid grid-cols-5">
          <span
            ref={mobilePill.pillRef}
            aria-hidden
            className="qm-glass-pill pointer-events-none absolute left-0 top-0 rounded-full"
            style={mobilePill.style}
          />
          {mobileTabs.map((sec) => {
            const active = sec.route === route;
            return (
              <a
                key={sec.route}
                href={hrefFor(sec.route)}
                aria-current={active ? "page" : undefined}
                onClick={() => {
                  if (!active) playHudNav();
                }}
                className={cn("relative z-[1] flex min-h-[52px] flex-col items-center justify-center gap-0.5 py-1.5 text-[11px] font-bold transition-colors", active ? "text-ember-ink" : "text-ink-2")}
              >
                <span
                  data-mobile-pill={active ? "true" : undefined}
                  className={cn(
                    "flex h-7 w-11 items-center justify-center rounded-full transition-colors",
                    active && !mobilePill.ready && "qm-sun text-on-ember",
                    active && mobilePill.ready && "text-ember-ink"
                  )}
                >
                  <NavIcon name={sec.icon} className="h-4 w-4" />
                </span>
                {sec.short}
              </a>
            );
          })}
          <button
            type="button"
            onClick={() => setMoreOpen(true)}
            aria-haspopup="dialog"
            aria-expanded={moreOpen}
            aria-current={moreActive ? "page" : undefined}
            className={cn("relative z-[1] flex min-h-[52px] flex-col items-center justify-center gap-0.5 py-1.5 text-[11px] font-bold transition-colors cursor-pointer", moreActive ? "text-ember-ink" : "text-ink-2")}
          >
            <span
              data-mobile-pill={moreActive ? "true" : undefined}
              className={cn(
                "flex h-7 w-11 items-center justify-center rounded-full transition-colors",
                moreActive && !mobilePill.ready && "qm-sun text-on-ember",
                moreActive && mobilePill.ready && "text-ember-ink"
              )}
            >
              <Menu className="h-4 w-4" />
            </span>
            More
          </button>
        </div>
      </nav>

      {/* Phones: everything that has no bottom tab. System and Admin with all their views, then the
          console-wide actions, so every feature is two taps away. */}
      <Modal open={moreOpen} onClose={() => setMoreOpen(false)} title="More">
        <div className="space-y-5">
          {moreSections.map((sec) => (
            <section key={sec.route} aria-labelledby={`qm-more-${sec.icon}`}>
              <h5 id={`qm-more-${sec.icon}`} className="qm-eyebrow flex items-center gap-2">
                <NavIcon name={sec.icon} className="h-3.5 w-3.5" />
                {sec.label}
              </h5>
              <ul className="mt-2 grid grid-cols-2 gap-1.5">
                {sec.subs.map((v, i) => {
                  const on = sec.route === route && subActive(sec.route, v.id, i);
                  return (
                    <li key={v.id}>
                      <a
                        href={hrefFor(sec.route, v.id)}
                        aria-current={on ? "page" : undefined}
                        onClick={() => setMoreOpen(false)}
                        className={cn(
                          "flex min-h-[44px] items-center rounded-xl border px-3 text-[13px] font-semibold",
                          on ? "border-ember bg-ember-soft text-ember-ink" : "border-line bg-raised text-ink"
                        )}
                      >
                        {v.label}
                      </a>
                    </li>
                  );
                })}
              </ul>
            </section>
          ))}
          <section aria-label="Console">
            <h5 className="qm-eyebrow">Console</h5>
            <div className="mt-2 grid grid-cols-2 gap-1.5">
              {[
                { label: "Appearance", icon: <Palette className="h-4 w-4 text-muted" />, run: openAppearance },
                { label: "Setup guide", icon: <Compass className="h-4 w-4 text-muted" />, run: openSetup },
                ...(!darkOnly
                  ? [{ label: theme === "dark" ? "Light mode" : "Dark mode", icon: theme === "dark" ? <Sun className="h-4 w-4 text-muted" /> : <Moon className="h-4 w-4 text-muted" />, run: toggleTheme }]
                  : []),
                { label: "Sign out", icon: <LogOut className="h-4 w-4 text-muted" />, run: () => void onLogout() },
              ].map((a) => (
                <button
                  key={a.label}
                  type="button"
                  onClick={() => {
                    setMoreOpen(false);
                    a.run();
                  }}
                  className="flex min-h-[44px] items-center gap-2.5 rounded-xl border border-line bg-raised px-3 text-left text-[13px] font-semibold text-ink cursor-pointer"
                >
                  {a.icon}
                  {a.label}
                </button>
              ))}
              <button
                type="button"
                onClick={() => {
                  setMoreOpen(false);
                  setRebootModal(true);
                }}
                className="col-span-2 flex min-h-[44px] items-center gap-2.5 rounded-xl border border-crimson/35 bg-crimson-soft px-3 text-left text-[13px] font-semibold text-crimson-ink cursor-pointer"
              >
                <Power className="h-4 w-4" />
                Restart the gateway…
              </button>
            </div>
          </section>
        </div>
      </Modal>

      <Suspense fallback={null}>
        {paletteLoaded && <CommandPalette open={paletteOpen} onClose={() => setPaletteOpen(false)} actions={actions} />}
        {appearanceOpen && <AppearanceDialog onClose={closeAppearance} />}
        {setupOpen && <SetupWizard onClose={closeSetup} />}
        <SetupPromptGate />
      </Suspense>

      <Modal open={rebootModal} onClose={() => setRebootModal(false)} title="Restart the gateway?">
        <FailoverWarning action="Rebooting" />
        <p className="mt-3">
          OpenWrt and the cellular modem restart together. The cellular session drops for about a minute, and the backup WAN is unavailable until the modem
          re-attaches.
        </p>
        <div className="mt-5 flex justify-end gap-2">
          <Button variant="secondary" onClick={() => setRebootModal(false)}>
            Keep running
          </Button>
          <Button variant="danger" onClick={handleReboot} disabled={rebooting}>
            <Power className="h-4 w-4" />
            {rebooting ? "Restarting…" : "Restart now"}
          </Button>
        </div>
      </Modal>

      {/* Last in the DOM so it stacks above any page dialog that is still open. */}
      <FailoverConfirmHost />
    </div>
  );
}
