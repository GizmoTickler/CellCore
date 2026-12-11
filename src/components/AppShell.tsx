import React, { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ChevronDown, ChevronLeft, ChevronRight, Compass, Copy, Ellipsis, FileDown, Gauge, LogOut, Moon, Palette, Power, RefreshCw, Search, Sun, SunMoon, Terminal, User, Zap } from "lucide-react";
import { ApiError, apiFetch, confirmFirmwareAbSlot, getFirmwareAbStatus } from "../lib/api";
import { nextThemeMode } from "../lib/appearance.ts";
import { importWithReload, isVersionSkew, reloadOnceForSkew } from "../lib/chunk-reload.ts";
import { disruptiveFetch, isCancelled } from "../lib/disruptive";
import { speedtestStartBody } from "../lib/speedtest-pref";
import { fmtSigned } from "../lib/format.ts";
import { ratLabel, type LinkState, type VerdictTone } from "../lib/link-verdict.ts";
import { NAV, sectionFor, subFor } from "../lib/nav";
import { safeModeReason, shouldOpenSetup } from "../lib/setup-state.ts";
import { useLinkVerdict } from "../lib/use-link-verdict";
import { cn, copyToClipboard, formatBitrate, formatBytes, formatDuration, formatLinkSpeed } from "../lib/utils";
import { useAuthStore } from "../stores/auth-store";
import { useGatewayStore } from "../stores/gateway-store";
import { useObsStore } from "../stores/obs-store";
import { useReconnectStore } from "../stores/reconnect-store";
import { hrefFor, useRouteStore, type Section } from "../stores/route-store";
import { APPEARANCES, useAppearance, useThemeStore } from "../stores/theme-store";
import { useToastStore } from "../stores/toast-store";
import { useUiStore } from "../stores/ui-store";
import { useWsStore } from "../stores/ws-store";
import type { AppRoute, FirmwareAbStatus, OverviewPulse } from "../types/cellcore";
import type { PaletteAction } from "./CommandPalette";
import { NavIcon } from "./NavIcon";
import { FailoverConfirmHost, FailoverWarning } from "./obs";
import { APP_VERSION, BrandMark, Button, Figure, Kbd, Menu, Modal, SegmentedTabs, Sheet, StateWord, type Tone } from "./ui";

const CommandPalette = lazy(importWithReload(() => import("./CommandPalette").then((m) => ({ default: m.CommandPalette }))));
const SetupWizard = lazy(importWithReload(() => import("./SetupWizard")));

export type NavRoute = AppRoute;

/* ───────── The link, as the chrome shows it ───────── */

const STATE_WORD: Record<LinkState, string> = {
  online: "Online",
  degraded: "Degraded",
  offline: "Offline",
  "no-service": "No service",
  "radio-off": "Radio off",
  "modem-silent": "Modem silent",
  checking: "Checking",
  "console-stale": "Stale",
  "console-connecting": "Connecting",
  "console-down": "Disconnected",
};

export function verdictTone(tone: VerdictTone): Tone {
  return tone === "good" ? "good" : tone === "warn" ? "warn" : tone === "bad" ? "bad" : "muted";
}

/** Everything the chrome shows about the link, from the one shared verdict. */
function useLink() {
  const verdict = useLinkVerdict();
  const operator = useWsStore((s) => s.modem?.operator || null);
  const serving = useWsStore((s) => s.modem?.serving ?? null);
  const pccBand = useWsStore((s) => s.modem?.carriers?.find((c) => c.role === "PCC")?.band ?? null);
  const carrierCount = useWsStore((s) => s.modem?.carriers?.length ?? 0);
  const attached = verdict.path.value !== "No cell";
  return { verdict, operator, serving, band: pccBand ?? serving?.band ?? null, carrierCount, attached };
}

/**
 * The link in one line, right-aligned in the top bar: state, operator, technology, band, RSRP,
 * SINR. Fields drop from the right as the window narrows. The whole line is one link to Status.
 */
function StatusLine() {
  const { verdict, operator, serving, band, carrierCount, attached } = useLink();
  return (
    <a href={hrefFor("/")} className="qm-strip ml-auto flex min-w-0 items-center whitespace-nowrap rounded-tag text-xs" aria-label={`Link status: ${verdict.headline}. Open Status.`}>
      <span>
        <StateWord tone={verdictTone(verdict.tone)} hollow={!verdict.live}>
          {STATE_WORD[verdict.state]}
        </StateWord>
      </span>
      {attached && operator && <span>{operator}</span>}
      {attached && <span className="max-[1099px]:hidden">{ratLabel(serving?.rat)}</span>}
      {attached && band && (
        <span className="max-[1179px]:hidden">
          <span className="k">Band</span>
          <span className="qm-fig">
            {band}
            {carrierCount > 1 ? ` +${carrierCount - 1}` : ""}
          </span>
        </span>
      )}
      {attached && serving?.rsrp != null && (
        <span>
          <span className="k">RSRP</span>
          <span className="qm-fig">{fmtSigned(serving.rsrp)}</span>
        </span>
      )}
      {attached && serving?.sinr != null && (
        <span className="max-[1279px]:hidden">
          <span className="k">SINR</span>
          <span className="qm-fig">{fmtSigned(serving.sinr)}</span>
        </span>
      )}
    </a>
  );
}

/** Phone header chip: the state dot with RSRP when the link is up, the state word when it is not. */
function StatusChip({ aim = false }: { aim?: boolean }) {
  const { verdict, serving } = useLink();
  // Antenna Aim shows the reading itself in its hero; the chip says whether that reading is live.
  if (aim) {
    return (
      <span className="ml-auto inline-flex items-center whitespace-nowrap px-1 text-sm">
        <StateWord tone={verdict.live ? "good" : "muted"} hollow={!verdict.live}>
          {verdict.live ? "Live" : "Stale"}
        </StateWord>
      </span>
    );
  }
  const showRsrp = verdict.live && (verdict.state === "online" || verdict.state === "degraded") && serving?.rsrp != null;
  return (
    <a href={hrefFor("/")} className="qm-touch ml-auto inline-flex items-center gap-1.5 whitespace-nowrap rounded-tag px-1 text-sm" aria-label={`Link status: ${verdict.headline}. Open Status.`}>
      <StateWord tone={verdictTone(verdict.tone)} hollow={!verdict.live}>
        {showRsrp ? (
          <span className="qm-fig font-medium text-ink-2">
            <Figure value={serving!.rsrp} />
            <span className="qm-unit">dBm</span>
          </span>
        ) : (
          STATE_WORD[verdict.state]
        )}
      </StateWord>
    </a>
  );
}

/* ───────── Banner: one message under the top bar, the most serious first ───────── */

interface BannerItem {
  key: string;
  tone: "bad" | "warn" | "info";
  text: React.ReactNode;
  action?: React.ReactNode;
}

const BANNER_RANK = { bad: 0, warn: 1, info: 2 } as const;

const Banners = React.memo(function Banners() {
  const qc = useQueryClient();
  const toast = useToastStore((s) => s.push);
  const failover = useObsStore((s) => s.failover);
  const failoverActive = Boolean(failover?.active);
  // Throughput shows only during failover; otherwise a constant, so 1 Hz traffic frames skip the banners.
  const trafficBps = useWsStore((s) => (failoverActive ? s.traffic.rxBps + s.traffic.txBps : 0));
  const modemBypassed = useWsStore((s) => Boolean((s.modem as (typeof s.modem & { cellLockBypassed?: boolean }) | null)?.cellLockBypassed));
  const daemonVersion = useWsStore((s) => s.version);
  const alerts = useWsStore((s) => s.alerts);
  const dismissAlert = useWsStore((s) => s.dismissAlert);
  const versionSkew = isVersionSkew(APP_VERSION, daemonVersion);
  // The gateway came back with another version (an upgrade while this tab was open, or the
  // service worker served the old shell during the restart): pick up the new console by itself,
  // once per version and only if the gateway really serves another build. The banner stays as
  // the manual way.
  useEffect(() => {
    if (versionSkew && daemonVersion) void reloadOnceForSkew(daemonVersion);
  }, [versionSkew, daemonVersion]);
  const [confirmingSlot, setConfirmingSlot] = useState(false);
  const [nowSec, setNowSec] = useState(() => Math.floor(Date.now() / 1000));
  const safeMode = useGatewayStore((s) => s.safeMode);
  const [exitSafeOpen, setExitSafeOpen] = useState(false);

  const abQuery = useQuery<FirmwareAbStatus>({
    queryKey: ["firmware-ab"],
    queryFn: getFirmwareAbStatus,
    staleTime: 120_000,
    refetchInterval: 120_000,
    retry: false,
  });
  const pulseQuery = useQuery<OverviewPulse>({
    queryKey: ["overview-pulse"],
    queryFn: () => apiFetch<OverviewPulse>("/api/v1/overview/pulse"),
    staleTime: 25_000,
    refetchInterval: 30_000,
    retry: false,
  });

  useEffect(() => {
    if (!failoverActive) return;
    setNowSec(Math.floor(Date.now() / 1000));
    const t = window.setInterval(() => setNowSec(Math.floor(Date.now() / 1000)), 5_000);
    return () => window.clearInterval(t);
  }, [failoverActive]);

  const trialBootActive = abQuery.data?.trialBootActive === true;
  const activeSlotLabel = abQuery.data?.activeSlot ? abQuery.data.activeSlot.replace(/^_/, "").toUpperCase() : "active";
  const cellLockBypassed = modemBypassed || Boolean(pulseQuery.data?.cellLock?.bypassed);
  const bypassReasonRaw = pulseQuery.data?.cellLock?.bypassReason?.trim() || "";
  const bypassReason =
    bypassReasonRaw === "none"
      ? ""
      : ({
          deadman: "no registration on the locked cell",
          link_watch: "the cellular link stopped passing traffic",
          lost: "the modem lost the saved lock while CellCore was not running; it is re-applied once the cell is visible",
        } as Record<string, string>)[bypassReasonRaw] ?? bypassReasonRaw;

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

  const items: BannerItem[] = [];
  // First among equals: the sort below is stable, and nothing outranks a daemon in safe mode.
  if (safeMode?.active) {
    items.push({
      key: "safe-mode",
      tone: "bad",
      text: (
        <>
          Safe mode. <span className="font-normal text-ink-2">{safeModeReason(safeMode)}</span>
        </>
      ),
      action: (
        <button type="button" className="qm-btn qm-btn-link" onClick={() => setExitSafeOpen(true)}>
          Exit safe mode
        </button>
      ),
    });
  }
  if (cellLockBypassed) {
    items.push({
      key: "bypass",
      tone: "bad",
      text: `Cell lock released automatically${bypassReason ? `: ${bypassReason}` : " because the locked cell stopped working. The modem is choosing cells on its own."}`,
      action: (
        <a className="qm-link" href={hrefFor("/cellular", "lock")}>
          Open Cell Lock
        </a>
      ),
    });
  }
  alerts.forEach((a, idx) => {
    const critical = a.type === "cell-lock-alert" || /bypass|fail|down|error|critical|ssr/i.test(a.message);
    items.push({
      key: `alert-${a.type}-${a.timestamp}-${idx}`,
      tone: critical ? "bad" : "warn",
      text: a.message,
      action: (
        <button type="button" className="qm-btn qm-btn-link" onClick={() => dismissAlert(idx)}>
          Dismiss
        </button>
      ),
    });
  });
  if (trialBootActive) {
    items.push({
      key: "trial",
      tone: "warn",
      text: `Trial boot on firmware slot ${activeSlotLabel}. Confirm it once the link is stable, or the modem returns to the previous slot at the next restart.`,
      action: (
        <button type="button" className="qm-btn qm-btn-link" onClick={() => void handleConfirmSlot()} disabled={confirmingSlot}>
          {confirmingSlot ? "Confirming…" : "Keep this slot"}
        </button>
      ),
    });
  }
  if (failoverActive) {
    const liveBps = trafficBps > 0 ? trafficBps : (failover?.avgBps ?? 0);
    const epBytes = failover?.episode?.bytes ?? null;
    const epDuration = failover?.episode?.startedAt != null ? formatDuration(Math.max(0, nowSec - failover.episode.startedAt)) : null;
    items.push({
      key: "failover",
      tone: "warn",
      text: (
        <>
          Carrying failover traffic · <span className="qm-fig">{formatBitrate(liveBps)}</span>
          {epBytes != null && (
            <>
              {" "}
              · <span className="qm-fig">{formatBytes(epBytes, 1)}</span>
              {epDuration ? ` in ${epDuration}` : ""}
            </>
          )}
        </>
      ),
      action: (
        <a className="qm-link" href={hrefFor("/diagnostics", "events")}>
          View events
        </a>
      ),
    });
  }
  if (versionSkew) {
    items.push({
      key: "skew",
      tone: "info",
      text: `The gateway is running CellCore ${daemonVersion}; this tab still has ${APP_VERSION}. Reload to use the matching console.`,
      action: (
        <button type="button" className="qm-btn qm-btn-link" onClick={() => window.location.reload()}>
          Reload
        </button>
      ),
    });
  }
  const exitDialog = <SafeModeExitDialog open={exitSafeOpen} onClose={() => setExitSafeOpen(false)} />;
  if (items.length === 0) return exitDialog;
  items.sort((a, b) => BANNER_RANK[a.tone] - BANNER_RANK[b.tone]);
  const top = items[0];
  return (
    <>
    {exitDialog}
    <div
      role={top.tone === "bad" ? "alert" : "status"}
      className={cn(
        "flex min-h-9 items-center gap-3 border-b border-rule px-[var(--qm-gutter)] py-1.5 text-xs",
        top.tone === "bad" ? "bg-bad-soft" : top.tone === "warn" ? "bg-warn-soft" : "bg-accent-soft"
      )}
    >
      <span className="qm-dot" data-tone={top.tone} aria-hidden />
      <span className="min-w-0 flex-1 font-[550] text-ink">{top.text}</span>
      {items.length > 1 && <span className="shrink-0 text-muted">+{items.length - 1} more</span>}
      <span className="shrink-0">{top.action}</span>
    </div>
    </>
  );
});

/**
 * Leaving safe mode restarts the daemon normally (POST /api/v1/system/safe-mode/exit). The console
 * drops for a few seconds; the reconnect overlay follows the restart and reloads the page.
 */
function SafeModeExitDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const toast = useToastStore((s) => s.push);
  const [busy, setBusy] = useState(false);
  async function exit() {
    setBusy(true);
    try {
      await apiFetch("/api/v1/system/safe-mode/exit", { method: "POST", body: "{}" });
      onClose();
      useReconnectStore.getState().begin({
        title: "Restarting CellCore",
        detail: "CellCore restarts normally, with the data plane, WARP and certificate renewal. This console reconnects in a few seconds.",
      });
    } catch (e) {
      onClose();
      if (e instanceof ApiError && e.status === 409) {
        toast("Not in safe mode", "info", "CellCore already runs normally.");
        void useWsStore.getState().hydrateBootstrap();
      } else {
        toast("Couldn't leave safe mode", "error", e instanceof Error ? e.message : undefined);
      }
    } finally {
      setBusy(false);
    }
  }
  return (
    <Modal open={open} onClose={() => !busy && onClose()} title="Restart CellCore normally?">
      <p>
        CellCore restarts with everything safe mode paused: the native data plane, the WARP supervisor, certificate renewal and the firmware slot check. This
        console disconnects for a few seconds; the cellular link stays up.
      </p>
      <p className="mt-3 text-xs text-ink-2">
        If whatever made it stop is still there, it stops again and comes back in safe mode after the same number of failures. The logs under System show what
        happened.
      </p>
      <div className="mt-5 flex flex-col-reverse gap-2 lg:flex-row lg:justify-end [&>.qm-btn]:max-lg:w-full">
        <Button variant="secondary" onClick={onClose} disabled={busy}>
          Stay in safe mode
        </Button>
        <Button variant="primary" onClick={() => void exit()} loading={busy}>
          Restart normally
        </Button>
      </div>
    </Modal>
  );
}

/**
 * Opens the first-run guide by itself while the gateway marks setup as required (its marker on
 * flash, so every browser sees the same thing). Once per page load: closing it tells the gateway
 * it was skipped, and it stays reachable from Preferences and the command palette.
 */
function SetupGate() {
  // Only once the gateway has answered: a guide offered over a console that cannot reach the
  // gateway is noise.
  const ready = useWsStore((s) => s.hydrated && s.status === "connected");
  const required = useGatewayStore((s) => s.setupRequired);
  const open = useUiStore((s) => s.setupOpen);
  const openSetup = useUiStore((s) => s.openSetup);
  const handled = useRef(false);
  useEffect(() => {
    if (open) handled.current = true;
    if (!shouldOpenSetup({ required, ready, open, handled: handled.current })) return;
    handled.current = true;
    openSetup();
  }, [required, ready, open, openSetup]);
  return null;
}

/* ───────── Rail (desktop) ───────── */

function Rail({ route, sub }: { route: Section; sub: string | null }) {
  const model = useWsStore((s) => s.modem?.identity?.model || null);
  const ethSpeed = useWsStore((s) => s.internals?.ethSpeed);
  const bootSlot = useWsStore((s) => s.internals?.bootSlot || null);
  return (
    <aside className="sticky top-0 row-span-2 hidden h-dvh flex-col border-r border-rule bg-rail lg:flex">
      <a href={hrefFor("/")} className="flex h-12 shrink-0 items-center gap-2.5 border-b border-rule px-4" aria-label="CellCore, Status">
        <BrandMark />
        <span className="text-base font-[650] tracking-[-0.01em] text-ink">CellCore</span>
        {APP_VERSION && <span className="qm-fig ml-auto text-2xs font-normal text-muted">{APP_VERSION}</span>}
      </a>
      <nav className="min-h-0 flex-1 overflow-y-auto px-2 py-3" aria-label="Sections">
        {NAV.map((sec) => {
          const on = sec.route === route;
          const activeSub = on && sec.subs.length ? subFor(sec.route, sub) : null;
          return (
            <React.Fragment key={sec.route}>
              <a
                href={hrefFor(sec.route)}
                className="qm-nav-item"
                data-leaf={sec.subs.length === 0 ? "" : undefined}
                data-open={on && sec.subs.length ? "" : undefined}
                aria-current={on && sec.subs.length === 0 ? "page" : undefined}
                aria-expanded={sec.subs.length ? on : undefined}
              >
                <NavIcon name={sec.icon} className="h-4 w-4 shrink-0" />
                {sec.label}
              </a>
              {on && sec.subs.length > 0 && (
                <div className="qm-nav-sub" role="group" aria-label={`${sec.label} views`}>
                  {sec.subs.map((v) => (
                    <a key={v.id} href={hrefFor(sec.route, v.id)} className="qm-nav-item" aria-current={v.id === activeSub?.id ? "page" : undefined}>
                      {v.label}
                    </a>
                  ))}
                </div>
              )}
            </React.Fragment>
          );
        })}
      </nav>
      <div className="shrink-0 border-t border-rule px-4 pb-3 pt-3 text-xs">
        <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1">
          <dt className="text-muted">Modem</dt>
          <dd className="qm-fig truncate text-right">{model ?? "—"}</dd>
          <dt className="text-muted">Ethernet</dt>
          <dd className="qm-fig text-right">{formatLinkSpeed(ethSpeed)}</dd>
          <dt className="text-muted">Boot slot</dt>
          <dd className="qm-fig text-right">{bootSlot ? bootSlot.replace(/^_/, "").toUpperCase() : "—"}</dd>
        </dl>
      </div>
    </aside>
  );
}

/* ───────── Shell ───────── */

const THEME_ICON = { light: Sun, dark: Moon, auto: SunMoon } as const;
const THEME_NAME = { light: "Light", dark: "Dark", auto: "Auto" } as const;

export function AppShell({ route, children }: { route: NavRoute; onNavigate?: (r: NavRoute) => void; children: React.ReactNode }) {
  const section = (route === "/login" ? "/" : route) as Section;
  const [rebootModal, setRebootModal] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [paletteLoaded, setPaletteLoaded] = useState(false);
  const [moreOpen, setMoreOpen] = useState(false);
  const [viewsOpen, setViewsOpen] = useState(false);
  const [rebooting, setRebooting] = useState(false);
  const setupOpen = useUiStore((s) => s.setupOpen);
  const openSetup = useUiStore((s) => s.openSetup);
  const closeSetup = useUiStore((s) => s.closeSetup);

  const themeMode = useThemeStore((s) => s.themeMode);
  const cycleThemeMode = useThemeStore((s) => s.cycleThemeMode);
  const setAppearance = useThemeStore((s) => s.setAppearance);
  const appearance = useAppearance();
  const motionQuality = useThemeStore((s) => s.motionQuality);
  const setMotionQuality = useThemeStore((s) => s.setMotionQuality);
  const clearAuth = useAuthStore((s) => s.clearAuth);
  const sub = useRouteStore((s) => s.sub);
  const toast = useToastStore((s) => s.push);

  const publicIp = useWsStore((s) => s.modem?.publicIp ?? null);
  const hydrateBootstrap = useWsStore((s) => s.hydrateBootstrap);

  const activeSection = sectionFor(section);
  const activeView = activeSection.subs.length ? subFor(section, sub) : null;

  useEffect(() => {
    if (paletteOpen) setPaletteLoaded(true);
  }, [paletteOpen]);

  // Each view has its own document title, and keyboard / screen-reader focus moves to the new
  // view's heading after a navigation (not on first load, where it would steal focus).
  const firstRoute = useRef(true);
  useEffect(() => {
    document.title = `${activeView ? `${activeView.label} · ` : ""}${activeSection.label} · CellCore`;
    setMoreOpen(false);
    setViewsOpen(false);
    if (firstRoute.current) {
      firstRoute.current = false;
      return;
    }
    const id = window.requestAnimationFrame(() => {
      document.querySelector<HTMLElement>("[data-route-heading]")?.focus({ preventScroll: true });
    });
    return () => window.cancelAnimationFrame(id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [section, sub]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      const typing = target && (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.tagName === "SELECT" || target.isContentEditable);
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

  // While the on-screen keyboard is open the tab bar and any action bar get out of its way.
  useEffect(() => {
    const vv = window.visualViewport;
    if (!vv) return;
    const onResize = () => {
      const el = document.activeElement as HTMLElement | null;
      const editing = Boolean(el && (el.tagName === "INPUT" || el.tagName === "TEXTAREA" || el.isContentEditable));
      const open = editing && window.innerHeight - vv.height * vv.scale > 140;
      if (open) document.documentElement.setAttribute("data-kb", "");
      else document.documentElement.removeAttribute("data-kb");
    };
    vv.addEventListener("resize", onResize);
    return () => {
      vv.removeEventListener("resize", onResize);
      document.documentElement.removeAttribute("data-kb");
    };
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
        hint: "Throughput and loaded latency grade",
        keywords: "speed test bandwidth cloudflare mlab m-lab ndt bufferbloat",
        icon: <Gauge className="h-4 w-4" />,
        run: () => {
          window.location.hash = hrefFor("/diagnostics", "speedtest");
          disruptiveFetch("speedtest", "/api/v1/speedtest/start", { method: "POST", body: speedtestStartBody() })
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
        hint: "Redacted JSON: no IMEI, ICCID or tokens",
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
      ...APPEARANCES.map((a) => ({
        id: `appearance-${a.id}`,
        label: `Appearance: ${a.label}${a.id === appearance ? " (current)" : ""}`,
        hint: a.hint,
        keywords: "theme appearance dark light black auto mode look",
        icon: <Palette className="h-4 w-4" />,
        run: () => setAppearance(a.id),
      })),
      {
        id: "motion",
        label: motionQuality === "reduced" ? "Turn motion back on" : "Reduce motion",
        hint: motionQuality === "reduced" ? "Values and layers transition again" : "Values and layers change without transitions",
        keywords: "motion animation reduced transitions",
        icon: <Zap className="h-4 w-4" />,
        run: () => setMotionQuality(motionQuality === "reduced" ? "balanced" : "reduced"),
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
        keywords: "restart power reboot",
        icon: <Power className="h-4 w-4" />,
        tone: "danger",
        run: () => setRebootModal(true),
      },
      { id: "logout", label: "Sign out", keywords: "logout", icon: <LogOut className="h-4 w-4" />, run: () => void onLogout() },
    ],
    [appearance, hydrateBootstrap, motionQuality, onLogout, openSetup, publicIp, setAppearance, setMotionQuality, toast]
  );

  const mobileTabs = NAV.filter((sec) => !sec.mobileMore);
  const moreSections = NAV.filter((sec) => sec.mobileMore);
  const inMore = Boolean(activeSection.mobileMore);
  const ThemeIcon = THEME_ICON[themeMode];
  const themeLabel = `Theme: ${THEME_NAME[themeMode]}. Switch to ${THEME_NAME[nextThemeMode(themeMode)]}`;

  return (
    <div className="min-h-dvh lg:grid lg:grid-cols-[232px_minmax(0,1fr)] lg:grid-rows-[48px_1fr]">
      <a href="#main" className="qm-skip">
        Skip to content
      </a>

      <Rail route={section} sub={sub} />

      {/* Top bar (desktop) */}
      <header className="sticky top-0 z-20 hidden h-12 items-center gap-4 border-b border-rule bg-paper px-8 lg:flex">
        <nav aria-label="Breadcrumb" className="flex shrink-0 items-center gap-2 whitespace-nowrap text-muted">
          {activeView ? (
            <>
              <a href={hrefFor(section)} className="hover:text-ink">
                {activeSection.label}
              </a>
              <ChevronRight className="h-3 w-3" aria-hidden />
              <span className="font-semibold text-ink" aria-current="page">
                {activeView.label}
              </span>
            </>
          ) : (
            <span className="font-semibold text-ink" aria-current="page">
              {activeSection.label}
            </span>
          )}
        </nav>
        <StatusLine />
        <div className="flex shrink-0 items-center gap-2">
          <button
            type="button"
            onClick={() => setPaletteOpen(true)}
            className="flex h-[30px] min-w-[150px] items-center gap-2 rounded-ctl border border-ctl pl-2.5 pr-2 text-muted hover:bg-fill hover:text-ink"
            aria-label="Search views, settings and actions"
            aria-keyshortcuts="Meta+K Control+K"
          >
            <Search className="h-4 w-4" aria-hidden />
            Search
            <span className="ml-auto">
              <Kbd>⌘K</Kbd>
            </span>
          </button>
          <button type="button" className="qm-iconbtn" onClick={cycleThemeMode} aria-label={themeLabel} title={themeLabel}>
            <ThemeIcon className="h-4 w-4" aria-hidden />
          </button>
          <Menu
            label="Account"
            trigger={<User className="h-4 w-4" aria-hidden />}
            items={[
              { label: "Preferences", icon: <Palette className="h-4 w-4 text-muted" aria-hidden />, onSelect: () => (window.location.hash = hrefFor("/system", "prefs")) },
              { label: "Setup guide", icon: <Compass className="h-4 w-4 text-muted" aria-hidden />, onSelect: openSetup },
              { label: "Restart the gateway…", icon: <Power className="h-4 w-4" aria-hidden />, onSelect: () => setRebootModal(true), danger: true },
              { label: "Sign out", icon: <LogOut className="h-4 w-4 text-muted" aria-hidden />, onSelect: () => void onLogout() },
            ]}
          />
        </div>
      </header>

      {/* Header (phone) */}
      <header className="sticky top-0 z-20 flex h-[calc(52px+env(safe-area-inset-top))] items-center gap-1 border-b border-rule bg-paper pl-4 pr-1 pt-[env(safe-area-inset-top)] lg:hidden">
        {activeView ? (
          <>
            <a href={hrefFor("/")} className="qm-touch -ml-3.5 grid h-11 w-11 place-items-center text-ink-2" aria-label="Back to Status">
              <ChevronLeft className="h-5 w-5" aria-hidden />
            </a>
            <button type="button" onClick={() => setViewsOpen(true)} className="flex min-h-11 min-w-0 items-center gap-1.5 text-md font-semibold tracking-[-0.01em]" aria-haspopup="dialog" aria-label={`${activeView.label}. Switch ${activeSection.label} view`}>
              <span className="truncate">{activeView.label}</span>
              <ChevronDown className="h-3.5 w-3.5 shrink-0 text-muted" aria-hidden />
            </button>
          </>
        ) : (
          <div className="flex min-h-11 items-center gap-2 text-md font-semibold tracking-[-0.01em]">
            <BrandMark />
            {activeSection.label}
          </div>
        )}
        <StatusChip aim={section === "/cellular" && activeView?.id === "align"} />
        <button type="button" onClick={() => setPaletteOpen(true)} className="qm-touch grid h-11 w-11 place-items-center text-ink-2" aria-label="Search views, settings and actions">
          <Search className="h-5 w-5" aria-hidden />
        </button>
      </header>

      <div className="min-w-0 lg:col-start-2">
        <Banners />
        <main id="main" tabIndex={-1} className="min-w-0 px-4 pb-[calc(var(--qm-tabbar-h)+env(safe-area-inset-bottom)+24px)] pt-4 focus:outline-none lg:px-8 lg:pb-12 lg:pt-6">
          <div className="max-w-[1160px]">{children}</div>
        </main>
      </div>

      {/* Tab bar (phone) */}
      <nav className="qm-tabbar fixed inset-x-0 bottom-0 z-30 grid h-[calc(60px+env(safe-area-inset-bottom))] grid-cols-5 border-t border-rule-strong bg-paper pb-[env(safe-area-inset-bottom)] lg:hidden" aria-label="Sections">
        {mobileTabs.map((sec) => (
          <a key={sec.route} href={hrefFor(sec.route)} className="qm-tab" aria-current={sec.route === section ? "page" : undefined}>
            <NavIcon name={sec.icon} />
            {sec.label}
          </a>
        ))}
        <button type="button" className="qm-tab" data-on={inMore ? "" : undefined} onClick={() => setMoreOpen(true)} aria-haspopup="dialog" aria-label={inMore ? `More, ${activeSection.label} is open` : "More"}>
          <Ellipsis aria-hidden />
          More
        </button>
      </nav>

      {/* Sibling views of the open section (phone) */}
      <Sheet open={viewsOpen} onClose={() => setViewsOpen(false)} title={activeSection.label}>
        <ul className="py-1">
          {activeSection.subs.map((v) => {
            const on = v.id === activeView?.id;
            return (
              <li key={v.id}>
                <a href={hrefFor(section, v.id)} onClick={() => setViewsOpen(false)} aria-current={on ? "page" : undefined} className={cn("relative block px-5 py-2.5", on && "bg-fill before:absolute before:bottom-2.5 before:left-0 before:top-2.5 before:w-0.5 before:bg-accent")}>
                  <span className={cn("block text-ink", on ? "font-semibold" : "font-[550]")}>{v.label}</span>
                  <span className="block text-xs text-muted">{v.hint}</span>
                </a>
              </li>
            );
          })}
        </ul>
      </Sheet>

      {/* More (phone) */}
      <Sheet open={moreOpen} onClose={() => setMoreOpen(false)} title="More">
        <div className="px-5 pb-2 pt-3">
          <button
            type="button"
            onClick={() => {
              setMoreOpen(false);
              setPaletteOpen(true);
            }}
            className="qm-input flex items-center gap-2 text-left !text-base text-muted"
          >
            <Search className="h-4 w-4" aria-hidden /> Search views, settings and actions
          </button>
          {moreSections.map((sec) => (
            <section key={sec.route} aria-label={sec.label} className="mt-4">
              <h3 className="qm-eyebrow">{sec.label}</h3>
              <ul className="mt-1.5 grid grid-cols-2 gap-x-4">
                {sec.subs.map((v) => {
                  const on = sec.route === section && v.id === activeView?.id;
                  return (
                    <li key={v.id} className="border-b border-rule">
                      <a href={hrefFor(sec.route, v.id)} onClick={() => setMoreOpen(false)} aria-current={on ? "page" : undefined} className={cn("flex min-h-11 items-center", on ? "font-semibold text-accent" : "text-ink")}>
                        {v.label}
                      </a>
                    </li>
                  );
                })}
              </ul>
            </section>
          ))}
          <section aria-label="Console" className="mt-4">
            <h3 className="qm-eyebrow">Console</h3>
            <div className="mt-2">
              <div className="mb-1 text-xs text-muted">Appearance</div>
              <SegmentedTabs ariaLabel="Appearance" stretch value={appearance} onChange={setAppearance} options={APPEARANCES.map((a) => ({ id: a.id, label: a.label }))} />
            </div>
            <div className="mt-3 flex flex-wrap gap-2">
              <Button
                className="flex-1"
                onClick={() => {
                  setMoreOpen(false);
                  openSetup();
                }}
              >
                <Compass className="h-4 w-4" aria-hidden /> Setup guide
              </Button>
              <Button
                className="flex-1"
                onClick={() => {
                  setMoreOpen(false);
                  void onLogout();
                }}
              >
                <LogOut className="h-4 w-4" aria-hidden /> Sign out
              </Button>
              <Button
                variant="danger"
                className="w-full"
                onClick={() => {
                  setMoreOpen(false);
                  setRebootModal(true);
                }}
              >
                <Power className="h-4 w-4" aria-hidden /> Restart the gateway…
              </Button>
            </div>
          </section>
        </div>
      </Sheet>

      <Suspense fallback={null}>
        {paletteLoaded && <CommandPalette open={paletteOpen} onClose={() => setPaletteOpen(false)} actions={actions} />}
        {setupOpen && <SetupWizard onClose={closeSetup} />}
        <SetupGate />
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
          <Button variant="danger" onClick={handleReboot} loading={rebooting}>
            {!rebooting && <Power className="h-4 w-4" aria-hidden />}
            {rebooting ? "Restarting…" : "Restart now"}
          </Button>
        </div>
      </Modal>

      {/* Last in the DOM so it stacks above any page dialog that is still open. */}
      <FailoverConfirmHost />
    </div>
  );
}
