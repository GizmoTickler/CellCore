import React, { Suspense, useEffect, useRef, useState } from "react";
import { Activity, ChevronDown, ChevronUp, FileText, Gauge, HeartPulse, Terminal, Wifi } from "lucide-react";
import { ErrorBoundary } from "@/boot/ErrorBoundary";
import { Skeleton } from "@/components/ui";
import { lazyPreload } from "@/lib/lazy-preload";
import { useLinkVerdict } from "@/lib/use-link-verdict";
import { cn } from "@/lib/utils";
import { clampDockHeight, DOCK_BAR_PX, DOCK_MIN_PX, maxDockHeight, useDockStore, type DockTab } from "@/stores/dock-store";
import { navigate, useRouteStore } from "@/stores/route-store";
import { useWsStore } from "@/stores/ws-store";
import { StatusPill } from "../OrbitalPrimitives";

const AtPanel = lazyPreload(() => import("./AtPanel").then((m) => ({ default: m.AtPanel })));
const EventsPanel = lazyPreload(() => import("./EventsPanel").then((m) => ({ default: m.EventsPanel })));
const LogsPanel = lazyPreload(() => import("./LogsPanel").then((m) => ({ default: m.LogsPanel })));
const SpeedtestPanel = lazyPreload(() => import("./SpeedtestPanel").then((m) => ({ default: m.SpeedtestPanel })));
const DiagPanel = lazyPreload(() => import("./DiagPanel").then((m) => ({ default: m.DiagPanel })));
const MonitorsPanel = lazyPreload(() => import("./MonitorsPanel").then((m) => ({ default: m.MonitorsPanel })));

export interface DockPanelProps {
  /** The panel is on screen: poll and fetch only while this is true. */
  active: boolean;
}

const TABS: Array<{ id: DockTab; label: string; short: string; icon: typeof Terminal; Panel: React.ComponentType<DockPanelProps> }> = [
  { id: "at", label: "AT Console", short: "AT", icon: Terminal, Panel: AtPanel },
  { id: "events", label: "Events", short: "Events", icon: Activity, Panel: EventsPanel },
  { id: "logs", label: "Logs", short: "Logs", icon: FileText, Panel: LogsPanel },
  { id: "speedtest", label: "Speed Test", short: "Speed", icon: Gauge, Panel: SpeedtestPanel },
  { id: "diag", label: "Ping & DNS", short: "Ping", icon: Wifi, Panel: DiagPanel },
  { id: "monitors", label: "Link Monitors", short: "Link", icon: HeartPulse, Panel: MonitorsPanel },
];

/**
 * Bottom console dock. The tool tabs are always on screen, so any tool is one tap away; the
 * panel above them resizes by dragging (or arrow keys on) its top edge and keeps each tool's
 * state while another is showing.
 */
export function ConsoleDock() {
  const open = useDockStore((s) => s.open);
  const tab = useDockStore((s) => s.tab);
  const height = useDockStore((s) => s.height);
  const show = useDockStore((s) => s.show);
  const closeDock = useDockStore((s) => s.close);
  const setHeight = useDockStore((s) => s.setHeight);
  const verdict = useLinkVerdict();
  const verdictPillTone = verdict.tone === "muted" ? "neutral" : verdict.tone;
  const stRunning = useWsStore((s) => Boolean(s.speedtest?.running));
  const stProgress = useWsStore((s) => s.speedtest?.progress ?? 0);

  // A tool mounts on first use and then stays mounted, so its output survives tab switches.
  const [visited, setVisited] = useState<ReadonlySet<DockTab>>(() => new Set());
  const [viewport, setViewport] = useState(() => window.innerHeight);
  const [dragPx, setDragPx] = useState<number | null>(null);
  const drag = useRef<{ y: number; h: number } | null>(null);
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const bodyPx = clampDockHeight(dragPx ?? height, viewport);

  useEffect(() => {
    if (open) setVisited((v) => (v.has(tab) ? v : new Set(v).add(tab)));
  }, [open, tab]);

  useEffect(() => {
    const onResize = () => setViewport(window.innerHeight);
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);

  // Page padding and toasts sit above the dock, whatever its height.
  useEffect(() => {
    document.documentElement.style.setProperty("--og-dock-h", open ? `${bodyPx}px` : "0px");
  }, [open, bodyPx]);

  function close() {
    closeDock();
    // Leave a #/…/tray link behind, so following it again reopens the dock.
    if (useRouteStore.getState().sub?.startsWith("tray-")) navigate("/");
  }

  function onTab(id: DockTab) {
    if (open && tab === id) close();
    else show(id);
  }

  function onTabKey(e: React.KeyboardEvent, i: number) {
    const last = TABS.length - 1;
    const next =
      e.key === "ArrowRight" ? (i === last ? 0 : i + 1) : e.key === "ArrowLeft" ? (i === 0 ? last : i - 1) : e.key === "Home" ? 0 : e.key === "End" ? last : null;
    if (next == null) return;
    e.preventDefault();
    tabRefs.current[next]?.focus();
    if (open) show(TABS[next].id);
  }

  function onGripKey(e: React.KeyboardEvent) {
    const next =
      e.key === "ArrowUp" ? bodyPx + 40 : e.key === "ArrowDown" ? bodyPx - 40 : e.key === "Home" ? DOCK_MIN_PX : e.key === "End" ? maxDockHeight() : null;
    if (next == null) return;
    e.preventDefault();
    setHeight(next);
  }

  function endDrag() {
    if (drag.current && dragPx != null) setHeight(dragPx);
    drag.current = null;
    setDragPx(null);
  }

  return (
    <section
      aria-label="Console dock"
      data-testid="console-dock"
      onKeyDown={(e) => {
        if (e.key !== "Escape" || !open || e.defaultPrevented) return;
        e.preventDefault();
        close();
        tabRefs.current[TABS.findIndex((t) => t.id === tab)]?.focus();
      }}
      className="og-bottom-mask pointer-events-none fixed inset-x-0 bottom-0 z-40 px-2 pt-2 pb-[max(0.5rem,env(safe-area-inset-bottom))] sm:px-4"
    >
      <div
        className="og-glass pointer-events-auto mx-auto max-w-[1600px] overflow-hidden rounded-2xl"
        // Opaque while open: page text must not show through behind the controls.
        style={open ? { background: "var(--og-surface-solid)" } : undefined}
      >
        {open && (
          <div
            role="separator"
            aria-orientation="horizontal"
            aria-label="Resize console"
            aria-valuemin={DOCK_MIN_PX}
            aria-valuemax={maxDockHeight(viewport)}
            aria-valuenow={bodyPx}
            tabIndex={0}
            onKeyDown={onGripKey}
            onDoubleClick={() => setHeight(bodyPx >= maxDockHeight() - 8 ? 360 : maxDockHeight())}
            onPointerDown={(e) => {
              drag.current = { y: e.clientY, h: bodyPx };
              e.currentTarget.setPointerCapture(e.pointerId);
            }}
            onPointerMove={(e) => {
              if (drag.current) setDragPx(drag.current.h + drag.current.y - e.clientY);
            }}
            onPointerUp={endDrag}
            onPointerCancel={endDrag}
            className="group flex h-6 cursor-ns-resize touch-none items-center justify-center -outline-offset-4"
          >
            <span aria-hidden className="h-1 w-12 rounded-full bg-rule-strong transition group-hover:bg-accent" />
          </div>
        )}

        {/* Tools stay mounted while collapsed so a running job keeps its output. */}
        {TABS.filter((t) => visited.has(t.id)).map((t) => {
          const active = open && tab === t.id;
          return (
            <div
              key={t.id}
              id={`dock-panel-${t.id}`}
              role="tabpanel"
              aria-labelledby={`dock-tab-${t.id}`}
              tabIndex={0}
              hidden={!active}
              style={{ height: bodyPx - 24 }}
              className="overflow-y-auto overscroll-contain px-3 pb-3 text-xs -outline-offset-2 sm:px-4"
            >
              <ErrorBoundary scope="view" resetKey={t.id}>
                <Suspense fallback={<Skeleton className="h-full" />}>
                  <t.Panel active={active} />
                </Suspense>
              </ErrorBoundary>
            </div>
          );
        })}

        <div
          data-testid="console-dock-bar"
          style={{ height: DOCK_BAR_PX }}
          className={cn("flex items-center gap-1 px-1.5 sm:px-3", open && "border-t border-rule")}
        >
          <div role="tablist" aria-label="Console tools" className="grid min-w-0 flex-1 grid-cols-6 gap-0.5 sm:flex sm:gap-1">
            {TABS.map((t, i) => {
              const Icon = t.icon;
              const active = open && tab === t.id;
              const running = t.id === "speedtest" && stRunning;
              return (
                <button
                  key={t.id}
                  ref={(el) => {
                    tabRefs.current[i] = el;
                  }}
                  id={`dock-tab-${t.id}`}
                  type="button"
                  role="tab"
                  aria-label={running ? `${t.label} ${stProgress}%` : t.label}
                  aria-selected={active}
                  aria-controls={visited.has(t.id) ? `dock-panel-${t.id}` : undefined}
                  tabIndex={tab === t.id ? 0 : -1}
                  onClick={() => onTab(t.id)}
                  onKeyDown={(e) => onTabKey(e, i)}
                  className={cn(
                    "inline-flex h-11 min-w-0 flex-col items-center justify-center gap-0.5 rounded-xl px-1 text-[11px] font-medium transition sm:h-9 sm:flex-row sm:gap-1.5 sm:px-2.5 sm:text-xs",
                    active ? "bg-accent text-on-accent" : "text-ink-2 hover:bg-fill hover:text-ink"
                  )}
                >
                  <Icon className="h-4 w-4 shrink-0 sm:h-3.5 sm:w-3.5" aria-hidden />
                  <span className="max-w-full truncate lg:hidden">{running ? `${stProgress}%` : t.short}</span>
                  <span className="hidden lg:inline">{running ? `${t.label} ${stProgress}%` : t.label}</span>
                </button>
              );
            })}
          </div>
          <StatusPill
            tone={verdictPillTone}
            dot
            data-testid="dock-verdict-pill"
            data-verdict-state={verdict.state}
            title={`${verdict.headline} — ${verdict.detail}`}
            className="!hidden md:!inline-flex"
          >
            {verdict.dockLabel}
          </StatusPill>
          <button
            type="button"
            onClick={() => (open ? close() : show())}
            aria-expanded={open}
            aria-label={open ? "Close console" : "Open console"}
            title={open ? "Close console (Esc)" : "Open console"}
            className="og-btn og-btn-ghost og-btn-sm !min-h-10 !min-w-8 !px-0 sm:!min-w-10"
          >
            {open ? <ChevronDown className="h-4 w-4" aria-hidden /> : <ChevronUp className="h-4 w-4" aria-hidden />}
          </button>
        </div>
      </div>
    </section>
  );
}
