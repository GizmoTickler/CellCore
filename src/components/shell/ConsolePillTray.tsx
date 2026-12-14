import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Activity, ChevronDown, ChevronUp, Gauge, Play, Square, Terminal, Wifi, XCircle } from "lucide-react";
import {
  cancelDiagJob,
  classifyAtCommand,
  clearSpeedtestHistory,
  getDiagJob,
  getEvents,
  getLatency,
  getLinkwatch,
  getSpeedtestHistory,
  getSpeedtestServers,
  getSystemLogs,
  saveLatencyConfig,
  sendAtCommand,
  startDiagJob,
  startSpeedtest,
  stopSpeedtest,
  type AtClassification,
} from "@/lib/api";
import { cn } from "@/lib/utils";
import { loadSpeedtestPref, saveSpeedtestPref, type SpeedtestEngine } from "@/lib/speedtest-pref";
import { useToastStore } from "@/stores/toast-store";
import { useWsStore } from "@/stores/ws-store";
import { QueryErrorBanner } from "@/components/ui";
import { StatusPill } from "./OrbitalPrimitives";

export type TrayTab = "at" | "events" | "speedtest" | "diag";

const TABS: Array<{ id: TrayTab; label: string; shortLabel: string; icon: typeof Terminal }> = [
  { id: "at", label: "AT / QMI Console", shortLabel: "AT", icon: Terminal },
  { id: "events", label: "RF Events & Syslog", shortLabel: "Logs", icon: Activity },
  { id: "speedtest", label: "Inline Speedtest", shortLabel: "Speed", icon: Gauge },
  { id: "diag", label: "Ping / MTR & LinkWatch", shortLabel: "Diag", icon: Wifi },
];

export function ConsolePillTray({
  open,
  activeTab,
  onToggle,
  onSelectTab,
}: {
  open: boolean;
  activeTab: TrayTab;
  onToggle: () => void;
  onSelectTab: (tab: TrayTab) => void;
}) {
  const pushToast = useToastStore((s) => s.push);
  const servingRat = useWsStore((s) => s.modem?.serving?.rat ?? null);
  const stLive = useWsStore((s) => s.speedtest);

  // AT / QMI state
  const [atCmd, setAtCmd] = useState('AT+QENG="servingcell"');
  const [atClass, setAtClass] = useState<AtClassification | null>(null);
  const [atConfirm, setAtConfirm] = useState(false);
  const [atLog, setAtLog] = useState<Array<{ cmd: string; res: string; status: string }>>([]);
  const [atBusy, setAtBusy] = useState(false);

  // Events / Syslog state
  const [logMode, setLogMode] = useState<"events" | "syslog">("events");
  const eventsQ = useQuery({
    queryKey: ["tray-events"],
    queryFn: () => getEvents<{ events?: Array<{ ts?: number; type?: string; kind?: string; title?: string; summary?: string }> }>("?limit=30"),
    enabled: open && activeTab === "events" && logMode === "events",
  });
  const logsQ = useQuery({
    queryKey: ["tray-logs"],
    queryFn: () => getSystemLogs<{ lines?: string[]; logs?: string[] }>("?source=cellcore&lines=40"),
    enabled: open && activeTab === "events" && logMode === "syslog",
  });

  // Speedtest state
  const [engine, setEngine] = useState<SpeedtestEngine>(() => loadSpeedtestPref().engine);
  const [serverId, setServerId] = useState<string>("");
  const serversQ = useQuery({
    queryKey: ["tray-speedtest-servers"],
    queryFn: () => getSpeedtestServers<{ servers?: Array<{ id?: number | string; engine?: string; name?: string; location?: string }> }>(),
    enabled: open && activeTab === "speedtest",
  });
  const historyQ = useQuery({
    queryKey: ["tray-speedtest-history"],
    queryFn: () =>
      getSpeedtestHistory<{
        runs?: Array<{ id?: string; engine?: string; downloadMbps?: number; uploadMbps?: number; pingMs?: number; bufferbloatGrade?: string }>;
        history?: Array<{ id?: string; engine?: string; downloadMbps?: number; uploadMbps?: number; pingMs?: number; bufferbloatGrade?: string; grade?: string }>;
      }>(),
    enabled: open && activeTab === "speedtest",
  });

  // Diag job + LinkWatch + Latency state
  const [diagTool, setDiagTool] = useState<"ping" | "traceroute" | "nslookup">("ping");
  const [diagTarget, setDiagTarget] = useState("1.1.1.1");
  const [diagJobId, setDiagJobId] = useState<string | null>(null);
  const [diagOutput, setDiagOutput] = useState("");
  const [diagRunning, setDiagRunning] = useState(false);

  const linkwatchQ = useQuery({
    queryKey: ["tray-linkwatch"],
    queryFn: () =>
      getLinkwatch<{
        enabled?: boolean;
        config?: { pingTarget?: string };
        runtime?: { status?: string; state?: string; failures?: number };
      }>(),
    enabled: open && activeTab === "diag",
  });
  const latencyQ = useQuery({
    queryKey: ["tray-latency"],
    queryFn: () =>
      getLatency<{
        config?: { enabled?: boolean; host?: string; interval?: number; keepAlive?: boolean };
      }>(),
    enabled: open && activeTab === "diag",
  });

  useEffect(() => {
    if (!open || activeTab !== "at" || !atCmd.trim()) return;
    const t = window.setTimeout(() => {
      classifyAtCommand(atCmd.trim())
        .then((c) => {
          setAtClass(c);
          setAtConfirm(false);
        })
        .catch(() => setAtClass(null));
    }, 250);
    return () => window.clearTimeout(t);
  }, [open, activeTab, atCmd]);

  useEffect(() => {
    if (!diagJobId || !diagRunning) return;
    const t = window.setInterval(async () => {
      try {
        const j = await getDiagJob<{ running?: boolean; done?: boolean; output?: string }>(diagJobId);
        if (typeof j.output === "string") setDiagOutput(j.output);
        if (j.done || j.running === false) setDiagRunning(false);
      } catch {
        setDiagRunning(false);
      }
    }, 1000);
    return () => window.clearInterval(t);
  }, [diagJobId, diagRunning]);

  async function onSendAt(e: React.FormEvent) {
    e.preventDefault();
    const cmd = atCmd.trim();
    if (!cmd) return;
    setAtBusy(true);
    try {
      const res = await sendAtCommand(cmd, 12, atConfirm);
      setAtLog((prev) => [{ cmd, res: res.response || res.status, status: res.status }, ...prev.slice(0, 14)]);
      setAtConfirm(false);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (msg.includes("428") || atClass?.class === "dangerous") {
        setAtConfirm(true);
      }
      pushToast("AT command failed", "error", msg);
    } finally {
      setAtBusy(false);
    }
  }

  async function onRunDiag() {
    setDiagOutput("");
    setDiagRunning(true);
    try {
      const res = await startDiagJob({ tool: diagTool, host: diagTarget.trim() || "1.1.1.1", count: 4 });
      const id = String(res.id ?? res.jobId ?? "");
      if (id) setDiagJobId(id);
      else setDiagRunning(false);
    } catch (err) {
      setDiagRunning(false);
      pushToast("Diagnostic failed", "error", err instanceof Error ? err.message : String(err));
    }
  }

  async function onCancelDiag() {
    if (!diagJobId) return;
    try {
      await cancelDiagJob(diagJobId);
      setDiagRunning(false);
      pushToast("Diagnostic job cancelled", "info");
    } catch (err) {
      pushToast("Could not cancel job", "error", err instanceof Error ? err.message : String(err));
    }
  }

  return (
    <div className="og-bottom-mask pointer-events-none fixed inset-x-0 bottom-0 z-40 px-2 pt-2 pb-[max(0.5rem,env(safe-area-inset-bottom))] sm:px-4">
      <div className="og-glass pointer-events-auto mx-auto max-w-[1600px] overflow-hidden rounded-2xl">
        {/* Persistent 52px Pill Bar */}
        <div className="flex h-[52px] items-center justify-between gap-2 px-2.5 sm:px-3">
          {/* Desktop 4-tab pill bar */}
          <div className="no-scrollbar hidden items-center gap-1 overflow-x-auto sm:flex">
            {TABS.map((t) => {
              const Icon = t.icon;
              const active = open && activeTab === t.id;
              return (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => {
                    onSelectTab(t.id);
                    if (!open) onToggle();
                  }}
                  className={cn(
                    "inline-flex h-8 shrink-0 items-center gap-1.5 rounded-xl px-2.5 text-xs font-medium transition",
                    active ? "bg-accent text-on-accent" : "text-ink-2 hover:bg-fill"
                  )}
                >
                  <Icon className="h-3.5 w-3.5" aria-hidden />
                  <span>{t.label}</span>
                </button>
              );
            })}
          </div>

          {/* Mobile (<640px) non-clipping compact bar / 4-column expanded tab strip */}
          {!open ? (
            <button
              type="button"
              onClick={onToggle}
              className="inline-flex min-w-0 flex-1 items-center gap-1.5 rounded-xl px-1.5 py-1.5 text-left text-xs font-medium text-ink transition hover:bg-fill sm:hidden"
            >
              <Terminal className="h-3.5 w-3.5 shrink-0 text-accent" aria-hidden />
              <span className="truncate">Console, Speedtest &amp; Logs</span>
            </button>
          ) : (
            <div className="grid flex-1 grid-cols-4 gap-1 sm:hidden">
              {TABS.map((t) => {
                const Icon = t.icon;
                const active = activeTab === t.id;
                return (
                  <button
                    key={t.id}
                    type="button"
                    title={t.label}
                    onClick={() => onSelectTab(t.id)}
                    className={cn(
                      "inline-flex h-8 min-w-0 items-center justify-center gap-1 rounded-xl px-1 text-[11px] font-medium transition",
                      active ? "bg-accent text-on-accent" : "text-ink-2 hover:bg-fill"
                    )}
                  >
                    <Icon className="h-3 w-3 shrink-0" aria-hidden />
                    <span className="truncate">{t.shortLabel}</span>
                  </button>
                );
              })}
            </div>
          )}

          <div className="flex shrink-0 items-center gap-1.5 sm:gap-2">
            {!open && (
              <StatusPill tone="neutral" mono className="!px-2 !py-0.5 text-[10px] sm:hidden">
                {servingRat ?? "—"}
              </StatusPill>
            )}
            <span className="hidden font-mono text-[11px] text-muted md:inline">
              QRTR: {servingRat ?? "—"}
            </span>
            <button
              type="button"
              onClick={onToggle}
              aria-expanded={open}
              aria-label={open ? "Collapse Tray" : "Expand AT & RF Tray"}
              className="og-btn og-btn-sm !px-2 sm:!px-2.5"
            >
              <span className="hidden sm:inline">{open ? "Collapse Tray" : "Expand AT & RF Tray"}</span>
              {open ? <ChevronDown className="h-3.5 w-3.5" aria-hidden /> : <ChevronUp className="h-3.5 w-3.5" aria-hidden />}
            </button>
          </div>
        </div>

        {/* 220px Expandable Drawer */}
        {open && (
          <div className="h-[220px] overflow-y-auto border-t border-rule px-3.5 py-3 text-xs">
            {activeTab === "at" && (
              <div className="space-y-2.5">
                <form onSubmit={onSendAt} className="flex flex-wrap items-center gap-2">
                  <input
                    type="text"
                    value={atCmd}
                    onChange={(e) => setAtCmd(e.target.value)}
                    aria-label="AT command input"
                    className="og-input flex-1 font-mono min-w-[200px]"
                  />
                  {atClass && (
                    <StatusPill tone={atClass.class === "read" ? "good" : atClass.class === "caution" ? "warn" : "bad"}>
                      {atClass.class === "read" ? "Safe Read-Only" : atClass.class === "caution" ? "Mutating" : "Dangerous 428 Confirm"}
                    </StatusPill>
                  )}
                  {atClass?.class === "dangerous" && (
                    <label className="inline-flex items-center gap-1.5 text-[11px] text-bad-ink">
                      <input type="checkbox" checked={atConfirm} onChange={(e) => setAtConfirm(e.target.checked)} />
                      Confirm
                    </label>
                  )}
                  <button type="submit" disabled={atBusy} className="og-btn og-btn-primary og-btn-sm">
                    Send
                  </button>
                </form>
                <div className="space-y-1.5 font-mono text-[11px]">
                  {atLog.length === 0 ? (
                    <div className="text-muted">AF_QIPCRTR native indications active (~0 unwatched AT/min). Issue an AT command above.</div>
                  ) : (
                    atLog.map((item, idx) => (
                      <div key={idx} className="rounded-lg border border-rule bg-paper/70 p-2">
                        <div className="text-accent-ink">&gt; {item.cmd}</div>
                        <pre className="mt-1 whitespace-pre-wrap text-ink-2">{item.res}</pre>
                      </div>
                    ))
                  )}
                </div>
              </div>
            )}

            {activeTab === "events" && (
              <div className="space-y-2">
                <div className="flex items-center gap-2">
                  <button type="button" onClick={() => setLogMode("events")} className={cn("og-btn og-btn-sm", logMode === "events" && "og-btn-primary")}>
                    RF Events
                  </button>
                  <button type="button" onClick={() => setLogMode("syslog")} className={cn("og-btn og-btn-sm", logMode === "syslog" && "og-btn-primary")}>
                    Daemon Syslog
                  </button>
                </div>
                {eventsQ.error && <QueryErrorBanner error={eventsQ.error} onRetry={() => void eventsQ.refetch()} />}
                {logsQ.error && <QueryErrorBanner error={logsQ.error} onRetry={() => void logsQ.refetch()} />}
                {logMode === "events" ? (
                  <div className="space-y-1 font-mono text-[11px]">
                    {(eventsQ.data?.events ?? []).slice(0, 12).map((ev, i) => (
                      <div key={i} className="flex items-center gap-2 rounded bg-paper/60 px-2 py-1">
                        <span className="text-accent-ink">[{ev.type ?? ev.kind ?? "event"}]</span>
                        <span className="truncate text-ink-2">{ev.title ?? ev.summary ?? JSON.stringify(ev)}</span>
                      </div>
                    ))}
                  </div>
                ) : (
                  <pre className="whitespace-pre-wrap rounded-lg bg-paper/70 p-2 font-mono text-[11px] text-ink-2">
                    {(logsQ.data?.lines ?? logsQ.data?.logs ?? ["No daemon log lines yet."]).slice(-20).join("\n")}
                  </pre>
                )}
              </div>
            )}

            {activeTab === "speedtest" && (
              <div className="space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <select
                      aria-label="Speedtest engine"
                      value={engine}
                      onChange={(e) => {
                        const next = e.target.value as SpeedtestEngine;
                        setEngine(next);
                        setServerId("");
                        saveSpeedtestPref({ engine: next });
                      }}
                      className="og-input !w-auto"
                    >
                      <option value="cloudflare">Cloudflare HTTPS :443</option>
                      <option value="mlab">M-Lab NDT7 (40/day cap)</option>
                    </select>
                    <select
                      aria-label="Speedtest server"
                      value={serverId}
                      onChange={(e) => setServerId(e.target.value)}
                      className="og-input !w-auto font-mono text-xs"
                    >
                      <option value="">Auto nearest server</option>
                      {(serversQ.data?.servers ?? [])
                        .filter((sv) => !sv.engine || sv.engine === engine)
                        .map((sv) => (
                          <option key={String(sv.id)} value={String(sv.id)}>
                            {sv.name ?? "Edge"} {sv.location ? `(${sv.location})` : ""}
                          </option>
                        ))}
                    </select>
                    <button
                      type="button"
                      onClick={() =>
                        void startSpeedtest({
                          engine,
                          ...(serverId ? { serverId: Number(serverId) } : {}),
                        }).catch((e) => pushToast("Speedtest error", "error", String(e)))
                      }
                      className="og-btn og-btn-primary og-btn-sm"
                    >
                      <Play className="h-3.5 w-3.5" aria-hidden /> Start
                    </button>
                    <button
                      type="button"
                      onClick={() => void stopSpeedtest().catch((e) => pushToast("Stop failed", "error", String(e)))}
                      className="og-btn og-btn-sm"
                    >
                      <Square className="h-3.5 w-3.5" aria-hidden /> Stop
                    </button>
                  </div>
                  <button
                    type="button"
                    onClick={() => void clearSpeedtestHistory().then(() => historyQ.refetch()).catch((e) => pushToast("Clear failed", "error", String(e)))}
                    className="og-btn og-btn-ghost og-btn-sm"
                  >
                    Clear History
                  </button>
                </div>
                {stLive?.running && (
                  <div className="tabular rounded-lg border border-accent/40 bg-accent-soft px-3 py-2 text-ink">
                    Live ({stLive.phase ?? "running"}): DL {stLive.downloadMbps?.toFixed(1) ?? "—"} Mbps · UL {stLive.uploadMbps?.toFixed(1) ?? "—"} Mbps · Ping {stLive.pingMs?.toFixed(1) ?? "—"} ms
                  </div>
                )}
                <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                  {(historyQ.data?.runs ?? historyQ.data?.history ?? []).slice(0, 4).map((h, i) => {
                    const grade = h.bufferbloatGrade ?? (typeof (h as { grade?: string }).grade === "string" ? (h as { grade?: string }).grade : "—");
                    return (
                      <div key={h.id ?? i} className="tabular flex items-center justify-between rounded-lg border border-rule bg-paper/60 px-2.5 py-1.5">
                        <span className="font-medium text-ink">{h.engine ?? "cloudflare"}</span>
                        <span className="font-mono text-ink-2">
                          ↓{h.downloadMbps?.toFixed(1) ?? "—"} ↑{h.uploadMbps?.toFixed(1) ?? "—"} Mbps · {grade}
                        </span>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            {activeTab === "diag" && (
              <div className="space-y-2.5">
                <div className="flex flex-wrap items-center gap-2">
                  <select
                    aria-label="Diagnostic tool"
                    value={diagTool}
                    onChange={(e) => setDiagTool(e.target.value as "ping" | "traceroute" | "nslookup")}
                    className="og-input !w-auto"
                  >
                    <option value="ping">Ping</option>
                    <option value="traceroute">Traceroute / MTR</option>
                    <option value="nslookup">DNS Lookup</option>
                  </select>
                  <input
                    type="text"
                    value={diagTarget}
                    onChange={(e) => setDiagTarget(e.target.value)}
                    aria-label="Diagnostic target host"
                    className="og-input !w-48 font-mono"
                  />
                  <button type="button" disabled={diagRunning} onClick={() => void onRunDiag()} className="og-btn og-btn-primary og-btn-sm">
                    Run
                  </button>
                  {diagRunning && diagJobId && (
                    <button type="button" onClick={() => void onCancelDiag()} className="og-btn og-btn-danger og-btn-sm">
                      <XCircle className="h-3.5 w-3.5" aria-hidden /> Cancel Job
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => {
                      const cur = Boolean(latencyQ.data?.config?.keepAlive);
                      void saveLatencyConfig({ keepAlive: !cur })
                        .then(() => latencyQ.refetch())
                        .catch((e) => pushToast("Keepalive update failed", "error", String(e)));
                    }}
                    className="og-btn og-btn-sm"
                  >
                    Keepalive: {latencyQ.data?.config?.keepAlive ? "ON" : "OFF"}
                  </button>
                  <StatusPill tone={linkwatchQ.data?.enabled ? "good" : "neutral"}>
                    LinkWatch:{" "}
                    {linkwatchQ.data?.enabled
                      ? linkwatchQ.data.runtime?.status ?? linkwatchQ.data.runtime?.state ?? "Armed"
                      : "Idle"}
                  </StatusPill>
                </div>
                {diagOutput && (
                  <pre className="max-h-28 overflow-auto whitespace-pre-wrap rounded-lg bg-paper/70 p-2 font-mono text-[11px] text-ink-2">
                    {diagOutput}
                  </pre>
                )}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
