import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Play, Square } from "lucide-react";
import { QueryErrorBanner } from "@/components/ui";
import { clearSpeedtestHistory, getSpeedtestHistory, getSpeedtestServers, startSpeedtest, stopSpeedtest } from "@/lib/api";
import { formatDateTime, formatMbps, fmtSigned, NO_DATA } from "@/lib/format";
import { loadSpeedtestPref, saveSpeedtestPref, type SpeedtestEngine } from "@/lib/speedtest-pref";
import { useWsStore } from "@/stores/ws-store";
import type { SpeedtestLiveState, SpeedtestRun } from "@/types/cellcore";
import { MetricTile, StatusPill } from "../OrbitalPrimitives";
import type { DockPanelProps } from "./ConsoleDock";
import { SpeedtestTrace } from "./SpeedtestTrace";

const ENGINES: Array<{ id: SpeedtestEngine; label: string }> = [
  { id: "cloudflare", label: "Cloudflare (HTTPS)" },
  { id: "cloudflare-http", label: "Cloudflare (HTTP, port 80)" },
  { id: "mlab", label: "M-Lab NDT7 (40 a day)" },
];

const PHASE: Record<string, string> = {
  idle: "Ready",
  starting: "Starting",
  servers: "Finding a server",
  ping: "Measuring latency",
  download: "Download",
  upload: "Upload",
  complete: "Complete",
  stopped: "Stopped",
  error: "Failed",
};

const ms = (v: number | null | undefined) => (v == null ? NO_DATA : v.toFixed(1));

/** Slowest to fastest second, or nothing for runs that did not record it. */
const range = (low: number | null | undefined, high: number | null | undefined) => (low == null || high == null ? undefined : `${formatMbps(low)}–${formatMbps(high)}`);

const rangeHint: typeof range = (low, high) => {
  const r = range(low, high);
  return r && `Range ${r}`;
};

/** The history record names the transport, not the menu choice: both Cloudflare variants are "native". */
const engineName = (e: string | null | undefined) => (e === "mlab" ? "M-Lab" : e === "native" || e?.startsWith("cloudflare") ? "Cloudflare" : (e ?? NO_DATA));

function RunRow({ run }: { run: SpeedtestRun }) {
  const facts: Array<[string, string]> = [
    ["Ping / jitter", `${ms(run.pingMs)} / ${ms(run.jitterMs)} ms`],
    ["Loaded latency down / up", `${ms(run.dlLatencyIqm)} / ${ms(run.ulLatencyIqm)} ms`],
    ["Packet loss", run.packetLoss == null ? NO_DATA : `${run.packetLoss.toFixed(1)}%`],
    ["Server", [run.serverName, run.serverLocation].filter(Boolean).join(", ") || NO_DATA],
    ["Provider", run.isp ?? NO_DATA],
    ["External IP", run.externalIp ?? NO_DATA],
  ];
  const [dl, ul] = [range(run.downloadLowMbps, run.downloadHighMbps), range(run.uploadLowMbps, run.uploadHighMbps)];
  if (dl || ul) facts.unshift(["Slowest–fastest second down / up", `${dl ?? NO_DATA} / ${ul ?? NO_DATA} Mbps`]);
  if (run.rf) {
    facts.push(
      ["Radio", `${run.rf.rat} ${run.rf.band}${run.rf.pci != null ? ` · PCI ${run.rf.pci}` : ""}`],
      ["Carriers", `${run.rf.caCount} · ${run.rf.caBandwidthMhz} MHz`],
      ["RSRP / SINR", `${fmtSigned(run.rf.rsrp)} dBm / ${fmtSigned(run.rf.sinr)} dB`]
    );
  }
  return (
    <li className="rounded-lg border border-rule bg-paper">
      <details>
        <summary className="tabular flex cursor-pointer flex-wrap items-center gap-x-3 gap-y-1 px-2.5 py-1.5">
          <span className="text-muted">{formatDateTime(run.ts)}</span>
          <span className="font-mono text-ink">
            ↓ {formatMbps(run.downloadMbps)} ↑ {formatMbps(run.uploadMbps)} Mbps
          </span>
          <span className="font-mono text-ink-2">{ms(run.pingMs)} ms</span>
          <span className="ml-auto inline-flex items-center gap-2 text-ink-2">
            {engineName(run.engine)}
            <StatusPill tone="neutral">Grade {run.bufferbloatGrade || NO_DATA}</StatusPill>
          </span>
        </summary>
        <dl className="grid grid-cols-1 gap-x-6 gap-y-0.5 border-t border-rule px-2.5 py-1.5 sm:grid-cols-2 lg:grid-cols-3">
          {facts.map(([k, v]) => (
            <div key={k} className="flex justify-between gap-3">
              <dt className="text-muted">{k}</dt>
              <dd className="min-w-0 break-words text-right font-mono text-ink-2">{v}</dd>
            </div>
          ))}
        </dl>
        {run.resultUrl?.startsWith("https://") && (
          <a href={run.resultUrl} target="_blank" rel="noreferrer noopener" className="block px-2.5 pb-1.5 text-accent-ink underline">
            Open result page
          </a>
        )}
      </details>
    </li>
  );
}

export function SpeedtestPanel({ active }: DockPanelProps) {
  const live = useWsStore((s) => s.speedtest);
  const history = useWsStore((s) => s.speedtestHistory);
  const [engine, setEngine] = useState<SpeedtestEngine>(() => loadSpeedtestPref().engine);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [askClear, setAskClear] = useState(false);

  // The daemon picks the server itself; this list only says which ones it would use.
  const serversQ = useQuery({
    queryKey: ["dock-speedtest-servers"],
    queryFn: () => getSpeedtestServers<{ servers: Array<{ id: number; engine: string; name: string; location: string }> }>(),
    enabled: active,
    staleTime: 600_000,
  });
  const historyQ = useQuery({
    queryKey: ["dock-speedtest-history"],
    // Into the shared store, which the WebSocket also updates when a run completes.
    queryFn: async () => {
      const res = await getSpeedtestHistory<{ live: SpeedtestLiveState; history: SpeedtestRun[] }>();
      useWsStore.setState({ speedtest: res.live, speedtestHistory: res.history });
      return res.history.length;
    },
    enabled: active,
  });

  const running = Boolean(live?.running);
  const candidates = (serversQ.data?.servers ?? []).filter((s) => s.engine === engine);
  const showLive = Boolean(live && live.phase !== "idle");

  async function act(fn: () => Promise<unknown>) {
    setBusy(true);
    setError(null);
    try {
      await fn();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-2.5">
      <div className="flex flex-wrap items-center gap-2">
        <select
          aria-label="Speedtest engine"
          value={engine}
          disabled={running}
          onChange={(e) => {
            const next = e.target.value as SpeedtestEngine;
            setEngine(next);
            saveSpeedtestPref({ engine: next });
          }}
          className="og-input !w-auto max-w-full"
        >
          {ENGINES.map((e) => (
            <option key={e.id} value={e.id}>
              {e.label}
            </option>
          ))}
        </select>
        {running ? (
          <button type="button" disabled={busy} onClick={() => void act(stopSpeedtest)} className="og-btn og-btn-danger">
            <Square className="h-3.5 w-3.5" aria-hidden /> Stop
          </button>
        ) : (
          <button type="button" disabled={busy} onClick={() => void act(() => startSpeedtest({ engine }))} className="og-btn og-btn-primary">
            <Play className="h-3.5 w-3.5" aria-hidden /> Start
          </button>
        )}
        <span className="min-w-0 text-muted">
          {serversQ.isLoading
            ? "Finding the nearest servers…"
            : candidates.length > 0
              ? `Server chosen automatically: ${candidates.map((c) => c.location || c.name).filter((x, i, a) => a.indexOf(x) === i).join(" · ")}`
              : "Server chosen automatically"}
          {engine !== "mlab" && ". A run at 1 Gbps uses about 2.7 GB of data."}
        </span>
      </div>

      <QueryErrorBanner title="Speedtest did not start" error={error} />
      {live?.phase === "error" && <QueryErrorBanner title="Speedtest failed" error={live.error ?? "The gateway gave no reason."} />}

      {showLive && live && (
        <div className="space-y-2 rounded-xl border border-rule bg-paper p-2.5">
          <div className="flex items-center gap-3">
            <StatusPill tone={running ? "accent" : live.phase === "error" ? "bad" : live.phase === "complete" ? "good" : "neutral"} dot>
              {PHASE[live.phase] ?? live.phase}
            </StatusPill>
            <div
              role="progressbar"
              aria-label="Speedtest progress"
              aria-valuemin={0}
              aria-valuemax={100}
              aria-valuenow={live.progress}
              className="og-meter flex-1"
              data-tone="accent"
              style={{ "--v": live.progress / 100 } as React.CSSProperties}
            >
              <i />
            </div>
            <span className="tabular font-mono text-ink-2">{live.progress}%</span>
          </div>
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
            <MetricTile label="Download" value={formatMbps(live.downloadMbps)} unit="Mbps" hint={rangeHint(live.downloadLowMbps, live.downloadHighMbps)} />
            <MetricTile label="Upload" value={formatMbps(live.uploadMbps)} unit="Mbps" hint={rangeHint(live.uploadLowMbps, live.uploadHighMbps)} />
            <MetricTile label="Ping" value={ms(live.pingMs)} unit="ms" hint={`Jitter ${ms(live.jitterMs)} ms`} />
            <MetricTile label="Loaded" value={`${ms(live.dlLatencyIqm)} / ${ms(live.ulLatencyIqm)}`} unit="ms" hint="Down / up" />
            <MetricTile label="Loss" value={live.packetLoss == null ? NO_DATA : live.packetLoss.toFixed(1)} unit="%" />
            <MetricTile label="Bufferbloat" value={live.bufferbloatGrade ?? NO_DATA} hint={live.serverLocation ?? live.serverName ?? undefined} />
          </div>
          <SpeedtestTrace samples={live.samples ?? []} />
        </div>
      )}

      <div className="flex items-center justify-between gap-2">
        <h3 className="font-semibold text-ink">Past runs</h3>
        {history.length > 0 &&
          (askClear ? (
            <span className="inline-flex items-center gap-1.5">
              <span className="text-bad-ink">Delete all {history.length} runs?</span>
              <button type="button" onClick={() => setAskClear(false)} className="og-btn og-btn-sm">
                Keep
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={() => {
                  setAskClear(false);
                  void act(async () => {
                    await clearSpeedtestHistory();
                    await historyQ.refetch();
                  });
                }}
                className="og-btn og-btn-danger og-btn-sm"
              >
                Delete
              </button>
            </span>
          ) : (
            <button type="button" onClick={() => setAskClear(true)} className="og-btn og-btn-ghost og-btn-sm">
              Clear history
            </button>
          ))}
      </div>
      <QueryErrorBanner error={historyQ.error} onRetry={() => void historyQ.refetch()} />
      {history.length === 0 ? (
        <p className="text-muted">No runs yet.</p>
      ) : (
        <ul className="space-y-1" aria-label="Past speedtest runs">
          {history.map((r) => (
            <RunRow key={r.id} run={r} />
          ))}
        </ul>
      )}
    </div>
  );
}
