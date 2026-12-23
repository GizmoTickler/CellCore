import React, { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { QueryErrorBanner } from "@/components/ui";
import { getLatency, getLinkwatch, saveLatencyConfig } from "@/lib/api";
import { formatWhen, NO_DATA } from "@/lib/format";
import { useToastStore } from "@/stores/toast-store";
import { navigate } from "@/stores/route-store";
import type { PingPoint } from "@/types/cellcore";
import { StatusPill, type PillTone } from "../OrbitalPrimitives";
import type { DockPanelProps } from "./ConsoleDock";

interface LatencyConfig {
  enabled: boolean;
  host: string;
  interval: number;
  keepAlive: boolean;
}

interface LinkwatchStatus {
  enabled: boolean;
  config: { pingTarget: string; pingInterval: number; pingFailures: number };
  runtime: { status: string; message: string; retry: number; currentLatency: number; timestamp: number };
}

const LW_TONE: Record<string, PillTone> = { healthy: "good", degraded: "warn", recovering: "warn", cooldown: "warn", failing: "bad" };

export function MonitorsPanel({ active }: DockPanelProps) {
  const qc = useQueryClient();
  const pushToast = useToastStore((s) => s.push);
  /** Only what the user changed, so a background refresh never overwrites typing. */
  const [draft, setDraft] = useState<Partial<LatencyConfig>>({});
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const latencyQ = useQuery({
    queryKey: ["dock-latency"],
    queryFn: () => getLatency<{ data: PingPoint[]; config: LatencyConfig }>("?window=realtime"),
    enabled: active,
    refetchInterval: active ? 10_000 : false,
  });
  const linkwatchQ = useQuery({
    queryKey: ["linkwatch", "dock"],
    queryFn: () => getLinkwatch<LinkwatchStatus>(),
    enabled: active,
    refetchInterval: active ? 10_000 : false,
  });

  const cfg = latencyQ.data?.config;
  const form = cfg ? { ...cfg, ...draft } : null;
  const dirty = Object.keys(draft).length > 0;
  const validInterval = form != null && Number.isInteger(form.interval) && form.interval >= 2 && form.interval <= 60;
  const last = latencyQ.data?.data.at(-1);
  const lw = linkwatchQ.data;

  function edit<K extends keyof LatencyConfig>(key: K, value: LatencyConfig[K]) {
    setDraft((d) => {
      const next = { ...d, [key]: value };
      if (cfg && cfg[key] === value) delete next[key];
      return next;
    });
  }

  async function save(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    setError(null);
    try {
      await saveLatencyConfig({ ...draft, ...(draft.host != null ? { host: draft.host.trim() } : {}) });
      await latencyQ.refetch();
      setDraft({});
      void qc.invalidateQueries({ queryKey: ["flight-latency"] });
      pushToast("Latency monitor saved", "success");
    } catch (err) {
      setError(err);
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="grid gap-3 lg:grid-cols-2">
      <form onSubmit={(e) => void save(e)} className="space-y-3 rounded-xl border border-rule bg-paper p-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="font-semibold text-ink">Latency monitor</h3>
          <StatusPill tone={!cfg?.enabled ? "neutral" : last?.ok ? "good" : last ? "bad" : "neutral"} dot>
            {!cfg ? NO_DATA : !cfg.enabled ? "Off" : last?.ok ? `${last.latency.toFixed(1)} ms` : last ? "No reply" : "Waiting"}
          </StatusPill>
        </div>
        <QueryErrorBanner error={latencyQ.error} onRetry={() => void latencyQ.refetch()} />
        <QueryErrorBanner title="Not saved" error={error} />
        {form && (
          <>
            <label className="flex items-center gap-2 text-ink">
              <input type="checkbox" className="og-check" checked={form.enabled} onChange={(e) => edit("enabled", e.target.checked)} />
              Ping continuously and record history
            </label>
            <label className="flex items-center gap-2 text-ink">
              <input type="checkbox" className="og-check" checked={form.keepAlive} disabled={!form.enabled} onChange={(e) => edit("keepAlive", e.target.checked)} />
              Keep the data session awake
            </label>
            <p className="text-[11px] text-muted">Pings every second instead, so it needs the continuous ping and ignores the interval below.</p>
            <div className="grid grid-cols-[1fr_7rem] gap-2">
              <label className="space-y-1">
                <span className="text-muted">Target</span>
                <input value={form.host} onChange={(e) => edit("host", e.target.value)} autoCapitalize="none" spellCheck={false} className="og-input font-mono" />
              </label>
              <label className="space-y-1">
                <span className="text-muted">Every (2–60 s)</span>
                <input
                  type="number"
                  min={2}
                  max={60}
                  disabled={form.enabled && form.keepAlive}
                  value={Number.isFinite(form.interval) ? form.interval : ""}
                  aria-invalid={!validInterval}
                  onChange={(e) => edit("interval", e.target.valueAsNumber)}
                  className="og-input font-mono"
                />
              </label>
            </div>
            <div className="flex justify-end gap-2">
              {dirty && (
                <button type="button" onClick={() => setDraft({})} className="og-btn og-btn-sm">
                  Discard
                </button>
              )}
              <button type="submit" disabled={!dirty || saving || !validInterval || !form.host.trim()} className="og-btn og-btn-primary og-btn-sm">
                {saving ? "Saving…" : "Save"}
              </button>
            </div>
          </>
        )}
      </form>

      <section className="space-y-3 rounded-xl border border-rule bg-paper p-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="font-semibold text-ink">LinkWatch recovery</h3>
          <StatusPill tone={lw?.enabled ? (LW_TONE[lw.runtime.status] ?? "neutral") : "neutral"} dot>
            {!lw ? NO_DATA : lw.enabled ? lw.runtime.status : "Off"}
          </StatusPill>
        </div>
        <QueryErrorBanner error={linkwatchQ.error} onRetry={() => void linkwatchQ.refetch()} />
        {lw && (
          <dl className="og-kv">
            <div>
              <dt>Last result</dt>
              <dd className="text-right">{lw.runtime.message || NO_DATA}</dd>
            </div>
            <div>
              <dt>Checked</dt>
              <dd>{formatWhen(lw.runtime.timestamp)}</dd>
            </div>
            <div>
              <dt>Latency</dt>
              <dd>{lw.runtime.currentLatency > 0 ? `${lw.runtime.currentLatency} ms` : NO_DATA}</dd>
            </div>
            <div>
              <dt>Recovery attempt</dt>
              <dd>{lw.runtime.retry}</dd>
            </div>
            <div>
              <dt>Rule</dt>
              <dd className="text-right">
                {lw.config.pingTarget} every {lw.config.pingInterval} s, act after {lw.config.pingFailures} misses
              </dd>
            </div>
          </dl>
        )}
        <div className="flex justify-end">
          <button type="button" onClick={() => navigate("/appliance", "linkwatch")} className="og-btn og-btn-sm">
            LinkWatch settings
          </button>
        </div>
      </section>
    </div>
  );
}
