import { useQuery } from "@tanstack/react-query";
import { getLinkwatch, saveLinkwatch } from "@/lib/api";
import { formatWhen, NO_DATA } from "@/lib/format";
import { QueryErrorBanner } from "@/components/ui";
import { StatusPill, type PillTone } from "@/components/shell/OrbitalPrimitives";
import type { LinkwatchResponse } from "@/types/system";
import { Check, Disclosure, Info, NumField, SelectField, TextField, inRange, useAction, useDraft } from "./form";

const TONE: Record<string, PillTone> = { healthy: "good", degraded: "warn", failing: "bad", recovering: "warn", cooldown: "bad" };

export function LinkwatchPanel({ open }: { open: boolean }) {
  const q = useQuery({ queryKey: ["linkwatch"], queryFn: () => getLinkwatch<LinkwatchResponse>(), enabled: open, refetchInterval: 15_000 });
  const { act, busy } = useAction();
  const c = q.data?.config;
  const t = (v: unknown) => (v == null ? "" : String(v));
  const d = useDraft({
    enabled: Boolean(q.data?.enabled),
    pingTarget: t(c?.pingTarget),
    pingInterval: t(c?.pingInterval),
    pingFailures: t(c?.pingFailures),
    maxRetries: t(c?.maxRetries),
    connectionRefresh: Boolean(c?.connectionRefresh),
    autoSimFailover: Boolean(c?.autoSimFailover),
    preferredSimSlot: t(c?.preferredSimSlot ?? 0),
    simFailbackMins: t(c?.simFailbackMins),
    highLatencyMonitoring: Boolean(c?.highLatencyMonitoring),
    latencyCeiling: t(c?.latencyCeiling),
  });
  const v = d.v;
  const rt = q.data?.runtime;
  const valid =
    v.pingTarget.trim() !== "" &&
    inRange(v.pingInterval, 15, 3600) &&
    inRange(v.pingFailures, 1, 20) &&
    inRange(v.maxRetries, 1, 20) &&
    inRange(v.simFailbackMins, 1, 1440) &&
    inRange(v.latencyCeiling, 20, 2000);

  const save = () => {
    const sent = d.edits;
    void act(
      "lw",
      () =>
        saveLinkwatch({
          enabled: v.enabled,
          pingTarget: v.pingTarget.trim(),
          pingInterval: Number(v.pingInterval),
          pingFailures: Number(v.pingFailures),
          maxRetries: Number(v.maxRetries),
          connectionRefresh: v.connectionRefresh,
          autoSimFailover: v.autoSimFailover,
          preferredSimSlot: Number(v.preferredSimSlot),
          simFailbackMins: Number(v.simFailbackMins),
          highLatencyMonitoring: v.highLatencyMonitoring,
          latencyCeiling: Number(v.latencyCeiling),
        }),
      { ok: "LinkWatch saved", fail: "LinkWatch was not saved", keys: [["linkwatch"], ["tray-linkwatch"]], done: () => d.settle(sent) }
    );
  };

  return (
    <div className="space-y-3">
      <QueryErrorBanner title="LinkWatch unavailable" error={q.error} onRetry={() => void q.refetch()} />
      <div className="space-y-2 rounded-xl border border-rule bg-fill/50 p-3 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="font-semibold text-ink">Now</span>
          <StatusPill tone={q.data?.enabled ? (TONE[rt?.status ?? ""] ?? "neutral") : "neutral"} dot>
            {q.data ? (q.data.enabled ? rt?.status || NO_DATA : "Off") : NO_DATA}
          </StatusPill>
        </div>
        {rt?.message && <p className="break-words text-ink-2">{rt.message}</p>}
        <Info
          rows={[
            ["Latency", rt?.currentLatency ? `${rt.currentLatency} ms` : null],
            ["Recovery attempts", rt?.retry],
            ["Last probe", formatWhen(rt?.timestamp)],
          ]}
        />
      </div>
      {q.data && (
        <>
          <Check label="Watch the link and recover it automatically" checked={v.enabled} onChange={(x) => d.set("enabled", x)} />
          {v.enabled && !v.connectionRefresh && !v.autoSimFailover && (
            <p className="rounded-lg border border-warn/40 bg-warn-soft px-2.5 py-1.5 text-xs text-warn-ink">Nothing is recovered: choose the reconnect below, SIM failover, or both.</p>
          )}
          <TextField label="Probe target (IP or host name)" hint="A reply from 1.1.1.1 or 8.8.8.8 also counts as reachable, so one server that is down starts nothing." value={v.pingTarget} onChange={(x) => d.set("pingTarget", x)} />
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <NumField label="Probe every (seconds)" min={15} max={3600} value={v.pingInterval} onChange={(x) => d.set("pingInterval", x)} />
            <NumField label="Failed probes before recovery" min={1} max={20} value={v.pingFailures} onChange={(x) => d.set("pingFailures", x)} />
            <NumField label="Recovery attempts" min={1} max={20} value={v.maxRetries} onChange={(x) => d.set("maxRetries", x)} />
          </div>
          <Check
            label="Reconnect the data session, then the radio"
            hint="After the last attempt it goes on with a stronger step every 15 minutes."
            checked={v.connectionRefresh}
            onChange={(x) => d.set("connectionRefresh", x)}
          />
          <Disclosure title="SIM failover" note={v.autoSimFailover ? "On" : "Off"}>
            <Check label="Switch to the other SIM when recovery fails" hint="Also needed for the return to the preferred SIM." checked={v.autoSimFailover} onChange={(x) => d.set("autoSimFailover", x)} />
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <SelectField label="Preferred SIM" value={v.preferredSimSlot} onChange={(x) => d.set("preferredSimSlot", x)} options={[["0", "None, stay on the current SIM"], ["1", "SIM 1"], ["2", "SIM 2"]]} />
              <NumField label="Return to it after (minutes)" min={1} max={1440} value={v.simFailbackMins} onChange={(x) => d.set("simFailbackMins", x)} />
            </div>
          </Disclosure>
          <Disclosure title="High latency" note={v.highLatencyMonitoring ? "On" : "Off"}>
            <Check label="Report the link as degraded when latency is high" checked={v.highLatencyMonitoring} onChange={(x) => d.set("highLatencyMonitoring", x)} />
            <NumField label="Latency ceiling (ms)" min={20} max={2000} value={v.latencyCeiling} onChange={(x) => d.set("latencyCeiling", x)} />
          </Disclosure>
          <div className="flex justify-end gap-2">
            {d.dirty && <button type="button" onClick={d.reset} className="og-btn og-btn-sm">Discard changes</button>}
            <button type="button" disabled={busy != null || !valid} onClick={save} className="og-btn og-btn-primary og-btn-sm">
              {busy === "lw" ? "Saving…" : "Save LinkWatch"}
            </button>
          </div>
        </>
      )}
    </div>
  );
}
