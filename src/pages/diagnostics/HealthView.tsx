import { RefreshCw } from "lucide-react";
import { useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch } from "../../lib/api";
import { resetAll, useDraft } from "../../lib/draft";
import { cn } from "../../lib/utils";
import { useObsStore } from "../../stores/obs-store";
import { useToastStore } from "../../stores/toast-store";
import { Button, Card, CardHeader, Cols, EmptyState, Field, Input, KV, KVGrid, LoadError, Select, Skeleton, StateWord, Switch } from "../../components/ui";
import { EventRow } from "../../components/obs";
import { GroupHeading, Verdict } from "../network/VpnParts";
import { DASH, errMsg, type HeaderFn, type Tone } from "./shared";

interface HealthResp {
  checks: Array<{ label: string; ok: boolean; detail: string }>;
  passed: number;
  total: number;
}

interface LinkWatchResp {
  enabled: boolean;
  config: {
    pingTarget: string;
    pingInterval: number;
    pingFailures: number;
    maxRetries: number;
    connectionRefresh: boolean;
    autoSimFailover: boolean;
    preferredSimSlot?: number;
    simFailbackMins?: number;
    highLatencyMonitoring: boolean;
    latencyCeiling: number;
  };
  runtime: { status: string; message: string; retry: number; currentLatency: number };
}

const RECOVERY_EVENT_TYPES = new Set([
  "quecwatch_recovery",
  "cell_lock_bypassed",
  "modem_ssr",
  "r10_action",
  "radio_reverted",
  "safe_mode",
]);

function runtimeTone(status: string | undefined, enabled: boolean): Tone {
  if (!enabled) return "muted";
  const s = (status ?? "").toLowerCase();
  if (s === "healthy" || s === "ok" || s === "monitoring") return "good";
  if (/fail|error|down|lost|dead/.test(s)) return "bad";
  if (!s) return "muted";
  return "warn";
}

export function HealthView({ header }: { header: HeaderFn }) {
  const qc = useQueryClient();
  const push = useToastStore((s) => s.push);
  const [busy, setBusy] = useState<string | null>(null);
  const recentEvents = useObsStore((s) => s.recent);

  const healthQuery = useQuery({
    queryKey: ["diag-health"],
    queryFn: () => apiFetch<HealthResp>("/api/v1/diagnostics/health"),
    refetchInterval: 15000,
  });

  const qwQuery = useQuery({
    queryKey: ["diag-quecwatch"],
    queryFn: () => apiFetch<LinkWatchResp>("/api/v1/diagnostics/quecwatch"),
    refetchInterval: 10000,
  });

  // Drafts: the 10 s runtime poll (and the first load) never overwrite what you're typing.
  const qwCfg = qwQuery.data?.config;
  const [qwTarget, setQwTarget, targetD] = useDraft(qwCfg ? qwCfg.pingTarget || "8.8.8.8" : null, "8.8.8.8");
  const [qwInterval, setQwInterval, intervalD] = useDraft(qwCfg ? String(qwCfg.pingInterval ?? 60) : null, "60");
  const [qwFailures, setQwFailures, failuresD] = useDraft(qwCfg ? String(qwCfg.pingFailures ?? 3) : null, "3");
  const [qwMaxRetries, setQwMaxRetries, retriesD] = useDraft(qwCfg ? String(qwCfg.maxRetries ?? 5) : null, "5");
  const [qwConnRefresh, setQwConnRefresh, connRefreshD] = useDraft(qwCfg ? Boolean(qwCfg.connectionRefresh) : null, true);
  const [qwAutoSim, setQwAutoSim, autoSimD] = useDraft(qwCfg ? Boolean(qwCfg.autoSimFailover) : null, false);
  const [qwPrefSim, setQwPrefSim, prefSimD] = useDraft(
    qwCfg?.preferredSimSlot != null ? String(qwCfg.preferredSimSlot) : null,
    "0"
  );
  const [qwFailbackMins, setQwFailbackMins, failbackD] = useDraft(
    qwCfg?.simFailbackMins != null ? String(qwCfg.simFailbackMins) : null,
    "30"
  );
  const [qwHighLat, setQwHighLat, highLatD] = useDraft(
    qwCfg ? Boolean(qwCfg.highLatencyMonitoring) : null,
    false
  );
  const [qwLatCeiling, setQwLatCeiling, latCeilingD] = useDraft(
    qwCfg ? String(qwCfg.latencyCeiling ?? 150) : null,
    "150"
  );

  const allDrafts = [
    targetD,
    intervalD,
    failuresD,
    retriesD,
    connRefreshD,
    autoSimD,
    prefSimD,
    failbackD,
    highLatD,
    latCeilingD,
  ];

  const settingsDirty =
    qwCfg != null &&
    ((qwTarget.trim() || "8.8.8.8") !== (qwCfg.pingTarget || "8.8.8.8") ||
      (Number(qwInterval) || 60) !== (qwCfg.pingInterval ?? 60) ||
      (Number(qwFailures) || 3) !== (qwCfg.pingFailures ?? 3) ||
      (Number(qwMaxRetries) || 5) !== (qwCfg.maxRetries ?? 5) ||
      qwConnRefresh !== Boolean(qwCfg.connectionRefresh) ||
      qwAutoSim !== Boolean(qwCfg.autoSimFailover) ||
      Number(qwPrefSim) !== (qwCfg.preferredSimSlot ?? 0) ||
      (Number(qwFailbackMins) || 30) !== (qwCfg.simFailbackMins ?? 30) ||
      qwHighLat !== Boolean(qwCfg.highLatencyMonitoring) ||
      (Number(qwLatCeiling) || 150) !== (qwCfg.latencyCeiling ?? 150));

  async function saveLinkWatch(enabled: boolean, reason: "toggle" | "save") {
    setBusy(reason);
    try {
      await apiFetch("/api/v1/diagnostics/quecwatch", {
        method: "POST",
        body: JSON.stringify({
          enabled,
          pingTarget: qwTarget.trim() || "8.8.8.8",
          pingInterval: Math.max(15, Math.min(3600, Number(qwInterval) || 60)),
          pingFailures: Math.max(1, Math.min(20, Number(qwFailures) || 3)),
          maxRetries: Math.max(1, Math.min(20, Number(qwMaxRetries) || 5)),
          connectionRefresh: qwConnRefresh,
          autoSimFailover: qwAutoSim,
          preferredSimSlot: Math.max(0, Math.min(2, Number(qwPrefSim) || 0)),
          simFailbackMins: Math.max(1, Math.min(1440, Number(qwFailbackMins) || 30)),
          highLatencyMonitoring: qwHighLat,
          latencyCeiling: Math.max(20, Math.min(2000, Number(qwLatCeiling) || 150)),
        }),
      });
      await qc.invalidateQueries({ queryKey: ["diag-quecwatch"] });
      resetAll(...allDrafts);
      push(
        reason === "toggle"
          ? `LinkWatch ${enabled ? "enabled" : "disabled"}`
          : "LinkWatch settings saved",
        "success"
      );
    } catch (e) {
      push("LinkWatch update failed", "error", errMsg(e, "LinkWatch error"));
    } finally {
      setBusy(null);
    }
  }

  const recoveryEvents = useMemo(
    () => recentEvents.filter((e) => RECOVERY_EVENT_TYPES.has(e.type)).slice(0, 12),
    [recentEvents]
  );

  const h = healthQuery.data;
  const passed = h?.passed ?? 0;
  const total = h?.total ?? 4;
  const failing = (h?.checks ?? []).filter((c) => !c.ok);
  const loading = healthQuery.isLoading;
  const healthFailed = healthQuery.isError && !h;
  const verdictTone: Exclude<Tone, "info"> =
    loading || healthFailed
      ? "muted"
      : failing.length === 0 && passed === total
        ? "good"
        : passed === 0
          ? "bad"
          : "warn";
  const headline = loading
    ? "Checking the link…"
    : healthFailed
      ? "Health checks unavailable"
      : verdictTone === "good"
        ? "Everything looks healthy"
        : `${total - passed} check${total - passed === 1 ? "" : "s"} need${total - passed === 1 ? "s" : ""} attention`;

  const qw = qwQuery.data;
  const qwEnabled = Boolean(qw?.enabled);
  const rt = qw?.runtime;
  const rtTone = runtimeTone(rt?.status, qwEnabled);

  const activeStage = !qwEnabled ? -1 : (rt?.retry ?? 0) === 0 ? 0 : Math.min(4, rt?.retry ?? 0);

  // The recovery ladder, in the order LinkWatch climbs it. Built from the draft so it previews edits.
  const ladder = [
    {
      title: "Check the connection",
      detail: `Pings ${qwTarget || "8.8.8.8"} every ${qwInterval || 60} s. Recovery starts after ${qwFailures || 3} missed replies in a row${qwHighLat ? `, or replies slower than ${qwLatCeiling || 150} ms` : ""}.`,
      enabled: qwEnabled,
    },
    {
      title: "Reconnect the data session",
      detail: "Asks the modem for a fresh data session. The radio stays registered, so this takes a few seconds.",
      enabled: qwEnabled && qwConnRefresh,
    },
    {
      title: "Restart the radio",
      detail: "Turns the modem radio off and on again so it re-registers with the network.",
      enabled: qwEnabled && qwConnRefresh,
    },
    {
      title: "Lift a cell lock",
      detail: "If you pinned the modem to one cell and that cell has stopped answering, the lock is lifted for a while.",
      enabled: qwEnabled && qwConnRefresh,
    },
    {
      title: "Switch SIM",
      detail: qwAutoSim
        ? `Moves to the other SIM slot${Number(qwPrefSim) > 0 ? `, and returns to SIM ${qwPrefSim} after ${qwFailbackMins || 30} min` : ""}.`
        : "Off. The radio restart is the last step.",
      enabled: qwEnabled && qwAutoSim,
    },
  ];

  const statusWord = qwQuery.isLoading ? "Loading" : !qwEnabled ? "Not watching" : rt?.status ? rt.status.charAt(0).toUpperCase() + rt.status.slice(1) : "Starting";
  const qwFailed = qwQuery.isError && !qw;
  const fetching = healthQuery.isFetching || qwQuery.isFetching;

  return (
    <>
      {header(
        <Button
          loading={fetching}
          onClick={() => {
            void healthQuery.refetch();
            void qwQuery.refetch();
          }}
        >
          {!fetching && <RefreshCw className="h-4 w-4" aria-hidden />}
          Refresh
        </Button>
      )}

      <Cols first>
        {/* ── Is the link healthy right now ── */}
        <section>
          <CardHeader title="Link health" meta="Checked every 15 s" />
          {healthFailed ? (
            <LoadError title="Could not load the health checks" error={healthQuery.error} onRetry={() => void healthQuery.refetch()} />
          ) : loading ? (
            <div className="space-y-3" aria-busy="true">
              <Skeleton className="h-7 w-64 max-w-full" />
              {[0, 1, 2, 3].map((i) => (
                <Skeleton key={i} className="h-10" />
              ))}
            </div>
          ) : (
            <>
              <Verdict tone={verdictTone} title={headline}>
                {passed} of {total} checks pass.
                {failing.length > 0 ? " The failing checks are listed first." : ""}
              </Verdict>
              <ul className="mt-4 border-t border-rule">
                {[...failing, ...(h?.checks ?? []).filter((c) => c.ok)].map((c) => (
                  <li key={c.label} className="flex items-baseline gap-3 border-b border-rule py-2.5 last:border-0">
                    <div className="min-w-0 flex-1">
                      <div className="font-[550] text-ink">{c.label}</div>
                      <div className="mt-0.5 break-words text-xs text-muted">{c.detail}</div>
                    </div>
                    <StateWord tone={c.ok ? "good" : "bad"}>{c.ok ? "Pass" : "Fail"}</StateWord>
                  </li>
                ))}
                {(h?.checks ?? []).length === 0 && <li className="py-3 text-sm text-muted">The gateway reported no checks.</li>}
              </ul>
            </>
          )}
        </section>

        {/* ── The watchdog ── */}
        <section>
          <CardHeader
            title="LinkWatch"
            subtitle="A watchdog on the gateway. It pings a host on the internet and, when replies stop, works through the recovery steps below."
            meta="Automatic recovery"
          />
          {qwFailed ? (
            <LoadError title="Could not load LinkWatch" error={qwQuery.error} onRetry={() => void qwQuery.refetch()} />
          ) : qwQuery.isLoading ? (
            <div className="space-y-3" aria-busy="true">
              <Skeleton className="h-7 w-48" />
              <Skeleton className="h-24" />
            </div>
          ) : (
            <>
              <Verdict tone={rtTone === "info" ? "muted" : rtTone} title={statusWord}>
                {rt?.message || (qwEnabled ? "Watching the connection." : "Turn LinkWatch on to have the gateway recover a stalled connection by itself.")}
              </Verdict>
              <KVGrid className="mt-4" flush>
                <KV label="Last reply">{rt?.currentLatency ? `${rt.currentLatency} ms` : DASH}</KV>
                <KV label="Recovery attempts">
                  {rt?.retry ?? 0} of {qw?.config?.maxRetries ?? DASH}
                </KV>
                <KV label="Pings">{qw?.config?.pingTarget || DASH}</KV>
                <KV label="Every">{qw?.config?.pingInterval ? `${qw.config.pingInterval} s` : DASH}</KV>
              </KVGrid>
              <div className="mt-4 border-t border-rule pt-4">
                <Switch
                  label="Watch the connection"
                  description="Takes effect at once. Unsaved settings below are kept."
                  checked={qwEnabled}
                  onChange={(next) => void saveLinkWatch(next, "toggle")}
                  disabled={busy != null || !qw}
                />
              </div>
            </>
          )}
        </section>
      </Cols>

      <Cols>
        {/* ── What it does, in order ── */}
        <section>
          <CardHeader title="Recovery steps" meta={activeStage < 0 ? "LinkWatch is off" : activeStage === 0 ? "Watching" : `On step ${activeStage + 1} of 5`} />
          <ol className="border-t border-rule">
            {ladder.map((s, i) => {
              const current = activeStage === i;
              return (
                <li key={s.title} aria-current={current ? "step" : undefined} className="flex gap-3 border-b border-rule py-3 last:border-0">
                  <span className={cn("qm-fig qm-fig-cell w-5 shrink-0 pt-px", current ? "text-ink" : "text-muted")}>{i + 1}</span>
                  <div className={cn("min-w-0 flex-1", !s.enabled && "text-muted")}>
                    <div className={cn("font-[550]", s.enabled ? "text-ink" : "text-muted")}>{s.title}</div>
                    <p className={cn("mt-0.5 text-xs", s.enabled ? "text-ink-2" : "text-muted")}>{s.detail}</p>
                  </div>
                  <StateWord tone={current ? (i === 0 ? "good" : "warn") : "muted"} hollow={!current}>
                    {current ? (i === 0 ? "Watching" : "Running") : s.enabled ? "Ready" : "Off"}
                  </StateWord>
                </li>
              );
            })}
          </ol>
        </section>

        <section>
          <CardHeader title="Recent recoveries" meta={recoveryEvents.length > 0 ? `${recoveryEvents.length} shown` : undefined} />
          {recoveryEvents.length > 0 ? (
            <div className="border-t border-rule">
              {recoveryEvents.map((e) => (
                <EventRow key={e.id} event={e} />
              ))}
            </div>
          ) : (
            <EmptyState className="!py-0" title="No recoveries recently" hint="When LinkWatch reconnects, restarts the radio or switches SIM, it is listed here." />
          )}
        </section>
      </Cols>

      {/* ── Settings ── */}
      <Card>
        <CardHeader title="LinkWatch settings" meta={settingsDirty ? "Unsaved changes" : undefined} />
        {qwFailed ? (
          <LoadError title="Could not load LinkWatch settings" error={qwQuery.error} onRetry={() => void qwQuery.refetch()} />
        ) : (
          <>
            <GroupHeading className="!mt-0">Checking</GroupHeading>
            <Field label="Host to ping" hint="An address that always answers, such as a public DNS server." htmlFor="lw-target" edited={targetD.dirty}>
              <Input id="lw-target" value={qwTarget} onChange={(e) => setQwTarget(e.target.value)} className="font-mono" placeholder="8.8.8.8" autoCapitalize="off" spellCheck={false} />
            </Field>
            <Field label="Check every" hint="15 to 3600 seconds." htmlFor="lw-interval" edited={intervalD.dirty}>
              <UnitInput id="lw-interval" unit="s" min={15} max={3600} value={qwInterval} onChange={setQwInterval} />
            </Field>
            <Field label="Missed replies before recovery" hint="1 to 20 in a row." htmlFor="lw-failures" edited={failuresD.dirty}>
              <UnitInput id="lw-failures" unit="replies" min={1} max={20} value={qwFailures} onChange={setQwFailures} />
            </Field>
            <Field label="Treat slow replies as missed" hint="Useful when the link stays up but becomes unusable." edited={highLatD.dirty}>
              <Switch ariaLabel="Treat slow replies as missed" checked={qwHighLat} onChange={setQwHighLat} />
            </Field>
            <Field label="Slow means longer than" hint="20 to 2000 ms." htmlFor="lw-ceiling" edited={latCeilingD.dirty}>
              <UnitInput id="lw-ceiling" unit="ms" min={20} max={2000} value={qwLatCeiling} onChange={setQwLatCeiling} disabled={!qwHighLat} />
            </Field>

            <GroupHeading>Recovering</GroupHeading>
            <Field label="Recovery attempts" hint="How many times to try before giving up until the next check. 1 to 20." htmlFor="lw-retries" edited={retriesD.dirty}>
              <UnitInput id="lw-retries" unit="tries" min={1} max={20} value={qwMaxRetries} onChange={setQwMaxRetries} />
            </Field>
            <Field label="Reconnect and restart the radio" hint="Steps 2 to 4. Each interrupts the connection for a few seconds." edited={connRefreshD.dirty}>
              <Switch ariaLabel="Reconnect and restart the radio" checked={qwConnRefresh} onChange={setQwConnRefresh} />
            </Field>
            <Field label="Switch SIM as a last step" hint="Needs a second SIM in the other slot." edited={autoSimD.dirty}>
              <Switch ariaLabel="Switch SIM as a last step" checked={qwAutoSim} onChange={setQwAutoSim} />
            </Field>
            <Field label="Preferred SIM" hint="The SIM to return to once it works again." htmlFor="lw-prefsim" edited={prefSimD.dirty}>
              <Select id="lw-prefsim" value={qwPrefSim} onChange={(e) => setQwPrefSim(e.target.value)} disabled={!qwAutoSim}>
                <option value="0">None, stay on the working SIM</option>
                <option value="1">SIM 1</option>
                <option value="2">SIM 2</option>
              </Select>
            </Field>
            <Field label="Return to it after" hint="1 to 1440 minutes on the other SIM." htmlFor="lw-failback" edited={failbackD.dirty}>
              <UnitInput id="lw-failback" unit="min" min={1} max={1440} value={qwFailbackMins} onChange={setQwFailbackMins} disabled={!qwAutoSim || qwPrefSim === "0"} />
            </Field>

            <div className="mt-4 flex flex-wrap gap-2">
              <Button variant="primary" onClick={() => void saveLinkWatch(qwEnabled, "save")} disabled={busy != null || !settingsDirty} loading={busy === "save"}>
                Save settings
              </Button>
              <Button variant="ghost" onClick={() => resetAll(...allDrafts)} disabled={busy != null || !settingsDirty}>
                Discard
              </Button>
            </div>
          </>
        )}
      </Card>
    </>
  );
}

/** A number with its unit after the box, so the label never has to carry "(s)". */
function UnitInput({ id, unit, value, onChange, min, max, disabled }: { id: string; unit: string; value: string; onChange: (v: string) => void; min: number; max: number; disabled?: boolean }) {
  return (
    <div className="flex items-center gap-2">
      <Input id={id} type="number" inputMode="numeric" min={min} max={max} value={value} onChange={(e) => onChange(e.target.value)} disabled={disabled} className="qm-fig !w-28" />
      <span className="text-sm text-muted">{unit}</span>
    </div>
  );
}
