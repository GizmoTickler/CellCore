import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { getFailover, saveFailoverConfig, setFailoverRole, triggerFailoverRecovery } from "@/lib/api";
import { formatAgo, formatBitrate, formatBytes, formatDateTime, formatDuration } from "@/lib/format";
import { QueryErrorBanner } from "@/components/ui";
import { InlineConfirmBox, StatusPill } from "@/components/shell/OrbitalPrimitives";
import { useReconnectStore } from "@/stores/reconnect-store";
import type { FailoverStatus } from "@/types/obs";
import { CheckField, Disclosure, Panel, Rows, TextField } from "./form";
import { intIn, rangeError, useAction, useDraft } from "./use-form";

const REFRESH = ["failover", "failover-status"];
export const FAILOVER_SOURCE = { hint: "Told by the router", throughput: "Traffic measured" } as const;

/** Bit rates are typed in kbit/s; the daemon stores bit/s. */
const FIELDS = {
  baselineBps: { label: "Traffic that counts as in use (kbit/s)", lo: 64, hi: 10_000_000, scale: 1000 },
  sustainSecs: { label: "For at least (seconds)", lo: 10, hi: 3600, scale: 1 },
  releaseSecs: { label: "Back to standby after quiet (seconds)", lo: 30, hi: 86_400, scale: 1 },
  hintTtlSecs: { label: "Router message stays valid (seconds)", lo: 60, hi: 3600, scale: 1 },
  activityPps: { label: "Light traffic (packets per second)", lo: 0, hi: 1_000_000, scale: 1, hint: "0 ignores packet rate" },
  activityMinBps: { label: "Least rate for light traffic (kbit/s)", lo: 0, hi: 10_000_000, scale: 1000 },
} as const;
type FieldKey = keyof typeof FIELDS;
const FIELD_KEYS = Object.keys(FIELDS) as FieldKey[];

type Recovery = "wan-restart" | "modem-reset" | "reboot";
const RECOVERY: Record<Recovery, { label: string; done: string; ask?: string; word?: string }> = {
  "wan-restart": { label: "Restart the WAN session", done: "WAN restart requested" },
  "modem-reset": { label: "Reset the modem radio", done: "Modem reset requested", word: "RESET", ask: "Turn the modem radio off and on again? The cellular link drops until it registers." },
  reboot: { label: "Reboot the gateway", done: "Reboot requested", word: "REBOOT", ask: "Reboot the whole gateway? Everything behind it goes offline for a few minutes." },
};

export function FailoverPanel() {
  const { busy, run } = useAction("Failover change failed");
  const foQ = useQuery({ queryKey: ["failover"], queryFn: () => getFailover<FailoverStatus>(), refetchInterval: 15_000 });
  const fo = foQ.data;
  const source = useMemo(
    () =>
      fo
        ? {
            throughputDetect: fo.config.throughputDetect,
            ...(Object.fromEntries(FIELD_KEYS.map((k) => [k, fo.config[k] == null ? "" : String(fo.config[k] / FIELDS[k].scale)])) as Record<FieldKey, string>),
          }
        : null,
    [fo]
  );
  const { value: v, changedKeys, dirty, set, reset } = useDraft(source);
  const [armed, setArmed] = useState<Recovery | null>(null);
  const [phrase, setPhrase] = useState("");
  const [output, setOutput] = useState<string | null>(null);

  if (!fo || !v) {
    return foQ.error ? (
      <QueryErrorBanner title="Failover status unavailable" error={foQ.error} onRetry={() => void foQ.refetch()} />
    ) : (
      <p className="text-xs text-muted">Loading failover status…</p>
    );
  }

  const fieldError = (k: FieldKey) => (changedKeys.includes(k) ? rangeError(v[k], FIELDS[k].lo, FIELDS[k].hi) : undefined);
  const invalid = FIELD_KEYS.some((k) => fieldError(k));

  const save = () => {
    const body: Record<string, unknown> = {};
    if (changedKeys.includes("throughputDetect")) body.throughputDetect = v.throughputDetect;
    for (const k of FIELD_KEYS) if (changedKeys.includes(k)) body[k] = (intIn(v[k], FIELDS[k].lo, FIELDS[k].hi) ?? 0) * FIELDS[k].scale;
    void run("config", () => saveFailoverConfig(body), "Failover detection saved", REFRESH, reset);
  };

  const recover = (action: Recovery) =>
    void run(
      `recover-${action}`,
      () => triggerFailoverRecovery(action),
      (res) => {
        const text = typeof res.output === "string" ? res.output.trim() : "";
        setOutput(text || "The daemon accepted the request without a message.");
        if (action === "reboot") {
          useReconnectStore.getState().begin({ title: "Restarting the gateway", detail: "The console reconnects when the gateway is back." });
        }
        return { title: RECOVERY[action].done };
      },
      ["dataplane-status", ...REFRESH],
      () => { setArmed(null); setPhrase(""); }
    );

  const last = fo.lastEpisode;
  const role = fo.hint?.role ?? null;
  return (
    <div className="space-y-3">
      <QueryErrorBanner title="Failover status could not be refreshed" error={foQ.error} onRetry={() => void foQ.refetch()} />
      <Panel title="Now" aside={<StatusPill tone={fo.active ? "warn" : "good"} dot>{fo.active ? "Carrying traffic" : "Standby"}</StatusPill>}>
        <Rows
          items={[
            ["Decided by", fo.source ? FAILOVER_SOURCE[fo.source] : null],
            ["Since", fo.since > 0 ? formatDateTime(fo.since) : null],
            ["Average traffic", formatBitrate(fo.avgBps)],
            ["Average packets", fo.avgPps == null ? null : `${Math.round(fo.avgPps).toLocaleString("en-US")} per second`],
            ["Router message", fo.hint ? `${fo.hint.role}, ${formatAgo(fo.hint.ageSecs)}${fo.hint.fresh ? "" : " (expired)"}` : "none"],
            ["This failover", fo.episode ? `${formatBytes(fo.episode.bytes)} since ${formatDateTime(fo.episode.startedAt)}` : null],
            ["Last failover", last ? `${formatDateTime(last.startedAt)}, ${formatDuration(last.durationSecs)}, ${formatBytes(last.bytes)}` : null],
            ["Last one decided by", last ? FAILOVER_SOURCE[last.source] : null],
            ["Failovers so far", fo.episodesTotal],
          ]}
        />
        {fo.deferredRebootAt != null && (
          <p className="rounded-lg border border-warn/40 bg-warn-soft px-2.5 py-1.5 text-warn-ink">
            A scheduled restart was put off at {formatDateTime(fo.deferredRebootAt)} and follows after 10 minutes back in standby. Turn the restart schedule off to cancel it.
          </p>
        )}
      </Panel>

      <Panel title="Set the role by hand">
        <p className="text-muted">Tells the gateway whether it carries traffic, as the upstream router would. It expires after {formatDuration(fo.config.hintTtlSecs)}.</p>
        <div className="flex flex-wrap gap-1.5">
          {([["active", "Active"], ["standby", "Standby"]] as const).map(([r, label]) => (
            <button
              key={r}
              type="button"
              aria-pressed={role === r && Boolean(fo.hint?.fresh)}
              disabled={busy != null}
              onClick={() => void run(`role-${r}`, () => setFailoverRole(r), `Role set to ${r}`, REFRESH)}
              className={`og-btn og-btn-sm ${role === r && fo.hint?.fresh ? "og-btn-primary" : ""}`}
            >
              {label}
            </button>
          ))}
          <button type="button" disabled={busy != null || !fo.hint} onClick={() => void run("role-clear", () => setFailoverRole("clear"), "Role cleared", REFRESH)} className="og-btn og-btn-sm">
            Clear
          </button>
        </div>
      </Panel>

      <Panel title="Detection">
        <CheckField label="Detect failover from measured traffic" hint="Used when the router has not said anything recently." checked={v.throughputDetect} onChange={(throughputDetect) => set({ throughputDetect })} />
        <Disclosure title="Detection limits">
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
            {FIELD_KEYS.map((k) => {
              const f = FIELDS[k];
              return <TextField key={k} label={f.label} value={v[k]} onChange={(x) => set({ [k]: x })} error={fieldError(k)} hint={"hint" in f ? f.hint : `${f.lo.toLocaleString("en-US")} to ${f.hi.toLocaleString("en-US")}`} numeric />;
            })}
          </div>
        </Disclosure>
        <div className="flex justify-end gap-1.5">
          {dirty && <button type="button" disabled={busy != null} onClick={reset} className="og-btn og-btn-ghost og-btn-sm">Discard</button>}
          <button type="button" disabled={busy != null || !dirty || invalid} onClick={save} className="og-btn og-btn-primary og-btn-sm">{busy === "config" ? "Saving…" : "Save detection"}</button>
        </div>
      </Panel>

      <Panel title="Recovery">
        <p className="text-muted">The same steps the upstream router can ask for, from least to most disruptive.</p>
        <div className="flex flex-wrap gap-1.5">
          {(Object.keys(RECOVERY) as Recovery[]).map((a) => (
            <button
              key={a}
              type="button"
              disabled={busy != null || armed != null}
              onClick={() => { if (RECOVERY[a].word) { setPhrase(""); setArmed(a); } else recover(a); }}
              className={`og-btn og-btn-sm ${RECOVERY[a].word ? "og-btn-danger" : ""}`}
            >
              {RECOVERY[a].label}
            </button>
          ))}
        </div>
        {armed && (
          <InlineConfirmBox
            phrase={RECOVERY[armed].word ?? ""}
            value={phrase}
            onChange={setPhrase}
            label={RECOVERY[armed].ask ?? ""}
            confirmLabel={RECOVERY[armed].label}
            busy={busy != null}
            onCancel={() => setArmed(null)}
            onConfirm={() => recover(armed)}
          />
        )}
        {output && (
          <div role="status" className="rounded-lg border border-rule bg-raised/70 p-2.5">
            <div className="text-muted">Answer from the gateway</div>
            <div className="mt-1 whitespace-pre-wrap break-all font-mono text-[11px] text-ink">{output}</div>
          </div>
        )}
      </Panel>
    </div>
  );
}
