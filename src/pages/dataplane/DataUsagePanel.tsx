import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { getDataUsageCycle, resetDataUsage, saveDataUsage, saveDataUsageAlerts } from "@/lib/api";
import { formatBytes, formatDayKey, formatPercent, gbToBytes, quotaBytesToGbField } from "@/lib/format";
import { QueryErrorBanner } from "@/components/ui";
import { InlineConfirmBox, MetricTile } from "@/components/shell/OrbitalPrimitives";
import type { UsageCycle } from "@/types/obs";
import { CheckField, Disclosure, Panel, Rows, TextField } from "./form";
import { intIn, rangeError, useAction, useDraft } from "./use-form";

const MIB = 1024 * 1024;
const REFRESH = ["data-usage-cycle", "data-usage"];
const RESET_WORD = "RESET-USAGE";

function toView(c: UsageCycle) {
  const { gb } = quotaBytesToGbField(c.quotaBytes);
  return {
    day: String(c.cycleDay),
    quota: gb == null ? "" : String(gb),
    thresholds: c.alerts.thresholdsEnabled,
    floor: String(Math.round(c.alerts.standbyFloorBytes / MIB)),
  };
}

export function DataUsagePanel() {
  const { busy, run } = useAction("Data usage change failed");
  const cycleQ = useQuery({ queryKey: ["data-usage-cycle"], queryFn: () => getDataUsageCycle<UsageCycle>() });
  const c = cycleQ.data;
  const source = useMemo(() => (c ? toView(c) : null), [c]);
  const { value: v, changedKeys, set, drop } = useDraft(source);
  const [confirmReset, setConfirmReset] = useState(false);
  const [phrase, setPhrase] = useState("");

  if (!c || !v) {
    return cycleQ.error ? (
      <QueryErrorBanner title="Data usage unavailable" error={cycleQ.error} onRetry={() => void cycleQ.refetch()} />
    ) : (
      <p className="text-xs text-muted">Loading data usage…</p>
    );
  }

  const has = (...keys: Array<keyof typeof v>) => keys.some((k) => changedKeys.includes(k));
  const quotaNum = Number(v.quota.trim());
  const quotaError = v.quota.trim() && !(Number.isFinite(quotaNum) && quotaNum > 0) ? "A number above 0, or empty for no cap" : undefined;
  const dayError = rangeError(v.day, 1, 31);
  const floorError = rangeError(v.floor, 0, 1_048_576);

  // Only the changed fields go out, so a value the daemon holds is never rewritten by rounding.
  const savePlan = () =>
    void run(
      "plan",
      () =>
        saveDataUsage({
          ...(has("day") ? { billingCycleDay: intIn(v.day, 1, 31) } : {}),
          ...(has("quota") ? { quotaBytes: v.quota.trim() ? gbToBytes(quotaNum) : null } : {}),
        }),
      "Data plan saved",
      REFRESH,
      () => drop(["day", "quota"])
    );
  const saveAlerts = () =>
    void run(
      "alerts",
      () =>
        saveDataUsageAlerts({
          ...(has("thresholds") ? { thresholdsEnabled: v.thresholds } : {}),
          ...(has("floor") ? { standbyFloorBytes: (intIn(v.floor, 0, 1_048_576) ?? 0) * MIB } : {}),
        }),
      "Usage alerts saved",
      REFRESH,
      () => drop(["thresholds", "floor"])
    );

  const prev = c.previousCycle;
  return (
    <div className="space-y-3">
      <QueryErrorBanner title="Data usage could not be refreshed" error={cycleQ.error} onRetry={() => void cycleQ.refetch()} />
      <div className="grid grid-cols-2 gap-2.5">
        <MetricTile label="This cycle" value={formatBytes(c.totalBytes)} hint={c.usedPct == null ? "No cap set" : `${formatPercent(c.usedPct)} of the plan`} />
        <MetricTile
          label="Projected"
          value={formatBytes(c.projectedBytes)}
          hint={c.projectedPct == null ? `${c.daysRemaining} days left` : `${formatPercent(c.projectedPct)}, ${c.daysRemaining} days left`}
          tone={(c.projectedPct ?? 0) >= 100 ? "warn" : "neutral"}
        />
      </div>
      <Rows
        items={[
          ["Cycle", `${formatDayKey(c.cycleStart)} to ${formatDayKey(c.cycleEnd)}`],
          ["Downloaded and uploaded", `${formatBytes(c.rxBytes)} / ${formatBytes(c.txBytes)}`],
          ["Today", formatBytes(c.today.rxBytes + c.today.txBytes)],
          ["Today while on standby", `${formatBytes(c.standby.todayBytes)}${c.standby.alertedToday ? " (alert sent)" : ""}`],
        ]}
      />
      <Disclosure title="Earlier usage and alerts sent">
        <Rows
          items={[
            ["Previous cycle", prev ? `${formatBytes(prev.totalBytes)} (${formatDayKey(prev.start)} to ${formatDayKey(prev.end)})` : null],
            ["Previous down and up", prev ? `${formatBytes(prev.rxBytes)} / ${formatBytes(prev.txBytes)}` : null],
            ["Since counting began", formatBytes(c.lifetime.rxBytes + c.lifetime.txBytes)],
            ["Lifetime down and up", `${formatBytes(c.lifetime.rxBytes)} / ${formatBytes(c.lifetime.txBytes)}`],
            ["Alerts sent this cycle", c.thresholdsFired.length ? c.thresholdsFired.map((t) => `${t}%`).join(", ") : "none"],
          ]}
        />
      </Disclosure>

      <Panel title="Plan">
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
          <TextField label="Billing day (1 to 31)" value={v.day} onChange={(day) => set({ day })} error={dayError} hint="Short months start on their last day" numeric />
          <TextField label="Monthly cap (GB)" value={v.quota} onChange={(quota) => set({ quota })} error={quotaError} placeholder="No cap" />
        </div>
        <div className="flex justify-end">
          <button type="button" disabled={busy != null || !has("day", "quota") || Boolean(dayError ?? quotaError)} onClick={savePlan} className="og-btn og-btn-primary og-btn-sm">
            {busy === "plan" ? "Saving…" : "Save plan"}
          </button>
        </div>
      </Panel>

      <Panel title="Alerts">
        <CheckField label={`Alert at ${(c.thresholds.length ? c.thresholds : [50, 80, 95, 100]).join(", ")}% of the cap`} checked={v.thresholds} onChange={(thresholds) => set({ thresholds })} />
        <TextField label="Alert when standby use passes (MiB per day)" value={v.floor} onChange={(floor) => set({ floor })} error={floorError} hint={`0 turns this alert off. Stored now: ${c.alerts.standbyFloorBytes ? formatBytes(c.alerts.standbyFloorBytes) : "off"}`} numeric />
        <div className="flex justify-end">
          <button type="button" disabled={busy != null || !has("thresholds", "floor") || Boolean(floorError)} onClick={saveAlerts} className="og-btn og-btn-sm">
            {busy === "alerts" ? "Saving…" : "Save alerts"}
          </button>
        </div>
      </Panel>

      {confirmReset ? (
        <InlineConfirmBox
          phrase={RESET_WORD}
          value={phrase}
          onChange={setPhrase}
          label="Clear the daily and monthly usage history?"
          busy={busy != null}
          onCancel={() => { setConfirmReset(false); setPhrase(""); }}
          onConfirm={() => void run("reset", () => resetDataUsage(), "Usage history cleared", REFRESH, () => { setConfirmReset(false); setPhrase(""); })}
        />
      ) : (
        <button type="button" onClick={() => setConfirmReset(true)} className="og-btn og-btn-danger og-btn-sm">Clear usage history</button>
      )}
    </div>
  );
}
