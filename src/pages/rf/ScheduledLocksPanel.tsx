import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Clock, ShieldAlert, ShieldCheck, TimerReset } from "lucide-react";
import { MetricTile, StatusPill, StudioCard } from "@/components/shell/OrbitalPrimitives";
import { QueryErrorBanner, Switch } from "@/components/ui";
import { applyCellLock, getCellLock } from "@/lib/api";
import { NO_DATA } from "@/lib/format";
import { useRevertStore } from "@/stores/revert-store";
import { useToastStore } from "@/stores/toast-store";

interface CellLockScheduleResp {
  lteRaw?: string;
  nr5gRaw?: string;
  bypassed?: boolean;
  inForce?: boolean;
  cellLockDeadmanEnabled?: boolean;
  cellLockDeadmanSecs?: number;
  schedule?: {
    enabled?: boolean;
    startTime?: string;
    endTime?: string;
    lteLock?: string;
    nr5gLock?: string;
    nrArfcnLock?: string[];
    ltePersist?: boolean;
    nr5gPersist?: boolean;
    deadmanEnabled?: boolean;
    deadmanSecs?: number;
    bypassed?: boolean;
  };
}

interface SchedDraft {
  scheduleEnabled?: boolean;
  startTime?: string;
  endTime?: string;
  cellLockDeadmanEnabled?: boolean;
  deadmanSecs?: string;
}

export function ScheduledLocksPanel({ onOpenLockSheet }: { onOpenLockSheet?: () => void }) {
  const qc = useQueryClient();
  // Edits lie over the daemon's values, so a refetch never resets them.
  const [draft, setDraft] = useState<SchedDraft>({});
  const [saving, setSaving] = useState(false);

  const lockQ = useQuery({
    queryKey: ["cell-lock-state"],
    queryFn: () => getCellLock<CellLockScheduleResp>(),
    staleTime: 15_000,
  });

  const d = lockQ.data;
  const saved = {
    scheduleEnabled: d?.schedule?.enabled,
    startTime: d?.schedule?.startTime,
    endTime: d?.schedule?.endTime,
    cellLockDeadmanEnabled: d?.cellLockDeadmanEnabled,
    cellLockDeadmanSecs: d?.cellLockDeadmanSecs,
  };
  const schedEnabled = draft.scheduleEnabled ?? saved.scheduleEnabled ?? false;
  const startTime = draft.startTime ?? saved.startTime ?? "";
  const endTime = draft.endTime ?? saved.endTime ?? "";
  const deadmanEnabled = draft.cellLockDeadmanEnabled ?? saved.cellLockDeadmanEnabled ?? false;
  const deadmanSecs = draft.deadmanSecs ?? (saved.cellLockDeadmanSecs != null ? String(saved.cellLockDeadmanSecs) : "");
  const edit = (patch: SchedDraft) => setDraft((cur) => ({ ...cur, ...patch }));

  // The same live state the keep-or-revert bar shows.
  const defaultConfirm = useRevertStore((s) => s.defaultSecs);
  const pending = useRevertStore((s) => s.pending);
  const lastRevert = useRevertStore((s) => s.last);
  const sched = lockQ.data?.schedule;
  const bypassed = Boolean(lockQ.data?.bypassed ?? sched?.bypassed);
  const channels = sched?.nrArfcnLock ?? [];
  const nothingSaved = Boolean(sched) && !sched?.nr5gLock && !sched?.lteLock && channels.length === 0;
  const neverRuns = schedEnabled && startTime !== "" && startTime === endTime;
  // Saved is not the same as active: say which it is.
  const lockHint = (saved: boolean, persist: boolean | undefined) =>
    !saved ? undefined : bypassed ? "Lifted for now" : lockQ.data?.inForce === false ? "Waits for its schedule" : persist ? "Active · survives a restart" : "Active · ends with a restart";

  async function onSaveSchedule() {
    const secsNum = Math.round(Number(deadmanSecs));
    if (!Number.isFinite(secsNum) || secsNum < 1 || secsNum > 86400) {
      useToastStore.getState().push("Invalid dead-man timer", "error", "Enter 1 to 86400 seconds.");
      return;
    }
    if (!/^\d{2}:\d{2}$/.test(startTime) || !/^\d{2}:\d{2}$/.test(endTime)) {
      useToastStore.getState().push("Invalid schedule window", "error", "Times must use HH:MM (24-hour).");
      return;
    }
    const next: Record<string, unknown> = { scheduleEnabled: schedEnabled, startTime, endTime, cellLockDeadmanEnabled: deadmanEnabled, cellLockDeadmanSecs: secsNum };
    const changed = Object.fromEntries(Object.entries(next).filter(([k, v]) => v !== (saved as Record<string, unknown>)[k]));
    // The handler reads times only next to one of its switches.
    if (("startTime" in changed || "endTime" in changed) && !("scheduleEnabled" in changed)) changed.scheduleEnabled = schedEnabled;
    if (Object.keys(changed).length === 0) {
      setDraft({});
      return;
    }
    setSaving(true);
    try {
      await applyCellLock(changed);
      await qc.invalidateQueries({ queryKey: ["cell-lock-state"] });
      setDraft({});
      useToastStore.getState().push("Cell-lock schedule & dead-man guard saved", "success");
    } catch (e) {
      useToastStore.getState().push("Save schedule failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setSaving(false);
    }
  }

  return (
    <StudioCard
      title="Scheduled Cell Locks & Dead-Man Revert"
      subtitle="Time-windowed PCI lock activation with automatic dead-man release and keep-or-revert safety guard"
      badge={
        <div className="flex items-center gap-1.5">
          {bypassed && (
            <StatusPill tone="warn" dot>
              <ShieldAlert className="h-3 w-3" aria-hidden />
              Bypassed by Guard
            </StatusPill>
          )}
          <StatusPill tone={schedEnabled ? "accent" : "neutral"} mono>
            <Clock className="h-3 w-3" aria-hidden />
            {!d ? NO_DATA : schedEnabled ? `${startTime}–${endTime}` : "All day"}
          </StatusPill>
        </div>
      }
      action={
        onOpenLockSheet && (
          <button type="button" onClick={onOpenLockSheet} className="og-btn og-btn-sm">
            Edit PCI Lock
          </button>
        )
      }
    >
      {lockQ.error && (
        <QueryErrorBanner
          title="Schedule / revert query error"
          error={lockQ.error}
          onRetry={() => {
            void lockQ.refetch();
          }}
          className="mb-3"
        />
      )}

      <div className="mb-3 grid grid-cols-2 gap-2 sm:grid-cols-4">
        <MetricTile
          label="5G lock"
          value={sched ? sched.nr5gLock || (channels.length > 0 ? `Channel ${channels.join(", ")}` : "Unlocked") : NO_DATA}
          hint={lockHint(Boolean(sched?.nr5gLock) || channels.length > 0, sched?.nr5gPersist || (!sched?.nr5gLock && channels.length > 0))}
          mono
        />
        <MetricTile
          label="LTE lock"
          value={sched ? sched.lteLock || "Unlocked" : NO_DATA}
          hint={lockHint(Boolean(sched?.lteLock), sched?.ltePersist)}
          mono
        />
        <MetricTile
          label="Keep-or-Revert"
          value={pending ? `${pending.stage}` : `${defaultConfirm}s`}
          hint={pending ? pending.what.join(", ") : "Default trial window"}
          tone={pending ? "warn" : "good"}
          mono
        />
        <MetricTile
          label="Last Trial"
          value={lastRevert ? lastRevert.outcome : NO_DATA}
          hint={lastRevert ? lastRevert.reason : "No recent trial"}
          mono
        />
      </div>

      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
        <div className="space-y-2.5 rounded-xl border border-rule bg-raised/60 p-3">
          <Switch
            checked={schedEnabled}
            disabled={saving || !d}
            onChange={(v) => edit({ scheduleEnabled: v })}
            label="Scheduled Lock Window"
            description="Hold the saved cell and channel locks only between these times"
          />
          <div className="grid grid-cols-2 gap-2">
            <label className="space-y-1 text-xs">
              <span className="text-muted">Start (HH:MM)</span>
              <input
                type="time"
                value={startTime}
                disabled={!schedEnabled || saving}
                onChange={(e) => edit({ startTime: e.target.value })}
                className="og-input font-mono text-xs"
              />
            </label>
            <label className="space-y-1 text-xs">
              <span className="text-muted">End (HH:MM)</span>
              <input
                type="time"
                value={endTime}
                disabled={!schedEnabled || saving}
                onChange={(e) => edit({ endTime: e.target.value })}
                className="og-input font-mono text-xs"
              />
            </label>
          </div>
          {neverRuns && <p className="text-xs text-bad-ink">Start and end are the same, so the schedule would never run.</p>}
          {schedEnabled && nothingSaved && (
            <p className="text-xs text-warn-ink">No lock is saved yet, so the schedule has nothing to switch on. Set a cell or channel lock first.</p>
          )}
        </div>

        <div className="space-y-2.5 rounded-xl border border-rule bg-raised/60 p-3">
          <Switch
            checked={deadmanEnabled}
            disabled={saving || !d}
            onChange={(v) => edit({ cellLockDeadmanEnabled: v })}
            label="Dead-Man's Switch Auto-Release"
            description="Temporarily bypass cell lock if cellular link stays down"
          />
          <label className="block space-y-1 text-xs">
            <span className="text-muted">Outage Threshold (seconds, 1–86400)</span>
            <input
              type="number"
              min={1}
              max={86400}
              value={deadmanSecs}
              disabled={!deadmanEnabled || saving}
              onChange={(e) => edit({ deadmanSecs: e.target.value })}
              className="og-input font-mono text-xs"
            />
          </label>
        </div>
      </div>

      <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 text-xs text-muted">
          <ShieldCheck className="h-3.5 w-3.5 text-good" aria-hidden />
          <span>Setting or removing a lock is on trial until you keep it. The schedule and the auto-release act without one.</span>
        </div>
        <button
          type="button"
          disabled={saving || !d || neverRuns || Object.keys(draft).length === 0}
          onClick={() => void onSaveSchedule()}
          className="og-btn og-btn-primary og-btn-sm"
        >
          <TimerReset className="h-3.5 w-3.5" aria-hidden />
          {saving ? "Saving…" : "Save Schedule & Dead-Man"}
        </button>
      </div>
    </StudioCard>
  );
}
