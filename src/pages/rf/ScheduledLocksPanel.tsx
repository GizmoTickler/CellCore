import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Clock, ShieldAlert, ShieldCheck, TimerReset } from "lucide-react";
import { MetricTile, StatusPill, StudioCard } from "@/components/shell/OrbitalPrimitives";
import { QueryErrorBanner, Switch } from "@/components/ui";
import { applyCellLock, getCellLock, getRadioRevert } from "@/lib/api";
import { NO_DATA } from "@/lib/format";
import { DEFAULT_CONFIRM_SECS, parseStatus } from "@/lib/radio-trial";
import { useToastStore } from "@/stores/toast-store";

interface CellLockScheduleResp {
  lteRaw?: string;
  nr5gRaw?: string;
  bypassed?: boolean;
  cellLockDeadmanEnabled?: boolean;
  cellLockDeadmanSecs?: number;
  schedule?: {
    enabled?: boolean;
    startTime?: string;
    endTime?: string;
    lteLock?: string;
    nr5gLock?: string;
    ltePersist?: boolean;
    nr5gPersist?: boolean;
    deadmanEnabled?: boolean;
    deadmanSecs?: number;
    bypassed?: boolean;
  };
}

export function ScheduledLocksPanel({ onOpenLockSheet }: { onOpenLockSheet?: () => void }) {
  const qc = useQueryClient();
  const [schedEnabled, setSchedEnabled] = useState(false);
  const [startTime, setStartTime] = useState("01:00");
  const [endTime, setEndTime] = useState("06:00");
  const [deadmanEnabled, setDeadmanEnabled] = useState(true);
  const [deadmanSecs, setDeadmanSecs] = useState("180");
  const [saving, setSaving] = useState(false);

  const lockQ = useQuery({
    queryKey: ["cell-lock-state"],
    queryFn: () => getCellLock<CellLockScheduleResp>(),
    staleTime: 15_000,
  });

  const revertQ = useQuery({
    queryKey: ["cellular-revert"],
    queryFn: () => getRadioRevert<Record<string, unknown>>(),
    staleTime: 15_000,
  });

  useEffect(() => {
    const d = lockQ.data;
    if (!d) return;
    if (d.schedule) {
      setSchedEnabled(Boolean(d.schedule.enabled));
      if (d.schedule.startTime) setStartTime(d.schedule.startTime);
      if (d.schedule.endTime) setEndTime(d.schedule.endTime);
    }
    const dmEn = d.cellLockDeadmanEnabled ?? d.schedule?.deadmanEnabled;
    if (typeof dmEn === "boolean") setDeadmanEnabled(dmEn);
    const dmSec = d.cellLockDeadmanSecs ?? d.schedule?.deadmanSecs;
    if (typeof dmSec === "number" && Number.isFinite(dmSec)) setDeadmanSecs(String(dmSec));
  }, [lockQ.data]);

  const revertStatus = parseStatus(revertQ.data);
  const defaultConfirm = revertStatus.defaultConfirmSecs ?? DEFAULT_CONFIRM_SECS;
  const pending = revertStatus.pendingRevert ?? null;
  const lastRevert = revertStatus.lastRevert ?? null;
  const sched = lockQ.data?.schedule;
  const bypassed = Boolean(lockQ.data?.bypassed ?? sched?.bypassed);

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
    setSaving(true);
    try {
      await applyCellLock({
        scheduleEnabled: schedEnabled,
        startTime,
        endTime,
        cellLockDeadmanEnabled: deadmanEnabled,
        cellLockDeadmanSecs: secsNum,
      });
      void qc.invalidateQueries({ queryKey: ["cell-lock-state"] });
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
            {schedEnabled ? `${startTime}–${endTime}` : "Always-On Lock"}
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
      {(lockQ.error || revertQ.error) && (
        <QueryErrorBanner
          title="Schedule / revert query error"
          error={lockQ.error ?? revertQ.error}
          onRetry={() => {
            void lockQ.refetch();
            void revertQ.refetch();
          }}
          className="mb-3"
        />
      )}

      <div className="mb-3 grid grid-cols-2 gap-2 sm:grid-cols-4">
        <MetricTile
          label="NR5G Lock"
          value={sched?.nr5gLock || "Unlocked"}
          hint={sched?.nr5gPersist ? "Persistent (save_ctrl=1)" : "Volatile"}
          mono
        />
        <MetricTile
          label="LTE Lock"
          value={sched?.lteLock || "Unlocked"}
          hint={sched?.ltePersist ? "Persistent (save_ctrl=1)" : "Volatile"}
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
            disabled={saving}
            onChange={setSchedEnabled}
            label="Scheduled Lock Window"
            description="Only enforce saved PCI lock during the daily 24h window"
          />
          <div className="grid grid-cols-2 gap-2">
            <label className="space-y-1 text-xs">
              <span className="text-muted">Start (HH:MM)</span>
              <input
                type="time"
                value={startTime}
                disabled={!schedEnabled || saving}
                onChange={(e) => setStartTime(e.target.value)}
                className="og-input font-mono text-xs"
              />
            </label>
            <label className="space-y-1 text-xs">
              <span className="text-muted">End (HH:MM)</span>
              <input
                type="time"
                value={endTime}
                disabled={!schedEnabled || saving}
                onChange={(e) => setEndTime(e.target.value)}
                className="og-input font-mono text-xs"
              />
            </label>
          </div>
        </div>

        <div className="space-y-2.5 rounded-xl border border-rule bg-raised/60 p-3">
          <Switch
            checked={deadmanEnabled}
            disabled={saving}
            onChange={setDeadmanEnabled}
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
              onChange={(e) => setDeadmanSecs(e.target.value)}
              className="og-input font-mono text-xs"
            />
          </label>
        </div>
      </div>

      <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 text-xs text-muted">
          <ShieldCheck className="h-3.5 w-3.5 text-good" aria-hidden />
          <span>Daemon writes keep-or-revert snapshot before every radio mutation.</span>
        </div>
        <button
          type="button"
          disabled={saving}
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
