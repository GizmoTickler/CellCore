import { useEffect, useRef, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertCircle, CheckCircle2, RefreshCw } from "lucide-react";
import { confirmFirmwareAbSlot, getFirmwareAbStatus, switchFirmwareAb } from "@/lib/api";
import { formatDateTime, NO_DATA } from "@/lib/format";
import type { FirmwareAbStatus } from "@/types/cellcore";
import { Callout, CopyButton, Meter, QueryErrorBanner } from "@/components/ui";
import { StatusPill } from "@/components/shell/OrbitalPrimitives";
import { useReconnectStore } from "@/stores/reconnect-store";
import { useWsStore } from "@/stores/ws-store";
import { FirmwareFlashForm } from "./FirmwareFlashForm";
import { slotName } from "./firmware-words";
import { Check, Disclosure, INLINE, Info, PhraseConfirm, ServerConfirm, useAction } from "./form";

const reconnect = (slot: string) =>
  useReconnectStore.getState().begin({ title: `Restarting into slot ${slot}`, detail: "The gateway restarts into the other firmware slot. This takes about 75 seconds." });

const yesNo = (v: boolean | null | undefined) => (v == null ? null : v ? "Yes" : "No");

export function FirmwareAbPanel() {
  const qc = useQueryClient();
  const live = useWsStore((st) => st.abFlash);
  const q = useQuery({ queryKey: ["firmware-ab"], queryFn: getFirmwareAbStatus, refetchInterval: live?.running ? 2_000 : 5_000 });
  const { act, busy } = useAction();
  const ab = q.data;

  const job = live ?? ab?.job;
  const running = Boolean(job?.running);
  const wasRunning = useRef(false);
  const rebootAfter = useRef<string | null>(null);
  useEffect(() => {
    if (wasRunning.current && !running) {
      void qc.invalidateQueries({ queryKey: ["firmware-ab"] });
      if (rebootAfter.current && job?.ok) reconnect(rebootAfter.current);
      rebootAfter.current = null;
    }
    wasRunning.current = running;
  }, [running, job?.ok, qc]);

  return (
    <div className="space-y-4 text-xs">
      <QueryErrorBanner title="Firmware status unavailable" error={q.error} onRetry={() => void q.refetch()} />
      {ab && !ab.supported && <Callout tone="warn" title="Firmware slots cannot be used on this device">{ab.unsupportedReason ?? "The gateway gave no reason."}</Callout>}
      {ab?.trialBootActive && (
        <Callout
          tone="warn"
          title={`Slot ${slotName(ab.activeSlot)} is on a trial boot`}
          action={
            <button type="button" disabled={busy != null} onClick={() => void act("confirm", () => confirmFirmwareAbSlot(), { ok: "Slot confirmed", keys: [["firmware-ab"], ["banner-firmware-ab"]] })} className="og-btn og-btn-primary og-btn-sm">
              Keep this slot
            </button>
          }
        >
          Keep it if the gateway works. Otherwise it can fall back to the previous slot.
        </Callout>
      )}
      {ab && (
        <div className="space-y-2 rounded-xl border border-rule bg-fill/50 p-3">
          <Info
            rows={[
              ["Active slot", slotName(ab.activeSlot)],
              ["Standby slot", slotName(ab.inactiveSlot)],
              ["Slot A bootable", ab.slotAUnbootable == null ? null : yesNo(!ab.slotAUnbootable)],
              ["Slot B bootable", ab.slotBUnbootable == null ? null : yesNo(!ab.slotBUnbootable)],
              ["Firmware project", ab.projectName],
              ["Revision", ab.projectRev],
              ["Free in /tmp", ab.tmpAvailMib == null ? null : `${ab.tmpAvailMib} MiB`],
              ["A/B partitions", ab.abBaseCount],
            ]}
          />
        </div>
      )}
      {job && <JobProgress job={job} dryRun={Boolean(ab?.job.dryRun)} log={ab?.job.log ?? []} />}
      {ab?.supported && <FirmwareFlashForm ab={ab} jobRunning={running} onStarted={(slot, reboot) => (rebootAfter.current = reboot ? slot : null)} />}
      {ab?.supported && ab.inactiveSlot && <SwitchSlot ab={ab} disabled={running} />}
      {ab && <BootDetails ab={ab} />}
    </div>
  );
}

type Job = { running: boolean; phase: string; currentPartition?: string | null; completed: number; total: number; ok?: boolean | null; error?: string | null };

function JobProgress({ job, dryRun, log }: { job: Job; dryRun: boolean; log: string[] }) {
  if (!job.running && job.total === 0 && !job.error && job.ok == null) return null;
  const failed = job.ok === false || Boolean(job.error);
  const pct = job.total > 0 ? Math.min(100, Math.round((job.completed / job.total) * 100)) : job.ok ? 100 : 0;
  const Icon = job.running ? RefreshCw : failed ? AlertCircle : CheckCircle2;
  return (
    <div className="space-y-2 rounded-xl border border-rule bg-fill/50 p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="inline-flex items-center gap-1.5 font-semibold text-ink">
          <Icon className={`h-3.5 w-3.5 ${job.running ? "animate-spin text-accent" : failed ? "text-bad-ink" : "text-good-ink"}`} aria-hidden />
          {dryRun ? "Dry run" : "Firmware flash"}
        </span>
        <span className="flex items-center gap-1.5">
          <StatusPill tone={job.running ? "accent" : failed ? "bad" : "good"}>{job.phase || NO_DATA}</StatusPill>
          <span className="tabular font-mono text-[11px] text-ink">{job.completed}/{job.total}</span>
        </span>
      </div>
      <Meter pct={pct} tone={failed ? "bad" : "accent"} label="Firmware progress" />
      {job.currentPartition && <div className="text-[11px] text-ink-2">Writing <span className="font-mono text-ink">{job.currentPartition}</span></div>}
      {job.error && <Callout tone="bad" title={job.error} />}
      {log.length > 0 && (
        <>
          <div className="flex items-center justify-between text-[11px] text-muted">
            <span>Log</span>
            <CopyButton value={log.join("\n")} label="Log" />
          </div>
          <pre tabIndex={0} aria-label="Firmware log" className="max-h-32 overflow-auto rounded-lg bg-raised p-2 font-mono text-[10px] text-ink-2">{log.join("\n")}</pre>
        </>
      )}
    </div>
  );
}

function SwitchSlot({ ab, disabled }: { ab: FirmwareAbStatus; disabled: boolean }) {
  const action = useAction();
  const { act, busy } = action;
  const [reboot, setReboot] = useState(true);
  const [force, setForce] = useState(false);
  const [asking, setAsking] = useState(false);
  const target = ab.inactiveSlot ?? undefined;
  const name = slotName(target);
  const dirty = ab.lastState.targetSlot === target && ["failed", "flashing_in_progress"].includes(ab.lastState.status);

  const go = () =>
    void act(
      "switch",
      async (confirm) => {
        await switchFirmwareAb({ slot: target, reboot, ...(force ? { force: true } : {}), ...(confirm ? { confirm } : {}) }, INLINE);
        setAsking(false);
        if (reboot) reconnect(name);
      },
      { ok: reboot ? `Restarting into slot ${name}` : `Slot ${name} starts at the next restart`, fail: "The slot was not switched", keys: [["firmware-ab"]] }
    );
  const change = (fn: () => void) => { fn(); setAsking(false); action.cancelAsk(); };

  return (
    <Disclosure title={`Switch to slot ${name}`}>
      {dirty && <Callout tone="warn" title={`The last flash of slot ${name} did not finish`}>The gateway refuses to start it unless you force the switch. Flash the slot again instead if you can.</Callout>}
      <Check label="Restart now" hint={reboot ? undefined : "The switch takes effect at the next restart, planned or not."} checked={reboot} onChange={(v) => change(() => setReboot(v))} />
      <Check
        label="Force the switch"
        warn
        hint="Skips the check for a failed or unfinished flash. A half-written slot may not start, and recovery can need USB access to the device."
        checked={force}
        onChange={(v) => change(() => setForce(v))}
      />
      <div className="flex justify-end">
        <button type="button" disabled={disabled || busy != null || asking} onClick={force ? go : () => setAsking(true)} className="og-btn og-btn-danger og-btn-sm">
          {force ? "Force switch" : "Switch slot"}
        </button>
      </div>
      {asking && <PhraseConfirm phrase="SWITCH-SLOT" label={`Make slot ${name} the active firmware${reboot ? " and restart now" : ""}?`} confirmLabel="Switch slot" busy={busy === "switch"} onCancel={() => setAsking(false)} onConfirm={go} />}
      <ServerConfirm action={action} forKey="switch" confirmLabel="Force switch" />
    </Disclosure>
  );
}

function BootDetails({ ab }: { ab: FirmwareAbStatus }) {
  const st = ab.lastState;
  const rci = ab.rci;
  return (
    <Disclosure title="Last flash and boot control" note={st.status || undefined}>
      <Info
        rows={[
          ["Status", st.status],
          ["When", formatDateTime(st.lastFlashTs)],
          ["From slot", slotName(st.previousSlot)],
          ["To slot", slotName(st.targetSlot)],
          ["Scope", st.scope],
          ["Project", st.projectName],
          ["Partitions written", st.partitionsFlashed.length],
          ["Confirmed after boot", yesNo(st.verifiedOnBoot)],
        ]}
      />
      <Info cols={1} rows={[["Package", st.sourceName]]} />
      {st.message && <p className="break-words text-ink-2">{st.message}</p>}
      {st.partitionsFlashed.length > 0 && <p className="break-words font-mono text-[11px] text-muted">{st.partitionsFlashed.join(", ")}</p>}
      <div className="border-t border-rule pt-3 font-semibold text-ink">Boot control</div>
      <Info
        rows={[
          ["Selected set", rci?.selectedSet],
          ["Image set to boot", rci?.imageSetToBoot],
          ["Trial boot", rci?.trialBootEnable == null ? null : rci.trialBootEnable ? "On" : "Off"],
          ["Failed trial attempts", rci?.trialBootFailedAttempts == null ? null : `${rci.trialBootFailedAttempts} of ${rci.trialBootMaxAttempts ?? NO_DATA}`],
          ["Vendor updater", ab.abUpdaterEnabled == null ? null : ab.abUpdaterEnabled ? "On" : "Off"],
          ["Mirror copy", ab.mirrorCopyEnabled == null ? null : ab.mirrorCopyEnabled ? "On" : "Off"],
        ]}
      />
    </Disclosure>
  );
}
