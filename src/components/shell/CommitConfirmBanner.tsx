import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, Check, RotateCcw } from "lucide-react";
import {
  confirmDataplaneFirewall,
  confirmFirmwareAbSlot,
  getDataplaneFirewall,
  getFirmwareAbStatus,
  revertDataplaneFirewall,
} from "@/lib/api";
import {
  formatCountdown,
  linkDownKeepText,
  phaseWaits,
  secondsLeft,
  trialDeadlineMs,
  trialPhase,
  trialSubject,
  unverifiedText,
  waitingText,
  type PendingRevert,
} from "@/lib/radio-trial";
import { useRevertStore } from "@/stores/revert-store";
import { useToastStore } from "@/stores/toast-store";

/** What the bar says about the radio change on trial, for where the trial stands. */
function describeTrial(p: PendingRevert, left: number) {
  const phase = trialPhase(p, left);
  const subject = trialSubject(p.what);
  const unverified = unverifiedText(p);
  if (p.cleanupOnly) {
    const verb = p.cleanupOutcome === "confirm" ? "kept" : "restored";
    return {
      phase,
      title: `Previous ${subject} ${verb} — rollback journal cleanup pending`,
      detail: `${p.lastError ? `${p.lastError}. ` : ""}Modem work ended; only removing the rollback record on flash remains.`,
      clock: left > 0 ? `next cleanup in ${formatCountdown(left)}` : "cleaning up",
      unverified,
    };
  }
  if (phaseWaits(phase)) return { phase, ...waitingText(phase, subject, left), clock: "", unverified };
  if (phase === "retrying")
    return {
      phase,
      title: `The previous ${subject} could not be restored yet`,
      detail: `${p.lastError ? `${p.lastError}. ` : ""}Attempt ${p.attempts} failed; the gateway keeps trying.`,
      clock: left > 0 ? `next try in ${formatCountdown(left)}` : "trying now",
      unverified,
    };
  if (phase === "due") return { phase, title: `Restoring the previous ${subject}…`, detail: "", clock: "", unverified };
  return { phase, title: `New ${subject} on trial`, detail: "", clock: `${formatCountdown(left)} until the previous ones return`, unverified };
}

/**
 * Single unified translucent amber top banner directly under the Floating Omnibar.
 * Displays all active dead-man countdowns concurrently:
 * - Radio / Band / Cell-Lock / MBN Trial (with error / keepBlocked Force Keep override / reviewToken / cleanupOnly / recoveryBlocked)
 * - Atomic nftables Firewall Trial
 * - Unblessed A/B Firmware Slot
 */
export function CommitConfirmBanner() {
  const qc = useQueryClient();
  const pushToast = useToastStore((s) => s.push);
  const radioPending = useRevertStore((s) => s.pending);
  const radioReceivedAt = useRevertStore((s) => s.receivedAt);
  const radioError = useRevertStore((s) => s.error);
  const radioKeepBlocked = useRevertStore((s) => s.keepBlocked);
  const recoveryBlocked = useRevertStore((s) => s.recoveryBlocked);
  const keepRadio = useRevertStore((s) => s.keep);
  const revertRadio = useRevertStore((s) => s.revert);

  const [now, setNow] = useState(() => Date.now());
  const [busyKey, setBusyKey] = useState<string | null>(null);

  const fwQ = useQuery({
    queryKey: ["banner-firewall"],
    queryFn: getDataplaneFirewall,
    refetchInterval: (q) => (q.state.data?.revert?.pending ? 5_000 : 30_000),
    retry: false,
  });

  const abQ = useQuery({
    queryKey: ["banner-firmware-ab"],
    queryFn: getFirmwareAbStatus,
    refetchInterval: 120_000,
    retry: false,
  });

  const fwRevert = fwQ.data?.revert?.pending ? fwQ.data.revert : null;
  const abUnblessed = Boolean(abQ.data?.trialBootActive);
  const hasAny = Boolean(radioPending || fwRevert || abUnblessed || recoveryBlocked);

  const fwRemSecs = fwRevert
    ? fwRevert.expiresAt != null
      ? Math.max(0, Math.ceil(fwRevert.expiresAt - now / 1000))
      : Math.max(0, Math.round(fwRevert.remainingSecs - (now - fwQ.dataUpdatedAt) / 1000))
    : 0;

  useEffect(() => {
    if (!hasAny) return;
    const t = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(t);
  }, [hasAny]);

  useEffect(() => {
    if (fwRevert && fwRemSecs === 0) {
      void qc.invalidateQueries({ queryKey: ["banner-firewall"] });
      void qc.invalidateQueries({ queryKey: ["dataplane-firewall"] });
    }
  }, [fwRevert, fwRemSecs, qc]);

  if (!hasAny) return null;

  const radioLeft = radioPending ? secondsLeft(trialDeadlineMs(radioPending, radioReceivedAt), now) : 0;
  const radio = radioPending ? describeTrial(radioPending, radioLeft) : null;

  async function invalidateSettled() {
    for (const queryKey of [
      ["cellular-bands"],
      ["cellular-mode"],
      ["cell-lock-state"],
      ["cellular-tuning"],
      ["dataplane-status"],
      ["dataplane-firewall"],
      ["banner-firewall"],
    ]) {
      await qc.invalidateQueries({ queryKey });
    }
  }

  async function onKeepRadio(force = false) {
    setBusyKey(force ? "radio-force" : "radio-keep");
    try {
      await keepRadio(force);
      await invalidateSettled();
    } finally {
      setBusyKey(null);
    }
  }

  async function onRevertRadio() {
    setBusyKey("radio-revert");
    try {
      await revertRadio();
      await invalidateSettled();
    } finally {
      setBusyKey(null);
    }
  }

  async function onKeepFirewall() {
    setBusyKey("fw-keep");
    try {
      await confirmDataplaneFirewall();
      await invalidateSettled();
      pushToast("Firewall changes committed", "success");
    } catch (e) {
      pushToast("Could not confirm firewall", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusyKey(null);
    }
  }

  async function onRevertFirewall() {
    setBusyKey("fw-revert");
    try {
      await revertDataplaneFirewall();
      await invalidateSettled();
      pushToast("Firewall changes reverted", "info");
    } catch (e) {
      pushToast("Could not revert firewall", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusyKey(null);
    }
  }

  async function onBlessAb() {
    setBusyKey("ab-keep");
    try {
      await confirmFirmwareAbSlot();
      await qc.invalidateQueries({ queryKey: ["banner-firmware-ab"] });
      await qc.invalidateQueries({ queryKey: ["firmware-ab"] });
      pushToast("Active A/B firmware slot blessed", "success");
    } catch (e) {
      pushToast("Could not bless firmware slot", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusyKey(null);
    }
  }

  return (
    <div
      role="status"
      aria-live="polite"
      data-testid="commit-confirm-banner"
      data-review-token={radioPending?.reviewToken ?? ""}
      className="og-glass mx-auto mt-2 flex max-w-[1600px] flex-col gap-2 rounded-2xl border-warn/50 bg-warn-soft px-4 py-2.5 text-xs text-warn-ink"
    >
      {recoveryBlocked && (
        <div
          data-testid="recovery-blocked-banner"
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-bad/40 bg-bad-soft px-3 py-2 text-[11px] text-bad-ink"
        >
          <span className="flex items-center gap-2 font-medium">
            <AlertTriangle className="h-4 w-4 shrink-0 text-bad" aria-hidden />
            Rollback recovery is blocked: the saved radio trial state could not be loaded at startup. Check persistent storage before starting another trial.
          </span>
        </div>
      )}

      {radioPending && radio && (
        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2 font-medium">
              <AlertTriangle className="h-4 w-4 shrink-0 text-warn" aria-hidden />
              <span className="text-ink">{radio.title}</span>
              {radio.clock && <span className="tabular font-mono text-warn-ink">{radio.clock}</span>}
              {radioPending.revision != null && (
                <span className="rounded border border-warn/35 bg-raised/70 px-1.5 py-0.5 font-mono text-[10px] text-ink-2">
                  rev {radioPending.revision}
                </span>
              )}
            </div>
            {radioPending.cleanupOnly ? (
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  disabled={busyKey !== null}
                  onClick={() => void (radioPending.cleanupOutcome === "confirm" ? onKeepRadio(false) : onRevertRadio())}
                  className="og-btn og-btn-primary og-btn-sm"
                >
                  <RotateCcw className="h-3.5 w-3.5" aria-hidden />
                  Retry Cleanup
                </button>
              </div>
            ) : (
              radio.phase !== "reverting" && <div className="flex items-center gap-1.5">
                {radioKeepBlocked ? (
                  <button
                    type="button"
                    disabled={busyKey !== null}
                    onClick={() => void onKeepRadio(true)}
                    className="og-btn og-btn-danger og-btn-sm"
                  >
                    <Check className="h-3.5 w-3.5" aria-hidden />
                    Force Keep Anyway
                  </button>
                ) : (
                  <button
                    type="button"
                    disabled={busyKey !== null}
                    onClick={() => void onKeepRadio(false)}
                    className="og-btn og-btn-primary og-btn-sm"
                  >
                    <Check className="h-3.5 w-3.5" aria-hidden />
                    Keep ✓
                  </button>
                )}
                <button
                  type="button"
                  disabled={busyKey !== null}
                  onClick={() => void onRevertRadio()}
                  className="og-btn og-btn-danger og-btn-sm"
                >
                  <RotateCcw className="h-3.5 w-3.5" aria-hidden />
                  Revert Now
                </button>
              </div>
            )}
          </div>
          {radio.detail && <p className="text-[11px]">{radio.detail}</p>}
          {radio.unverified && <p className="text-[11px]">{radio.unverified}</p>}
          {radioKeepBlocked && !radioPending.cleanupOnly && (
            <div className="rounded-lg border border-bad/40 bg-bad-soft px-2.5 py-1.5 text-[11px] text-bad-ink">
              {linkDownKeepText(radioKeepBlocked, trialSubject(radioPending.what))}
            </div>
          )}
          {radioError && (
            <div className="rounded-lg border border-bad/40 bg-bad-soft px-2.5 py-1.5 text-[11px] text-bad-ink">
              {radioError}
            </div>
          )}
        </div>
      )}

      {fwRevert && (
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 font-medium">
            <AlertTriangle className="h-4 w-4 shrink-0 text-warn" aria-hidden />
            <span className="text-ink">Atomic nftables Firewall Trial active — auto-rollback armed</span>
            <span className="tabular font-mono text-warn-ink">({fwRemSecs}s)</span>
          </div>
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              disabled={busyKey !== null}
              onClick={() => void onKeepFirewall()}
              className="og-btn og-btn-primary og-btn-sm"
            >
              <Check className="h-3.5 w-3.5" aria-hidden />
              Keep ✓
            </button>
            <button
              type="button"
              disabled={busyKey !== null}
              onClick={() => void onRevertFirewall()}
              className="og-btn og-btn-danger og-btn-sm"
            >
              <RotateCcw className="h-3.5 w-3.5" aria-hidden />
              Revert Now
            </button>
          </div>
        </div>
      )}

      {abUnblessed && (
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 font-medium">
            <AlertTriangle className="h-4 w-4 shrink-0 text-warn" aria-hidden />
            <span className="text-ink">
              Unblessed A/B Firmware Slot ({abQ.data?.activeSlot}) — confirm to make boot slot permanent
            </span>
          </div>
          <button
            type="button"
            disabled={busyKey !== null}
            onClick={() => void onBlessAb()}
            className="og-btn og-btn-primary og-btn-sm"
          >
            <Check className="h-3.5 w-3.5" aria-hidden />
            Keep Slot ✓
          </button>
        </div>
      )}
    </div>
  );
}
