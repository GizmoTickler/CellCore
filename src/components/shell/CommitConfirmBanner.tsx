import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, Check, RotateCcw } from "lucide-react";
import {
  confirmFirewall,
  confirmFirmwareAbSlot,
  getFirewall,
  getFirmwareAbStatus,
  revertFirewall,
} from "@/lib/api";
import { trialSubject } from "@/lib/radio-trial";
import { useRevertStore } from "@/stores/revert-store";
import { useToastStore } from "@/stores/toast-store";

interface FirewallPending {
  pending?: { token?: string; secondsLeft?: number; summary?: string } | null;
}

/**
 * Single unified translucent amber top banner directly under the Floating Omnibar.
 * Displays all active dead-man countdowns concurrently:
 * - Radio / Band / Cell-Lock / MBN Trial
 * - Firewall Trial
 * - Unblessed A/B Firmware Slot
 */
export function CommitConfirmBanner() {
  const qc = useQueryClient();
  const pushToast = useToastStore((s) => s.push);
  const radioPending = useRevertStore((s) => s.pending);
  const radioReceivedAt = useRevertStore((s) => s.receivedAt);
  const keepRadio = useRevertStore((s) => s.keep);
  const revertRadio = useRevertStore((s) => s.revert);

  const [now, setNow] = useState(() => Date.now());
  const [busyKey, setBusyKey] = useState<string | null>(null);

  const fwQ = useQuery({
    queryKey: ["banner-firewall"],
    queryFn: () => getFirewall<FirewallPending>(),
    refetchInterval: 30_000,
    retry: false,
  });

  const abQ = useQuery({
    queryKey: ["banner-firmware-ab"],
    queryFn: () => getFirmwareAbStatus(),
    refetchInterval: 120_000,
    retry: false,
  });

  const fwPending = fwQ.data?.pending ?? null;
  const abUnblessed = Boolean(abQ.data?.trialBootActive);

  const hasAny = Boolean(radioPending || fwPending || abUnblessed);

  useEffect(() => {
    if (!hasAny) return;
    const t = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(t);
  }, [hasAny]);

  if (!hasAny) return null;

  const radioRemSecs = radioPending
    ? Math.max(0, Math.round((radioPending.remainingSecs ?? 0) - (now - radioReceivedAt) / 1000))
    : 0;

  async function onKeepRadio() {
    setBusyKey("radio-keep");
    try {
      await keepRadio();
    } finally {
      setBusyKey(null);
    }
  }

  async function onRevertRadio() {
    setBusyKey("radio-revert");
    try {
      await revertRadio();
    } finally {
      setBusyKey(null);
    }
  }

  async function onKeepFirewall() {
    if (!fwPending?.token) return;
    setBusyKey("fw-keep");
    try {
      await confirmFirewall(fwPending.token);
      await qc.invalidateQueries({ queryKey: ["banner-firewall"] });
      await qc.invalidateQueries({ queryKey: ["admin-fw"] });
      pushToast("Firewall changes committed", "success");
    } catch (e) {
      pushToast("Could not confirm firewall", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusyKey(null);
    }
  }

  async function onRevertFirewall() {
    if (!fwPending?.token) return;
    setBusyKey("fw-revert");
    try {
      await revertFirewall(fwPending.token);
      await qc.invalidateQueries({ queryKey: ["banner-firewall"] });
      await qc.invalidateQueries({ queryKey: ["admin-fw"] });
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
      className="og-glass mx-auto mt-2 flex max-w-[1600px] flex-col gap-2 rounded-2xl border-warn/50 bg-warn-soft px-4 py-2.5 text-xs text-warn-ink"
    >
      {radioPending && (
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 font-medium">
            <AlertTriangle className="h-4 w-4 shrink-0 text-warn" aria-hidden />
            <span className="text-ink">
              {trialSubject(radioPending.what)} pending confirmation
            </span>
            <span className="tabular font-mono text-warn-ink">({radioRemSecs}s remaining)</span>
          </div>
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              disabled={busyKey !== null}
              onClick={() => void onKeepRadio()}
              className="og-btn og-btn-primary og-btn-sm"
            >
              <Check className="h-3.5 w-3.5" aria-hidden />
              Keep ✓
            </button>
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
        </div>
      )}

      {fwPending && (
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 font-medium">
            <AlertTriangle className="h-4 w-4 shrink-0 text-warn" aria-hidden />
            <span className="text-ink">
              Firewall Trial active{fwPending.summary ? ` (${fwPending.summary})` : " — auto-rollback armed"}
            </span>
            {typeof fwPending.secondsLeft === "number" && (
              <span className="tabular font-mono text-warn-ink">({fwPending.secondsLeft}s)</span>
            )}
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
