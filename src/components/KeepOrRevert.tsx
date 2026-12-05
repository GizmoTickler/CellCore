import { useEffect, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { KEEP_WINDOW_S, revertPhase, secondsLeft, type RevertPhase } from "../lib/keep-or-revert.ts";
import { useLinkVerdict } from "../lib/use-link-verdict";
import { cn } from "../lib/utils";
import { useRevertStore } from "../stores/revert-store";
import { useToastStore } from "../stores/toast-store";
import { useWsStore } from "../stores/ws-store";
import { FailoverWarning } from "./obs";
import { Button, LiveDot, Modal } from "./ui";

/**
 * Shown right after a change that can cut the link. Counts down; "Keep" confirms the change,
 * "Revert" (or letting the time run out) restores the previous settings. The live link verdict is
 * shown so the decision is made on what the modem is doing now.
 *
 * The automatic restore only fires at the deadline. When the deadline was missed (the tab was
 * suspended, closed or reloaded) nothing is done unattended: the dialog asks. A restore that
 * failed keeps the dialog open with the error and a retry.
 */
export function KeepOrRevert({
  startedAt,
  what,
  status,
  error,
  onKeep,
  onRevert,
}: {
  /** When the change was applied (ms); null hides the dialog. */
  startedAt: number | null;
  /** What changed, as a noun phrase: "band and network mode settings". */
  what: string;
  status: "idle" | "reverting" | "failed";
  error: string | null;
  onKeep: () => void;
  /** Restores the previous settings; `automatic` is true when the countdown ran out. */
  onRevert: (automatic: boolean) => void;
}) {
  const verdict = useLinkVerdict();
  const [left, setLeft] = useState(KEEP_WINDOW_S);
  const [phase, setPhase] = useState<RevertPhase>("counting");
  /** The automatic restore is attempted once per pending change; afterwards only buttons act. */
  const autoFired = useRef(false);
  const revertRef = useRef(onRevert);
  revertRef.current = onRevert;

  useEffect(() => {
    if (startedAt == null) return;
    autoFired.current = false;
    const tick = () => {
      const now = Date.now();
      const next = revertPhase(startedAt, now);
      setPhase(next);
      setLeft(secondsLeft(startedAt, now));
      if (next === "due" && !autoFired.current) {
        autoFired.current = true;
        revertRef.current(true);
      } else if (next === "missed") {
        // Too late to act unattended; from here on only the owner decides.
        autoFired.current = true;
      }
    };
    tick();
    const id = window.setInterval(tick, 500);
    // A resumed tab re-evaluates at once instead of at the next (possibly throttled) tick.
    document.addEventListener("visibilitychange", tick);
    return () => {
      window.clearInterval(id);
      document.removeEventListener("visibilitychange", tick);
    };
  }, [startedAt]);

  if (startedAt == null) return null;

  const reverting = status === "reverting";
  const failed = status === "failed";
  const asking = failed || (phase === "missed" && !reverting);

  return (
    <Modal open onClose={() => undefined} title={failed ? "The previous settings were not restored" : asking ? "Keep or restore?" : "Keep these settings?"} zIndexClass="z-[85]">
      {failed ? (
        <p role="alert">
          Restoring the previous {what} failed{error ? `: ${error}` : "."} The new settings are still active. Try again, or keep them.
        </p>
      ) : asking ? (
        <p>
          The time to confirm the new {what} ran out while this page was not running (the tab was closed, reloaded or asleep), so nothing was restored
          automatically. The new settings are still active. Keep them, or restore the previous ones now.
        </p>
      ) : reverting ? (
        <p role="status">Restoring the previous {what}…</p>
      ) : (
        <p>
          The new {what} are applied. Check that the connection came back, then keep them. If you do nothing, the previous settings are restored in{" "}
          <strong className="text-ink qm-tabular">{left} s</strong>.
        </p>
      )}
      <div className="mt-4 flex items-center gap-2.5 rounded-2xl border border-line bg-sunk px-3.5 py-3" role="status" aria-live="polite">
        <LiveDot tone={verdict.tone} />
        <div className="min-w-0">
          <div className={cn("text-[13.5px] font-bold", verdict.tone === "crimson" ? "text-crimson-ink" : verdict.tone === "saffron" ? "text-saffron-ink" : "text-ink")}>
            {verdict.headline}
          </div>
          <div className="truncate text-[12px] text-muted">{[verdict.path.value, verdict.signal.sub].filter(Boolean).join(" · ")}</div>
        </div>
      </div>
      {asking ? (
        <div className="mt-3">
          <FailoverWarning action="Restoring the previous settings" />
        </div>
      ) : (
        <div className="mt-3 h-1.5 overflow-hidden rounded-full bg-line" aria-hidden>
          <div className="h-full rounded-full bg-ember transition-[width] duration-500 ease-linear" style={{ width: `${(left / KEEP_WINDOW_S) * 100}%` }} />
        </div>
      )}
      <div className="mt-5 flex flex-wrap justify-end gap-2">
        <Button variant="secondary" onClick={() => onRevert(false)} disabled={reverting}>
          {reverting ? "Restoring…" : failed ? "Retry restore" : asking ? "Restore previous" : "Revert"}
        </Button>
        <Button variant="primary" onClick={onKeep} disabled={reverting}>
          Keep{asking ? " new settings" : ""}
        </Button>
      </div>
    </Modal>
  );
}

/**
 * Mounted once in the signed-in app, outside the routed views: the confirmation for a band or
 * network mode change stays on screen whatever view is open, and comes back after a reload.
 */
export function BandRevertHost() {
  const qc = useQueryClient();
  const pending = useRevertStore((s) => s.pending);
  const status = useRevertStore((s) => s.status);
  const error = useRevertStore((s) => s.error);
  const pushToast = useToastStore((s) => s.push);

  const revert = async (automatic: boolean) => {
    const ok = await useRevertStore.getState().revert();
    if (!ok) return;
    void qc.invalidateQueries({ queryKey: ["cellular-bands"] });
    void qc.invalidateQueries({ queryKey: ["cellular-mode"] });
    void useWsStore.getState().hydrateBootstrap();
    pushToast(
      automatic ? "Previous bands restored" : "Reverted",
      "info",
      automatic ? "The change was not confirmed in time." : "The previous band and mode settings are active again."
    );
  };

  if (!pending) return null;
  return (
    <KeepOrRevert
      startedAt={pending.startedAt}
      what="band and network mode settings"
      status={status}
      error={error}
      onKeep={() => {
        useRevertStore.getState().keep();
        pushToast("Network mode and bands kept", "success");
      }}
      onRevert={(automatic) => void revert(automatic)}
    />
  );
}
