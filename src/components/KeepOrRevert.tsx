import { useEffect, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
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
} from "../lib/radio-trial.ts";
import { useLinkVerdict } from "../lib/use-link-verdict";
import { cn } from "../lib/utils";
import { useRevertStore } from "../stores/revert-store";
import { useWsStore } from "../stores/ws-store";
import { Button } from "./ui";

/**
 * The keep-or-revert bar (DESIGN.md, the action bar slot). Shown while the daemon holds a radio
 * change on trial: it counts down to the revert, Keep confirms the change and Revert now puts
 * the previous settings back. The countdown and the revert run in the daemon, so closing the page
 * changes nothing; the bar comes back from the bootstrap and the `radio_revert` frame.
 *
 * Mounted once in the signed-in app, outside the routed views, so it stays whatever view is open.
 */
export function BandRevertHost() {
  const qc = useQueryClient();
  const pending = useRevertStore((s) => s.pending);
  const receivedAt = useRevertStore((s) => s.receivedAt);
  const action = useRevertStore((s) => s.action);
  const error = useRevertStore((s) => s.error);
  const restored = useRevertStore((s) => s.restored);
  const keepBlocked = useRevertStore((s) => s.keepBlocked);
  const verdict = useLinkVerdict();
  const [now, setNow] = useState(() => Date.now());

  useEffect(() => {
    if (!pending) return;
    const tick = () => setNow(Date.now());
    tick();
    const id = window.setInterval(tick, 500);
    document.addEventListener("visibilitychange", tick);
    return () => {
      window.clearInterval(id);
      document.removeEventListener("visibilitychange", tick);
    };
  }, [pending]);

  // Tell the page an action bar is up: main gets room under its content and the save bar steps aside.
  useEffect(() => {
    if (!pending) return;
    document.documentElement.setAttribute("data-actionbar", "");
    return () => document.documentElement.removeAttribute("data-actionbar");
  }, [pending]);

  // Once a trial ends with the previous settings back, the radio views reload what they show.
  const seen = useRef(restored);
  useEffect(() => {
    if (seen.current === restored) return;
    seen.current = restored;
    void qc.invalidateQueries({ queryKey: ["cellular-bands"] });
    void qc.invalidateQueries({ queryKey: ["cellular-mode"] });
    void qc.invalidateQueries({ queryKey: ["cell-lock-state"] });
    void qc.invalidateQueries({ queryKey: ["cellular-tuning"] });
    void qc.invalidateQueries({ queryKey: ["cellular-profiles"] });
    void useWsStore.getState().hydrateBootstrap();
  }, [restored, qc]);

  // At the deadline the daemon reverts; ask it how that went instead of waiting for the frame.
  const left = pending ? secondsLeft(trialDeadlineMs(pending, receivedAt), now) : 0;
  const phase = pending ? trialPhase(pending, left) : "counting";
  const askedAtDue = useRef<string | null>(null);
  useEffect(() => {
    if (!pending || phase === "counting" || phaseWaits(phase)) return;
    const key = `${pending.id}:${pending.attempts}:${phase}`;
    if (askedAtDue.current === key) return;
    askedAtDue.current = key;
    const t = window.setTimeout(() => void useRevertStore.getState().refresh(), phase === "due" ? 3_000 : 1_000);
    return () => window.clearTimeout(t);
  }, [pending, phase]);
  // While retrying, re-read once the next attempt should have run.
  useEffect(() => {
    if (!pending || phase !== "retrying" || left > 0) return;
    const t = window.setTimeout(() => void useRevertStore.getState().refresh(), 2_500);
    return () => window.clearTimeout(t);
  }, [pending, phase, left]);
  // While the modem restarts or the link settles the WebSocket may be gone (the page reaches the
  // gateway over the link): ask every few seconds instead of waiting for the frame.
  useEffect(() => {
    if (!pending || !phaseWaits(phase)) return;
    const t = window.setInterval(() => void useRevertStore.getState().refresh(), 5_000);
    return () => window.clearInterval(t);
  }, [pending, phase]);

  if (!pending) return null;

  const what = trialSubject(pending.what);
  const busy = action !== "idle";
  const pct = pending.windowSecs > 0 ? Math.min(100, (left / pending.windowSecs) * 100) : 0;
  const retrying = phase === "retrying";
  const waiting = phaseWaits(phase) ? waitingText(phase, what, left) : null;
  const unverified = unverifiedText(pending);

  return (
    <div className={cn("qm-actionbar", retrying ? "bg-bad-soft" : "bg-warn-soft")} role="region" aria-label="Keep or revert the radio change">
      {/* Announced once when the bar appears; the countdown itself is not read out every second. */}
      <span className="qm-sr-only" role="alert">
        {retrying
          ? `The previous ${what} could not be restored yet. The gateway keeps trying.`
          : waiting
            ? waiting.title
            : `Keep the new ${what}? They are reverted automatically unless you keep them.`}
      </span>
      <div className="min-w-0 flex-1">
        <div className="flex items-baseline gap-x-2">
          <span className="qm-dot shrink-0 -translate-y-px" data-tone={retrying ? "bad" : "warn"} aria-hidden />
          {waiting ? (
            <span className="min-w-0 font-[550] text-ink">{waiting.title}</span>
          ) : phase === "counting" ? (
            <span className="min-w-0 font-[550] text-ink">
              Keep these {what}? <span className="font-normal text-ink-2">Reverting in</span> <span className="qm-fig whitespace-nowrap text-ink">{formatCountdown(left)}</span>
            </span>
          ) : phase === "due" ? (
            <span className="min-w-0 font-[550] text-ink">Restoring the previous {what}…</span>
          ) : (
            <span className="min-w-0 font-[550] text-ink">
              Restoring the previous {what}. <span className="font-normal text-ink-2">Next try in</span> <span className="qm-fig whitespace-nowrap text-ink">{formatCountdown(left)}</span>
            </span>
          )}
        </div>
        <div className={cn("mt-0.5 text-xs text-muted", !error && !keepBlocked && "truncate")} aria-live="polite">
          {error ? (
            <span className="text-bad-ink">{error}</span>
          ) : keepBlocked ? (
            <span className="text-bad-ink">{linkDownKeepText(keepBlocked, what)}</span>
          ) : retrying ? (
            <>
              The modem refused {pending.attempts === 1 ? "once" : `${pending.attempts} times`}
              {pending.lastError ? `: ${pending.lastError}` : ""}. The gateway keeps trying.
            </>
          ) : waiting ? (
            <>{waiting.detail}</>
          ) : unverified ? (
            <span className="text-warn-ink">{unverified}</span>
          ) : (
            <>
              Now: {verdict.headline}
              {verdict.path.value ? ` · ${verdict.path.value}` : ""}
            </>
          )}
        </div>
        {phase === "counting" && (
          <div className="mt-1.5 h-0.5 max-w-80 rounded-mark bg-fill" aria-hidden>
            <div className="h-full rounded-mark bg-warn" style={{ width: `${pct}%` }} />
          </div>
        )}
      </div>
      <div className="flex shrink-0 gap-2">
        <Button
          variant="secondary"
          onClick={() => void useRevertStore.getState().revert()}
          disabled={busy || phase === "due" || phase === "reverting"}
          loading={action === "reverting"}
        >
          {retrying ? "Try again now" : "Revert now"}
        </Button>
        <Button
          variant={keepBlocked ? "danger" : "primary"}
          onClick={() => void useRevertStore.getState().keep(Boolean(keepBlocked))}
          disabled={busy || phase === "reverting"}
          loading={action === "keeping"}
        >
          {keepBlocked ? "Keep anyway" : retrying ? "Keep new settings" : "Keep"}
        </Button>
      </div>
    </div>
  );
}
