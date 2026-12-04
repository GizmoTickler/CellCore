import { useEffect, useRef, useState } from "react";
import { KEEP_WINDOW_S, secondsLeft } from "../lib/keep-or-revert.ts";
import { useLinkVerdict } from "../lib/use-link-verdict";
import { cn } from "../lib/utils";
import { Button, LiveDot, Modal } from "./ui";

/**
 * Shown right after a change that can cut the link. Counts down; "Keep" confirms the change,
 * "Revert" (or letting the time run out) restores the previous settings. The live link verdict is
 * shown so the decision is made on what the modem is doing now.
 */
export function KeepOrRevert({
  startedAt,
  what,
  onKeep,
  onRevert,
}: {
  /** When the change was applied (ms); null hides the dialog. */
  startedAt: number | null;
  /** What changed, as a noun phrase: "band and network mode settings". */
  what: string;
  onKeep: () => void;
  /** Restores the previous settings. Called once, by the button or when the time runs out. */
  onRevert: (automatic: boolean) => Promise<void>;
}) {
  const verdict = useLinkVerdict();
  const [left, setLeft] = useState(KEEP_WINDOW_S);
  const [reverting, setReverting] = useState(false);
  const fired = useRef(false);
  const revertRef = useRef(onRevert);
  revertRef.current = onRevert;

  useEffect(() => {
    if (startedAt == null) return;
    fired.current = false;
    setReverting(false);
    const tick = () => {
      const remaining = secondsLeft(startedAt, Date.now());
      setLeft(remaining);
      if (remaining === 0 && !fired.current) {
        fired.current = true;
        setReverting(true);
        void revertRef.current(true).finally(() => setReverting(false));
      }
    };
    tick();
    const id = window.setInterval(tick, 500);
    return () => window.clearInterval(id);
  }, [startedAt]);

  if (startedAt == null) return null;

  const revertNow = () => {
    if (fired.current) return;
    fired.current = true;
    setReverting(true);
    void revertRef.current(false).finally(() => setReverting(false));
  };

  return (
    <Modal open onClose={() => undefined} title="Keep these settings?" zIndexClass="z-[85]">
      <p>
        The new {what} are applied. Check that the connection came back, then keep them. If you do nothing, the previous settings are restored in{" "}
        <strong className="text-ink qm-tabular">{left} s</strong>.
      </p>
      <div className="mt-4 flex items-center gap-2.5 rounded-2xl border border-line bg-sunk px-3.5 py-3" role="status" aria-live="polite">
        <LiveDot tone={verdict.tone} />
        <div className="min-w-0">
          <div className={cn("text-[13.5px] font-bold", verdict.tone === "crimson" ? "text-crimson-ink" : verdict.tone === "saffron" ? "text-saffron-ink" : "text-ink")}>
            {verdict.headline}
          </div>
          <div className="truncate text-[12px] text-muted">{[verdict.path.value, verdict.signal.sub].filter(Boolean).join(" · ")}</div>
        </div>
      </div>
      <div className="mt-3 h-1.5 overflow-hidden rounded-full bg-line" aria-hidden>
        <div className="h-full rounded-full bg-ember transition-[width] duration-500 ease-linear" style={{ width: `${(left / KEEP_WINDOW_S) * 100}%` }} />
      </div>
      <div className="mt-5 flex flex-wrap justify-end gap-2">
        <Button variant="secondary" onClick={revertNow} disabled={reverting}>
          {reverting ? "Restoring…" : "Revert"}
        </Button>
        <Button variant="primary" onClick={onKeep} disabled={reverting}>
          Keep
        </Button>
      </div>
    </Modal>
  );
}
