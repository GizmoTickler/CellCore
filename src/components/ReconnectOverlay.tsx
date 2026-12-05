import { useEffect, useState } from "react";
import { BrandMark } from "./brand";
import { advanceReconnect, PROBE_INTERVAL_MS } from "../lib/reconnect-policy.ts";
import { useReconnectStore } from "../stores/reconnect-store";
import { holdTelemetry } from "../stores/ws-store";

/** Any HTTP answer, even 401, means the gateway's web server is up again. */
async function probe(): Promise<boolean> {
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), 1_800);
  try {
    const res = await fetch("/api/v1/auth/status", { cache: "no-store", credentials: "same-origin", signal: controller.signal });
    return res.status < 500;
  } catch {
    return false;
  } finally {
    window.clearTimeout(timer);
  }
}

/**
 * Covers the console after an action that restarts the gateway or drops the link (reboot,
 * update, firmware slot switch). It says what is happening, watches for the gateway to go away and
 * come back, then reloads the page so the session check and any new build are picked up. Without
 * it the owner is left with a "Disconnected" badge and error toasts and has to guess.
 */
export function ReconnectOverlay() {
  const active = useReconnectStore((s) => s.active);
  const title = useReconnectStore((s) => s.title);
  const detail = useReconnectStore((s) => s.detail);
  const phase = useReconnectStore((s) => s.progress?.phase ?? "waiting");
  const startedAt = useReconnectStore((s) => s.progress?.startedAt ?? 0);
  const dismiss = useReconnectStore((s) => s.dismiss);
  const [elapsed, setElapsed] = useState(0);

  useEffect(() => {
    if (!active) return;
    const release = holdTelemetry();
    let stopped = false;
    let timer = 0;
    const tick = async () => {
      const ok = await probe();
      if (stopped) return;
      const st = useReconnectStore.getState();
      if (!st.progress) return;
      const next = advanceReconnect(st.progress, ok, Date.now(), st.limits);
      if (next !== st.progress) st.setProgress(next);
      setElapsed(Math.round((Date.now() - next.startedAt) / 1000));
      if (next.phase === "back") {
        // A full reload re-runs the session check and loads whatever build the gateway now serves.
        window.setTimeout(() => window.location.reload(), 600);
        return;
      }
      timer = window.setTimeout(tick, PROBE_INTERVAL_MS);
    };
    timer = window.setTimeout(tick, PROBE_INTERVAL_MS);
    return () => {
      stopped = true;
      window.clearTimeout(timer);
      release();
    };
  }, [active, startedAt]);

  if (!active) return null;

  const status =
    phase === "waiting"
      ? "Waiting for the gateway to go down…"
      : phase === "down"
        ? "The gateway is restarting. This page continues on its own when it is back."
        : phase === "back"
          ? "The gateway is back. Reloading…"
          : "The gateway has not come back yet. It may have a new address, or need a power cycle.";

  return (
    <div className="qm-scrim fixed inset-0 z-[90] flex items-center justify-center p-4" role="alertdialog" aria-modal="true" aria-labelledby="qm-reconnect-title" aria-describedby="qm-reconnect-status">
      <div className="qm-card qm-dialog w-full max-w-md p-6 shadow-[var(--qm-shadow-pop)]">
        <div className="flex items-center gap-3">
          <BrandMark />
          <h2 id="qm-reconnect-title" className="qm-display text-[1.3rem] font-semibold text-ink">
            {title}
          </h2>
        </div>
        <p className="mt-3 text-[13.5px] text-ink-2">{detail}</p>
        <div className="mt-4 h-1.5 overflow-hidden rounded-full bg-line" aria-hidden>
          <div
            className={phase === "timeout" ? "h-full w-full bg-saffron" : phase === "back" ? "h-full w-full bg-jade" : "h-full w-1/3 rounded-full bg-ember animate-pulse"}
          />
        </div>
        <p id="qm-reconnect-status" role="status" aria-live="polite" className="mt-3 text-[13px] font-semibold text-ink">
          {status}
        </p>
        <p className="mt-1 text-[12px] text-muted qm-tabular">{elapsed} s elapsed</p>
        {phase === "timeout" && (
          <div className="mt-4 flex flex-wrap gap-2">
            <button type="button" onClick={() => window.location.reload()} className="qm-btn inline-flex h-10 items-center rounded-full bg-ember px-5 text-[13.5px] font-semibold text-on-ember cursor-pointer">
              Reload now
            </button>
            <button type="button" onClick={dismiss} className="qm-btn inline-flex h-10 items-center rounded-full border border-line bg-raised px-5 text-[13.5px] font-semibold text-ink cursor-pointer">
              Keep working
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
