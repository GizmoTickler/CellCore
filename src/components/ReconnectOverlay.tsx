import React, { useEffect, useState } from "react";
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
      <div className="w-full max-w-md rounded-sheet bg-raised p-6 shadow-float">
        <div className="flex items-center gap-2.5">
          <BrandMark />
          <h2 id="qm-reconnect-title" className="text-md font-semibold tracking-[-0.01em] text-ink">
            {title}
          </h2>
        </div>
        <p className="mt-3 text-ink-2">{detail}</p>
        <div className="qm-meter mt-4" data-tone={phase === "timeout" ? "warn" : phase === "back" ? "good" : "accent"} style={{ "--v": phase === "waiting" ? 0.15 : phase === "down" ? 0.6 : 1 } as React.CSSProperties} aria-hidden>
          <i />
        </div>
        <p id="qm-reconnect-status" role="status" aria-live="polite" className="mt-3 font-[550] text-ink">
          {status}
        </p>
        <p className="qm-fig mt-1 text-xs text-muted">{elapsed} s elapsed</p>
        {phase === "timeout" && (
          <div className="mt-4 flex flex-wrap gap-2">
            <button type="button" onClick={() => window.location.reload()} className="qm-btn qm-btn-primary">
              Reload now
            </button>
            <button type="button" onClick={dismiss} className="qm-btn">
              Keep working
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
