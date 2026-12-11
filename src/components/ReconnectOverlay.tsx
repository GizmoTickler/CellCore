import { useEffect, useState } from "react";
import { InspectorSheet } from "@/components/ui";
import { getAuthStatus } from "@/lib/api";
import { advanceReconnect, PROBE_INTERVAL_MS } from "@/lib/reconnect-policy.ts";
import { useReconnectStore } from "@/stores/reconnect-store";
import { holdTelemetry } from "@/stores/ws-store";

async function probe(): Promise<boolean> {
  try {
    await getAuthStatus();
    return true;
  } catch (err) {
    if (err && typeof err === "object" && "status" in err && typeof err.status === "number") {
      return err.status > 0 && err.status < 500;
    }
    return false;
  }
}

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

  const status =
    phase === "waiting"
      ? "Waiting for the gateway to go down…"
      : phase === "down"
        ? "Gateway is restarting. This studio will reload automatically when it returns."
        : phase === "back"
          ? "Gateway is back. Reloading…"
          : "Gateway has not returned yet. Verify network or power.";

  const pct = phase === "waiting" ? 20 : phase === "down" ? 65 : 100;

  return (
    <InspectorSheet
      open={active}
      onClose={dismiss}
      title={title || "Reconnecting to gateway"}
      subtitle={detail}
      footer={
        phase === "timeout" ? (
          <div className="flex items-center justify-end gap-2">
            <button type="button" onClick={dismiss} className="og-btn og-btn-sm">
              Keep working
            </button>
            <button type="button" onClick={() => window.location.reload()} className="og-btn og-btn-primary og-btn-sm">
              Reload now
            </button>
          </div>
        ) : undefined
      }
    >
      <div className="space-y-4">
        <div className="h-2 w-full overflow-hidden rounded-full bg-fill">
          <div
            className="h-full rounded-full bg-accent transition-all duration-300"
            style={{ width: `${pct}%` }}
          />
        </div>
        <p role="status" aria-live="polite" className="text-sm font-medium text-ink">
          {status}
        </p>
        <p className="tabular font-mono text-xs text-muted">{elapsed}s elapsed</p>
      </div>
    </InspectorSheet>
  );
}
