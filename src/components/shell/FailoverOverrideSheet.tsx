import { AlertTriangle, ShieldAlert } from "lucide-react";
import { InspectorSheet } from "@/components/ui";
import { useFailoverOverrideStore } from "@/stores/failover-override-store";

/**
 * Right-hand InspectorSheet triggered globally when `client.ts` intercepts
 * HTTP `409 {"code":"failover_active"}`. Confirming transparently replays the
 * original request with `force: true`.
 */
export function FailoverOverrideSheet() {
  const pending = useFailoverOverrideStore((s) => s.pending);
  const confirm = useFailoverOverrideStore((s) => s.confirm);
  const cancel = useFailoverOverrideStore((s) => s.cancel);

  const f = pending?.failover ?? {};
  const bps = typeof f.throughputBps === "number" ? f.throughputBps : null;
  const source = typeof f.source === "string" ? f.source : null;

  return (
    <InspectorSheet
      open={pending !== null}
      onClose={cancel}
      title="Failover Active — Override Guard?"
      subtitle="This modem is currently carrying live failover traffic"
      footer={
        <div className="flex items-center justify-end gap-2">
          <button type="button" onClick={cancel} className="og-btn og-btn-sm">
            Abort Action
          </button>
          <button type="button" onClick={confirm} className="og-btn og-btn-danger og-btn-sm">
            Force Proceed Anyway
          </button>
        </div>
      }
    >
      <div className="space-y-4">
        <div className="flex items-start gap-2.5 rounded-xl border border-warn/45 bg-warn-soft p-3 text-xs text-warn-ink">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-warn" aria-hidden />
          <div className="space-y-1">
            <div className="font-semibold text-ink">Production failover traffic detected</div>
            <div className="font-mono text-[11px] text-muted">{pending?.path}</div>
            <div className="text-ink-2">{pending?.reason}</div>
          </div>
        </div>
        <div className="og-panel space-y-2 p-3 text-xs">
          <div className="flex items-center gap-2 font-semibold text-ink">
            <ShieldAlert className="h-4 w-4 text-bad" aria-hidden />
            Impact Warning
          </div>
          <p className="text-muted">
            Forcing this mutation replays the request with <code className="font-mono text-ink">force: true</code> and
            may interrupt active cellular bearers or drop upstream failover sessions.
          </p>
          {(source || bps != null) && (
            <div className="flex flex-wrap gap-3 pt-1 font-mono text-[11px] text-ink-2">
              {source && <span>Trigger: {source}</span>}
              {bps != null && <span>Load: {(bps / 1_000_000).toFixed(2)} Mbps</span>}
            </div>
          )}
        </div>
      </div>
    </InspectorSheet>
  );
}
