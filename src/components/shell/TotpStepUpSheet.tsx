import { useState } from "react";
import { ShieldCheck } from "lucide-react";
import { InspectorSheet } from "@/components/ui";
import { useTotpStore } from "@/stores/totp-store";

/**
 * Inline right-hand InspectorSheet triggered globally when `client.ts`
 * intercepts HTTP `403 {"error":"totp_required"}`. Submitting a 6-digit
 * TOTP or recovery code transparently replays the original request with
 * `X-CellCore-Totp`.
 */
export function TotpStepUpSheet() {
  const pending = useTotpStore((s) => s.pending);
  const submitCode = useTotpStore((s) => s.submitCode);
  const cancel = useTotpStore((s) => s.cancel);
  const [code, setCode] = useState("");

  function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!code.trim()) return;
    const val = code.trim();
    setCode("");
    submitCode(val);
  }

  return (
    <InspectorSheet
      open={pending !== null}
      onClose={() => {
        setCode("");
        cancel();
      }}
      title="TOTP Step-Up Verification"
      subtitle="High-impact action requires a 6-digit authenticator code or recovery code"
      footer={
        <div className="flex items-center justify-end gap-2">
          <button
            type="button"
            onClick={() => {
              setCode("");
              cancel();
            }}
            className="og-btn og-btn-sm"
          >
            Cancel
          </button>
          <button type="submit" form="totp-stepup-form" disabled={!code.trim()} className="og-btn og-btn-primary og-btn-sm">
            Verify & Replay
          </button>
        </div>
      }
    >
      <form id="totp-stepup-form" onSubmit={onSubmit} className="space-y-4">
        <div className="flex items-start gap-2.5 rounded-xl border border-accent/35 bg-accent-soft p-3 text-xs text-ink-2">
          <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-accent" aria-hidden />
          <div className="space-y-1">
            <div className="font-semibold text-ink">Step-up authentication required</div>
            <div className="font-mono text-[11px] text-muted">{pending?.path}</div>
            {pending?.reason && <div>{pending.reason}</div>}
          </div>
        </div>
        <label className="block space-y-1.5">
          <span className="text-xs font-medium text-ink">Authenticator or Recovery Code</span>
          <input
            type="text"
            inputMode="numeric"
            autoComplete="one-time-code"
            value={code}
            onChange={(e) => setCode(e.target.value)}
            placeholder="123456 or XXXX-XXXX"
            className="og-input font-mono text-base tracking-[0.14em]"
          />
        </label>
      </form>
    </InspectorSheet>
  );
}
