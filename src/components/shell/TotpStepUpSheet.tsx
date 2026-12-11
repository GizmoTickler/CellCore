import { useState } from "react";
import { AlertTriangle, ShieldCheck } from "lucide-react";
import { InspectorSheet } from "@/components/ui";
import { useTotpStore } from "@/stores/totp-store";

/**
 * Inline right-hand InspectorSheet triggered globally when `client.ts`
 * intercepts HTTP `403 {"error":"totp_required"}` or HTTP `428 {"confirm":"..."}`.
 * Submitting transparently replays the original request with `X-CellCore-Totp`
 * or the typed confirmation phrase.
 */
export function TotpStepUpSheet() {
  const pending = useTotpStore((s) => s.pending);
  const submitCode = useTotpStore((s) => s.submitCode);
  const cancel = useTotpStore((s) => s.cancel);
  const [code, setCode] = useState("");

  const isConfirm = pending?.kind === "confirm";
  const canSubmit = isConfirm
    ? code.trim() === (pending?.expectedPhrase ?? "")
    : code.trim().length > 0;

  function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!canSubmit) return;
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
      title={isConfirm ? "Confirm High-Impact Mutation" : "TOTP Step-Up Verification"}
      subtitle={
        isConfirm
          ? `Type "${pending?.expectedPhrase ?? ""}" to authorize and replay this request`
          : "High-impact action requires a 6-digit authenticator code or recovery code"
      }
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
          <button
            type="submit"
            form="totp-stepup-form"
            disabled={!canSubmit}
            className={isConfirm ? "og-btn og-btn-danger og-btn-sm" : "og-btn og-btn-primary og-btn-sm"}
          >
            {isConfirm ? "Confirm & Execute" : "Verify & Replay"}
          </button>
        </div>
      }
    >
      <form id="totp-stepup-form" onSubmit={onSubmit} className="space-y-4">
        <div
          className={
            isConfirm
              ? "flex items-start gap-2.5 rounded-xl border border-warn/45 bg-warn-soft p-3 text-xs text-warn-ink"
              : "flex items-start gap-2.5 rounded-xl border border-accent/35 bg-accent-soft p-3 text-xs text-ink-2"
          }
        >
          {isConfirm ? (
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-warn" aria-hidden />
          ) : (
            <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-accent" aria-hidden />
          )}
          <div className="space-y-1">
            <div className="font-semibold text-ink">
              {isConfirm ? "Safety confirmation required" : "Step-up authentication required"}
            </div>
            <div className="font-mono text-[11px] text-muted">{pending?.path}</div>
            {pending?.reason && <div className="text-ink-2">{pending.reason}</div>}
          </div>
        </div>
        <label className="block space-y-1.5">
          <span className="text-xs font-medium text-ink">
            {isConfirm ? (
              <>
                Type <code className="font-mono font-semibold text-warn-ink">{pending?.expectedPhrase}</code> to confirm
              </>
            ) : (
              "Authenticator or Recovery Code"
            )}
          </span>
          <input
            type="text"
            inputMode={isConfirm ? "text" : "numeric"}
            autoComplete={isConfirm ? "off" : "one-time-code"}
            value={code}
            onChange={(e) => setCode(e.target.value)}
            placeholder={isConfirm ? pending?.expectedPhrase ?? "" : "123456 or XXXX-XXXX"}
            className={isConfirm ? "og-input font-mono text-sm" : "og-input font-mono text-base tracking-[0.14em]"}
          />
        </label>
      </form>
    </InspectorSheet>
  );
}
