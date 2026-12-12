import { useEffect, useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ShieldCheck } from "lucide-react";
import { disableTotp, getTotpStatus, setupTotp, verifyTotp, type TotpSetupResponse } from "@/lib/api";
import { qrToSvgPath } from "@/lib/qr-svg";
import { CopyButton, QueryErrorBanner } from "@/components/ui";
import { StatusPill } from "@/components/shell/OrbitalPrimitives";
import { useToastStore } from "@/stores/toast-store";

export function TotpPanel({ open }: { open: boolean }) {
  const qc = useQueryClient();
  const push = useToastStore((st) => st.push);
  const [busy, setBusy] = useState<string | null>(null);
  const [setup, setSetup] = useState<TotpSetupResponse | null>(null);
  const [code, setCode] = useState("");
  const [algo, setAlgo] = useState<"SHA1" | "SHA256">("SHA1");

  const totpQ = useQuery({
    queryKey: ["totp-status"],
    queryFn: () => getTotpStatus(),
    enabled: open,
  });

  useEffect(() => {
    if (!open) {
      setCode("");
    }
  }, [open]);

  const qr = useMemo(() => {
    if (!setup?.otpauthUri) return null;
    try {
      return qrToSvgPath(setup.otpauthUri, "M", 4);
    } catch {
      return null;
    }
  }, [setup?.otpauthUri]);

  const runAct = async (key: string, fn: () => Promise<unknown>, okMsg: string, onOk?: () => void) => {
    setBusy(key);
    try {
      await fn();
      push(okMsg, "success");
      onOk?.();
      void qc.invalidateQueries({ queryKey: ["totp-status"] });
    } catch (e) {
      push("Operation failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  };

  const st = totpQ.data;
  const recoveryText = setup?.recoveryCodes.join("\n") ?? "";

  return (
    <div className="space-y-3 text-xs">
      <QueryErrorBanner title="TOTP status unavailable" error={totpQ.error} onRetry={() => void totpQ.refetch()} />

      <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rule bg-fill/50 p-3">
        <div>
          <div className="flex items-center gap-1.5 font-semibold text-ink">
            <ShieldCheck className="h-3.5 w-3.5 text-accent" aria-hidden />
            RFC 6238 Step-Up MFA
          </div>
          <div className="mt-0.5 font-mono text-[11px] text-muted">
            {st?.algorithm ?? "SHA1"} · {st?.digits ?? 6} digits · {st?.periodSecs ?? 30}s ·{" "}
            <span className="tabular">{st?.recoveryRemaining ?? 0}</span> recovery left
          </div>
        </div>
        <div className="flex items-center gap-1.5">
          {st?.elevated && (
            <StatusPill tone="accent" mono>
              Elevated{st.elevatedRemainingSecs ? ` ${st.elevatedRemainingSecs}s` : ""}
            </StatusPill>
          )}
          <StatusPill tone={st?.enabled ? "good" : "warn"} dot>
            {st?.enabled ? "Enabled" : st?.pending ? "Pending Verify" : "Disabled"}
          </StatusPill>
        </div>
      </div>

      {!st?.enabled && !setup && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rule p-3">
          <label className="flex items-center gap-2 text-muted">
            HMAC Algorithm
            <select
              value={algo}
              onChange={(e) => setAlgo(e.target.value === "SHA256" ? "SHA256" : "SHA1")}
              className="og-input w-28 font-mono text-xs"
            >
              <option value="SHA1">SHA1 (Std)</option>
              <option value="SHA256">SHA256</option>
            </select>
          </label>
          <button
            type="button"
            disabled={busy != null}
            onClick={async () => {
              setBusy("totp-setup");
              try {
                const res = await setupTotp({ algorithm: algo });
                setSetup(res);
                push("TOTP secret generated — scan QR and verify a 6-digit code", "success");
              } catch (e) {
                push("Setup failed", "error", e instanceof Error ? e.message : String(e));
              } finally {
                setBusy(null);
              }
            }}
            className="og-btn og-btn-primary og-btn-sm"
          >
            {busy === "totp-setup" ? "Generating…" : "Begin TOTP Enrollment"}
          </button>
        </div>
      )}

      {setup && (
        <div className="space-y-3 rounded-xl border border-rule bg-fill/50 p-3">
          <div className="flex items-center justify-between">
            <span className="font-semibold text-ink">Scan with Authenticator App</span>
            <span className="font-mono text-[10px] text-muted">
              {setup.algorithm} · {setup.digits}d · {setup.periodSecs}s
            </span>
          </div>

          {qr && (
            <div className="mx-auto w-48 rounded-xl border border-rule bg-white p-2.5 shadow-sm">
              <svg
                viewBox={qr.viewBox}
                role="img"
                aria-label="TOTP enrollment QR code"
                shapeRendering="crispEdges"
                className="block h-auto w-full"
              >
                <rect width="100%" height="100%" fill="#ffffff" />
                <path d={qr.path} fill="#000000" />
              </svg>
            </div>
          )}

          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-medium text-muted">Manual Base32 Secret</span>
              <CopyButton value={setup.secret} label="Copy Secret" />
            </div>
            <div className="break-all rounded-lg border border-rule bg-raised px-2.5 py-1.5 font-mono text-[11px] text-ink">
              {setup.secret}
            </div>
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-medium text-muted">otpauth:// URI</span>
              <CopyButton value={setup.otpauthUri} label="Copy URI" />
            </div>
            <div className="break-all rounded-lg border border-rule bg-raised px-2.5 py-1.5 font-mono text-[10px] text-muted">
              {setup.otpauthUri}
            </div>
          </div>

          <div className="space-y-1.5 border-t border-rule pt-2.5">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-ink">
                {setup.recoveryCodes.length} Single-Use Recovery Codes (shown once)
              </span>
              <CopyButton value={recoveryText} label="Copy All Recovery Codes" />
            </div>
            <div className="grid grid-cols-2 gap-1 font-mono text-[11px]">
              {setup.recoveryCodes.map((c) => (
                <span key={c} className="rounded border border-rule bg-raised px-2 py-1 text-center text-ink">
                  {c}
                </span>
              ))}
            </div>
          </div>
        </div>
      )}

      <div className="flex gap-2">
        <input
          value={code}
          onChange={(e) => setCode(e.target.value)}
          placeholder="6-digit code or recovery code"
          autoComplete="one-time-code"
          className="og-input font-mono tabular"
        />
        <button
          type="button"
          disabled={busy != null || !code.trim()}
          onClick={() =>
            void runAct("totp-verify", () => verifyTotp(code.trim()), "TOTP verified", () => {
              setCode("");
              setSetup(null);
            })
          }
          className="og-btn og-btn-primary og-btn-sm shrink-0"
        >
          {busy === "totp-verify" ? "Verifying…" : "Verify"}
        </button>
        {st?.enabled && (
          <button
            type="button"
            disabled={busy != null || !code.trim()}
            onClick={() =>
              void runAct("totp-dis", () => disableTotp({ code: code.trim() }), "TOTP disabled", () => {
                setCode("");
                setSetup(null);
              })
            }
            className="og-btn og-btn-danger og-btn-sm shrink-0"
          >
            Disable
          </button>
        )}
      </div>
    </div>
  );
}
