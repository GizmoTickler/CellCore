import { useEffect, useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ShieldCheck } from "lucide-react";
import { ApiError, disableTotp, getTotpStatus, renewTotpRecoveryCodes, setupTotp, verifyTotp, type TotpSetupResponse } from "@/lib/api";
import { qrToSvgPath } from "@/lib/qr-svg";
import { Callout, CopyButton, QueryErrorBanner } from "@/components/ui";
import { StatusPill } from "@/components/shell/OrbitalPrimitives";
import { formatDateTime, formatDuration, NO_DATA } from "@/lib/format";
import { useToastStore } from "@/stores/toast-store";
import { Disclosure, Info, SelectField, TextField } from "./form";

function RecoveryCodes({ codes, note }: { codes: string[]; note?: string }) {
  return (
    <div className="space-y-1.5">
      <div className="flex items-center justify-between">
        <span className="font-semibold text-ink">{codes.length} recovery codes, shown once</span>
        <CopyButton value={codes.join("\n")} label="Codes" />
      </div>
      {note && <p className="text-muted">{note}</p>}
      <div className="grid grid-cols-2 gap-1 font-mono text-[11px]">
        {codes.map((c) => (
          <span key={c} className="rounded border border-rule bg-raised px-2 py-1 text-center text-ink">{c}</span>
        ))}
      </div>
    </div>
  );
}

export function TotpPanel({ open }: { open: boolean }) {
  const qc = useQueryClient();
  const push = useToastStore((st) => st.push);
  const [busy, setBusy] = useState<string | null>(null);
  const [setup, setSetup] = useState<TotpSetupResponse | null>(null);
  const [code, setCode] = useState("");
  const [newCodes, setNewCodes] = useState<string[] | null>(null);
  const [lockedUntil, setLockedUntil] = useState(0);
  const [now, setNow] = useState(() => Date.now());
  const [algo, setAlgo] = useState<"SHA1" | "SHA256">("SHA1");
  const [issuer, setIssuer] = useState("");
  const [account, setAccount] = useState("");

  const totpQ = useQuery({
    queryKey: ["totp-status"],
    queryFn: () => getTotpStatus(),
    enabled: open,
  });

  useEffect(() => {
    if (!open) {
      setCode("");
      setNewCodes(null);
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
      if (e instanceof ApiError && e.status === 429 && typeof e.data?.retryAfterSecs === "number") {
        setLockedUntil(Date.now() + e.data.retryAfterSecs * 1000);
        return;
      }
      push("That did not work", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  };

  const st = totpQ.data;

  // Too many wrong codes: the gateway ignores codes for a while and says for how long.
  const reported = st?.lockedForSecs ?? 0;
  const seenAt = totpQ.dataUpdatedAt;
  useEffect(() => {
    if (reported > 0) setLockedUntil(seenAt + reported * 1000);
  }, [reported, seenAt]);
  useEffect(() => {
    if (lockedUntil <= Date.now()) return;
    setNow(Date.now());
    const id = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [lockedUntil]);
  const wait = Math.max(0, Math.ceil((lockedUntil - now) / 1000));

  return (
    <div className="space-y-3 text-xs">
      <QueryErrorBanner title="Two-step verification status unavailable" error={totpQ.error} onRetry={() => void totpQ.refetch()} />

      <div className="space-y-2 rounded-xl border border-rule bg-fill/50 p-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="flex items-center gap-1.5 font-semibold text-ink">
            <ShieldCheck className="h-3.5 w-3.5 text-accent" aria-hidden />
            Authenticator app
          </span>
          <span className="flex items-center gap-1.5">
            {st?.stepUpActive && <StatusPill tone="accent">Verified for this session</StatusPill>}
            <StatusPill tone={st?.enabled ? "good" : st ? "warn" : "neutral"} dot>
              {st ? (st.enabled ? "On" : st.pending ? "Waiting for a code" : "Off") : NO_DATA}
            </StatusPill>
          </span>
        </div>
        <Info
          rows={[
            ["Recovery codes left", st?.recoveryCodesRemaining],
            ["Set up", st?.enabled ? formatDateTime(st.enrolledAt) : null],
            ["Codes", st ? `${st.digits} digits, ${st.algorithm}, every ${st.periodSecs} s` : null],
            ["A code is good for", formatDuration(st?.stepUpTtlSecs)],
          ]}
        />
      </div>

      {st && !st.enabled && !setup && (
        <div className="space-y-3 rounded-xl border border-rule p-3">
          <p className="text-ink-2">Sensitive actions such as flashing firmware, writing the IMEI and AT commands then ask for a code.</p>
          <Disclosure title="Name and algorithm">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <TextField label="Name in the app" value={issuer} onChange={setIssuer} placeholder="CellCore" maxLength={64} mono={false} hint="Helps when you run more than one gateway." />
              <TextField label="Account in the app" value={account} onChange={setAccount} placeholder="root" maxLength={64} mono={false} />
            </div>
            <SelectField
              label="Algorithm"
              value={algo}
              onChange={(v) => setAlgo(v === "SHA256" ? "SHA256" : "SHA1")}
              options={[["SHA1", "SHA-1, works with every app"], ["SHA256", "SHA-256, not supported by all apps"]]}
            />
          </Disclosure>
          <div className="flex justify-end">
            <button
              type="button"
              disabled={busy != null}
              onClick={async () => {
                setBusy("totp-setup");
                try {
                  setSetup(await setupTotp({ algorithm: algo, ...(issuer.trim() ? { issuer: issuer.trim() } : {}), ...(account.trim() ? { account: account.trim() } : {}) }));
                } catch (e) {
                  push("Setup did not start", "error", e instanceof Error ? e.message : String(e));
                } finally {
                  setBusy(null);
                }
              }}
              className="og-btn og-btn-primary og-btn-sm"
            >
              {busy === "totp-setup" ? "Preparing…" : "Set up"}
            </button>
          </div>
        </div>
      )}

      {setup && (
        <div className="space-y-3 rounded-xl border border-rule bg-fill/50 p-3">
          <div className="flex items-center justify-between">
            <span className="font-semibold text-ink">Scan with your authenticator app</span>
            <span className="font-mono text-[10px] text-muted">
              {setup.algorithm} · {setup.digits}d · {setup.periodSecs}s
            </span>
          </div>

          {qr && (
            <div className="mx-auto w-48 rounded-xl border border-rule bg-white p-2.5 shadow-sm">
              <svg
                viewBox={qr.viewBox}
                role="img"
                aria-label="QR code for the authenticator app"
                shapeRendering="crispEdges"
                className="block h-auto w-full"
              >
                <rect width="100%" height="100%" fill="#ffffff" />
                <path d={qr.path} fill="#000000" />
              </svg>
            </div>
          )}

          {!qr && <p className="text-warn-ink">The QR code could not be drawn. Type the secret into the app instead.</p>}

          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-medium text-muted">Or type this secret</span>
              <CopyButton value={setup.secret} label="Secret" />
            </div>
            <div className="break-all rounded-lg border border-rule bg-raised px-2.5 py-1.5 font-mono text-[11px] text-ink">
              {setup.secret}
            </div>
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-medium text-muted">Setup link</span>
              <CopyButton value={setup.otpauthUri} label="Link" />
            </div>
            <div className="break-all rounded-lg border border-rule bg-raised px-2.5 py-1.5 font-mono text-[10px] text-muted">
              {setup.otpauthUri}
            </div>
          </div>

          <div className="border-t border-rule pt-2.5">
            <RecoveryCodes codes={setup.recoveryCodes} />
          </div>
        </div>
      )}

      {newCodes && (
        <div className="rounded-xl border border-rule bg-fill/50 p-3">
          <RecoveryCodes codes={newCodes} note="The earlier codes no longer work." />
        </div>
      )}
      {st?.enabled && !newCodes && st.recoveryCodesRemaining <= 2 && (
        <Callout tone="warn" title={st.recoveryCodesRemaining === 0 ? "No recovery codes left" : `Only ${st.recoveryCodesRemaining} recovery code${st.recoveryCodesRemaining === 1 ? "" : "s"} left`}>
          Without the app and without a recovery code, two-step verification can only be removed over SSH. Enter a code from the app below and get new ones.
        </Callout>
      )}

      {wait > 0 && (
        <Callout tone="warn" role="status" title="Too many wrong codes">
          The gateway accepts codes again in <span className="tabular font-mono">{formatDuration(wait)}</span>. Password sign-in still works.
        </Callout>
      )}
      {(setup || st?.enabled || st?.pending) && <div className="flex flex-wrap items-end gap-2">
        <TextField label="Code from the app, or a recovery code" value={code} onChange={setCode} autoComplete="one-time-code" className="min-w-[180px] flex-1" />
        <button
          type="button"
          disabled={busy != null || wait > 0 || !code.trim()}
          onClick={() =>
            void runAct("totp-verify", () => verifyTotp(code.trim()), "Code accepted", () => {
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
            disabled={busy != null || wait > 0 || !code.trim()}
            onClick={() =>
              void runAct("totp-codes", async () => setNewCodes((await renewTotpRecoveryCodes(code.trim())).recoveryCodes), "New recovery codes, save them now", () => setCode(""))
            }
            className="og-btn og-btn-sm shrink-0"
          >
            New recovery codes
          </button>
        )}
        {st?.enabled && (
          <button
            type="button"
            disabled={busy != null || wait > 0 || !code.trim()}
            onClick={() =>
              void runAct("totp-dis", () => disableTotp({ code: code.trim() }), "Two-step verification is off", () => {
                setCode("");
                setSetup(null);
              })
            }
            className="og-btn og-btn-danger og-btn-sm shrink-0"
          >
            Turn off
          </button>
        )}
      </div>}
    </div>
  );
}
