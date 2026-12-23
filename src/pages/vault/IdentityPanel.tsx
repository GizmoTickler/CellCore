import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { changePassword, getApiTokens, getModemSecrets, setModemImei } from "@/lib/api";
import { NO_DATA } from "@/lib/format";
import { passwordProblems } from "@/lib/setup-state";
import { Callout, CopyButton, QueryErrorBanner } from "@/components/ui";
import type { ApiTokenInfo, ModemSecrets } from "@/types/system";
import { Check, PhraseConfirm, TextField, useAction } from "./form";

export function IdentityPanel({ open }: { open: boolean }) {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["modem-secrets"], queryFn: () => getModemSecrets<ModemSecrets>(), enabled: open });
  const tokQ = useQuery({ queryKey: ["api-tokens"], queryFn: () => getApiTokens<{ tokens: ApiTokenInfo[] }>(), enabled: open });
  const { act, busy } = useAction();

  const [cur, setCur] = useState("");
  const [next, setNext] = useState("");
  const [again, setAgain] = useState("");
  const [pwResult, setPwResult] = useState<{ revoked: number; warning: string } | null>(null);

  const [imei, setImei] = useState("");
  const [imeiPw, setImeiPw] = useState("");
  const [applyNow, setApplyNow] = useState(false);
  const [confirming, setConfirming] = useState(false);

  const issues = next ? passwordProblems(next, again, cur) : [];
  const tokenCount = tokQ.data?.tokens?.length ?? null;
  const id = q.data;
  const previous = id?.previousImei;

  return (
    <div className="space-y-4 text-xs">
      <QueryErrorBanner title="Modem identity unavailable" error={q.error} onRetry={() => void q.refetch()} />
      <div className="space-y-1.5 rounded-xl border border-rule bg-fill/50 p-3">
        <div className="font-semibold text-ink">Modem and SIM</div>
        {(
          [
            ["IMEI", id?.imei],
            ["Previous IMEI", previous],
            ["ICCID", id?.iccid],
            ["IMSI", id?.imsi],
            ["Phone number", id?.phoneNumber],
          ] as const
        ).map(([label, val]) => (
          <div key={label} className="flex items-center justify-between gap-2">
            <span className="text-muted">{label}</span>
            <span className="flex min-w-0 items-center gap-1.5">
              <span className="break-all font-mono text-ink">{val || NO_DATA}</span>
              {val && <CopyButton value={val} label={label} />}
            </span>
          </div>
        ))}
      </div>

      <form
        className="space-y-3 rounded-xl border border-rule p-3"
        onSubmit={(e) => {
          e.preventDefault();
          void act(
            "pw",
            async () => {
              const res = await changePassword({ currentPassword: cur, newPassword: next });
              setPwResult({
                revoked: res.revokedTokens ?? 0,
                warning: res.warning ?? (res.tokenRevocationPersisted === false ? "The token file could not be updated. A restart may make the old tokens valid again." : ""),
              });
              setCur("");
              setNext("");
              setAgain("");
            },
            { ok: "Password changed", fail: "Password was not changed", keys: [["api-tokens"], ["security-audit"]] }
          );
        }}
      >
        <div className="font-semibold text-ink">Administrator password</div>
        <Callout tone="warn" title={`Changing the password revokes every API token${tokenCount ? ` (${tokenCount} now)` : ""}`}>
          Other signed-in sessions end too. Scripts and dashboards need new tokens. The same password signs in to SSH as root.
        </Callout>
        <TextField label="Current password" type="password" autoComplete="current-password" value={cur} onChange={setCur} />
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <TextField label="New password" type="password" autoComplete="new-password" maxLength={256} value={next} onChange={setNext} error={issues[0]} />
          <TextField label="New password again" type="password" autoComplete="new-password" maxLength={256} value={again} onChange={setAgain} />
        </div>
        {pwResult && (
          <Callout
            tone={pwResult.warning ? "bad" : "good"}
            role="status"
            title={pwResult.revoked > 0 ? `Password changed. ${pwResult.revoked} API token${pwResult.revoked === 1 ? " was" : "s were"} revoked.` : "Password changed. There were no API tokens to revoke."}
          >
            {pwResult.warning}
          </Callout>
        )}
        <div className="flex justify-end">
          <button type="submit" disabled={busy != null || !cur || !next || issues.length > 0} className="og-btn og-btn-primary og-btn-sm">
            {busy === "pw" ? "Changing…" : "Change password"}
          </button>
        </div>
      </form>

      <div className="space-y-3 rounded-xl border border-rule p-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="font-semibold text-ink">Write the modem IMEI</span>
          {previous && (
            <button type="button" onClick={() => setImei(previous)} className="og-btn og-btn-sm">Use previous IMEI</button>
          )}
        </div>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <TextField label="New IMEI" inputMode="numeric" value={imei} onChange={setImei} error={imei && !/^\d{15}$/.test(imei.trim()) ? "An IMEI has 15 digits." : null} />
          <TextField label="Administrator password" type="password" autoComplete="off" value={imeiPw} onChange={setImeiPw} />
        </div>
        <Check label="Restart the gateway now" hint="About 90 seconds without a connection. The modem uses the new IMEI only after a restart." checked={applyNow} onChange={setApplyNow} />
        {confirming ? (
          <PhraseConfirm
            phrase="WRITE-IMEI"
            label={`Write IMEI ${imei.trim()} to the modem?`}
            confirmLabel="Write IMEI"
            busy={busy === "imei"}
            onCancel={() => setConfirming(false)}
            onConfirm={() =>
              void act("imei", () => setModemImei({ imei: imei.trim(), password: imeiPw, applyNow }), {
                ok: applyNow ? "IMEI written, the gateway restarts" : "IMEI written, used after the next restart",
                fail: "IMEI change failed",
              }).then((ok) => {
                setConfirming(false);
                setImeiPw("");
                if (ok) void qc.invalidateQueries({ queryKey: ["modem-secrets"] });
              })
            }
          />
        ) : (
          <div className="flex justify-end">
            <button type="button" disabled={busy != null || !/^\d{15}$/.test(imei.trim()) || !imeiPw} onClick={() => setConfirming(true)} className="og-btn og-btn-danger og-btn-sm">
              Write IMEI
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
