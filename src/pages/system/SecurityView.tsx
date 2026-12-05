import { Check, Minus } from "lucide-react";
import { cn } from "../../lib/utils";
import { Button, Callout, Cols, Field, Switch } from "../../components/ui";
import { SecretInput } from "../admin/shared";
import type { SystemController } from "./useSystemController";
import { AcmeCertCard } from "./AcmeCertCard";
import { ApiTokensCard } from "./ApiTokensCard";
import { AuditLogCard } from "./AuditLogCard";
import { SecurityPostureCard } from "./SecurityPostureCard";

function Rule({ ok, children }: { ok: boolean; children: React.ReactNode }) {
  return (
    <li className={cn("flex items-center gap-2 text-xs", ok ? "text-good-ink" : "text-muted")}>
      {ok ? <Check className="h-3.5 w-3.5" aria-hidden /> : <Minus className="h-3.5 w-3.5" aria-hidden />}
      {children}
      <span className="qm-sr-only">{ok ? " (met)" : " (not met yet)"}</span>
    </li>
  );
}

export function SecurityView({ ctl }: { ctl: SystemController }) {
  const s = ctl.settings;
  const longEnough = ctl.newPassword.length >= 8;
  const matches = ctl.newPassword.length > 0 && ctl.newPassword === ctl.confirmPassword;

  return (
    <>
      <SecurityPostureCard />

      <Cols>
        <section aria-labelledby="qm-sec-pw">
          <div className="qm-sec-h">
            <h2 id="qm-sec-pw" className="qm-eyebrow">
              Password
            </h2>
          </div>
          <p className="max-w-prose text-xs text-muted">One password signs in to this console and to the gateway's root account over SSH.</p>
          <form onSubmit={ctl.handlePasswordChange} className="mt-2">
            <div className="border-t border-rule">
              <Field label="Current password" htmlFor="qm-pw-old">
                <SecretInput id="qm-pw-old" value={ctl.oldPassword} onChange={(e) => ctl.setOldPassword(e.target.value)} autoComplete="current-password" required />
              </Field>
              <Field label="New password" htmlFor="qm-pw-new">
                <SecretInput id="qm-pw-new" value={ctl.newPassword} onChange={(e) => ctl.setNewPassword(e.target.value)} autoComplete="new-password" required />
              </Field>
              <Field label="New password again" htmlFor="qm-pw-confirm">
                <SecretInput id="qm-pw-confirm" value={ctl.confirmPassword} onChange={(e) => ctl.setConfirmPassword(e.target.value)} autoComplete="new-password" required />
                <ul className="mt-2 space-y-1">
                  <Rule ok={longEnough}>At least 8 characters</Rule>
                  <Rule ok={matches}>Both entries match</Rule>
                </ul>
              </Field>
            </div>
            <Callout tone="warn" className="mt-4" title="Signs out every other browser and cancels all API tokens">
              Anything that uses a token, such as a monitoring scraper or a home automation hub, needs a new one afterwards.
            </Callout>
            <Button type="submit" variant="primary" className="mt-4" loading={ctl.busy === "pw"} disabled={!longEnough || !matches || !ctl.oldPassword}>
              {ctl.busy === "pw" ? "Changing…" : "Change password"}
            </Button>
          </form>
        </section>

        <section aria-labelledby="qm-sec-conn">
          <div className="qm-sec-h">
            <h2 id="qm-sec-conn" className="qm-eyebrow">
              Connection
            </h2>
          </div>
          <Switch
            label="Always use HTTPS"
            description="A browser that opens the console over plain HTTP is sent to the encrypted address."
            checked={Boolean(s?.httpsRedirect ?? true)}
            onChange={(v) => ctl.updateSettings({ httpsRedirect: v })}
            disabled={ctl.busy === "settings"}
          />
          <p className="mt-4 max-w-prose text-xs text-muted">
            Until a trusted certificate is installed below, the browser warns about the gateway's self-signed certificate. The connection is still encrypted.
          </p>
        </section>
      </Cols>

      <AcmeCertCard />
      <ApiTokensCard />
      <AuditLogCard />
    </>
  );
}
