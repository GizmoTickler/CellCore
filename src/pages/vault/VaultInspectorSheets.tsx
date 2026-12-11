import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Trash2 } from "lucide-react";
import {
  changePassword, createApiToken, deleteAcmeConfig, deleteApiToken, deleteSmsMessage, disableTotp, getAcmeStatus,
  getApiTokens, getLinkwatch, getModemSecrets, getNotifyConfig, getSmsInbox, getTotpStatus, issueAcmeCert,
  saveAcmeConfig, saveLinkwatch, saveNotifyConfig, sendSmsMessage, setModemImei, setupTotp, testNotify, verifyTotp,
  type TotpSetupResponse,
} from "@/lib/api";
import { NO_DATA } from "@/lib/format";
import { InspectorSheet, QueryErrorBanner } from "@/components/ui";
import { InlineConfirmBox, StatusPill } from "@/components/shell/OrbitalPrimitives";
import { useToastStore } from "@/stores/toast-store";

export type VaultSheetMode = "acme" | "totp" | "tokens" | "identity" | "linkwatch" | "notify";
type Rec = Record<string, unknown>;
const rec = (v: unknown): Rec => (v && typeof v === "object" ? (v as Rec) : {});
const arr = (v: unknown): Rec[] => (Array.isArray(v) ? (v as Rec[]) : []);
const s = (v: unknown, fb = ""): string => (typeof v === "string" ? v : v != null ? String(v) : fb);

export function VaultInspectorSheets({ open, mode, onClose }: { open: boolean; mode: VaultSheetMode; onClose: () => void }) {
  const qc = useQueryClient();
  const push = useToastStore((st) => st.push);
  const [busy, setBusy] = useState<string | null>(null);

  const [acmeIssuer, setAcmeIssuer] = useState("google");
  const [acmeDomains, setAcmeDomains] = useState("");
  const [acmeEmail, setAcmeEmail] = useState("");
  const [acmeEabKid, setAcmeEabKid] = useState("");
  const [acmeEabHmac, setAcmeEabHmac] = useState("");
  const [acmeDnsProv, setAcmeDnsProv] = useState("zonecore");

  const [totpSetup, setTotpSetup] = useState<TotpSetupResponse | null>(null);
  const [totpCode, setTotpCode] = useState("");

  const [tokName, setTokName] = useState("");
  const [tokKind, setTokKind] = useState("read");
  const [createdTok, setCreatedTok] = useState<string | null>(null);

  const [curPw, setCurPw] = useState("");
  const [newPw, setNewPw] = useState("");
  const [newImei, setNewImei] = useState("");
  const [confirmImei, setConfirmImei] = useState(false);
  const [imeiPhrase, setImeiPhrase] = useState("");

  const [lwEnabled, setLwEnabled] = useState(true);
  const [lwTarget, setLwTarget] = useState("1.1.1.1");
  const [lwInterval, setLwInterval] = useState("30");
  const [lwFailures, setLwFailures] = useState("3");

  const [notEnabled, setNotEnabled] = useState(false);
  const [notWebhook, setNotWebhook] = useState("");
  const [smsTo, setSmsTo] = useState("");
  const [smsText, setSmsText] = useState("");

  const acmeQ = useQuery({ queryKey: ["acme-status"], queryFn: () => getAcmeStatus<Rec>(), enabled: open && mode === "acme" });
  const totpQ = useQuery({ queryKey: ["totp-status"], queryFn: () => getTotpStatus(), enabled: open && mode === "totp" });
  const tokQ = useQuery({ queryKey: ["api-tokens"], queryFn: () => getApiTokens<Rec>(), enabled: open && mode === "tokens" });
  const secQ = useQuery({ queryKey: ["modem-secrets"], queryFn: () => getModemSecrets<Rec>(), enabled: open && mode === "identity" });
  const lwQ = useQuery({ queryKey: ["linkwatch"], queryFn: () => getLinkwatch<Rec>(), enabled: open && mode === "linkwatch" });
  const notQ = useQuery({ queryKey: ["notify-cfg"], queryFn: () => getNotifyConfig<Rec>(), enabled: open && mode === "notify" });
  const smsQ = useQuery({ queryKey: ["sms-inbox"], queryFn: () => getSmsInbox<Rec>(), enabled: open && mode === "notify" });

  useEffect(() => {
    if (!open) return;
    setConfirmImei(false);
    setImeiPhrase("");
    setCreatedTok(null);
    if (mode === "acme" && acmeQ.data) {
      const cfg = rec(acmeQ.data.config);
      setAcmeIssuer(s(cfg.issuer, "google"));
      setAcmeDomains(Array.isArray(cfg.domains) ? cfg.domains.join(", ") : "");
      setAcmeEmail(s(cfg.email));
      setAcmeEabKid(s(cfg.eabKid));
      setAcmeEabHmac("");
      setAcmeDnsProv(s(cfg.dnsProvider, "zonecore"));
    } else if (mode === "linkwatch" && lwQ.data) {
      setLwEnabled(Boolean(lwQ.data.enabled));
      setLwTarget(s(lwQ.data.target ?? lwQ.data.pingTarget, "1.1.1.1"));
      setLwInterval(s(lwQ.data.intervalSec ?? lwQ.data.interval, "30"));
      setLwFailures(s(lwQ.data.failures ?? lwQ.data.maxFailures, "3"));
    } else if (mode === "notify" && notQ.data) {
      setNotEnabled(Boolean(notQ.data.enabled));
      setNotWebhook(s(notQ.data.webhookUrl ?? notQ.data.url));
    }
  }, [open, mode, acmeQ.data, lwQ.data, notQ.data]);

  const act = async (key: string, fn: () => Promise<unknown>, okMsg: string, keys: string[][]) => {
    setBusy(key);
    try {
      await fn();
      push(okMsg, "success");
      for (const k of keys) void qc.invalidateQueries({ queryKey: k });
    } catch (e) {
      push("Operation failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  };

  const titles: Record<VaultSheetMode, string> = {
    acme: "GTS EAB / ZoneCore DNS-01 ACME",
    totp: "RFC 6238 TOTP Step-Up MFA",
    tokens: "Scoped API Tokens",
    identity: "Password & Modem Identity",
    linkwatch: "LinkWatch Self-Healing Ladder",
    notify: "Alerts & SMS Inbox",
  };

  return (
    <InspectorSheet open={open} onClose={onClose} title={titles[mode]} widthClass="md:w-[500px] lg:w-[540px]">
      {mode === "acme" && (
        <div className="space-y-3">
          <QueryErrorBanner title="ACME status unavailable" error={acmeQ.error} onRetry={() => void acmeQ.refetch()} />
          <div className="grid grid-cols-2 gap-2">
            <label className="space-y-1 text-xs">
              <span className="text-muted">Issuer</span>
              <select value={acmeIssuer} onChange={(e) => setAcmeIssuer(e.target.value)} className="og-input font-mono">
                <option value="google">Google Trust Services</option>
                <option value="letsencrypt">Let&apos;s Encrypt</option>
                <option value="zerossl">ZeroSSL</option>
              </select>
            </label>
            <label className="space-y-1 text-xs"><span className="text-muted">DNS-01 Provider</span><input value={acmeDnsProv} onChange={(e) => setAcmeDnsProv(e.target.value)} className="og-input font-mono" /></label>
          </div>
          <label className="block space-y-1 text-xs"><span className="text-muted">Domains (comma-separated)</span><input value={acmeDomains} onChange={(e) => setAcmeDomains(e.target.value)} placeholder="mgateway1.example.com" className="og-input font-mono" /></label>
          <label className="block space-y-1 text-xs"><span className="text-muted">Account Email</span><input value={acmeEmail} onChange={(e) => setAcmeEmail(e.target.value)} className="og-input" /></label>
          <div className="grid grid-cols-2 gap-2">
            <label className="space-y-1 text-xs"><span className="text-muted">EAB Key ID</span><input value={acmeEabKid} onChange={(e) => setAcmeEabKid(e.target.value)} className="og-input font-mono" /></label>
            <label className="space-y-1 text-xs"><span className="text-muted">EAB HMAC Key</span><input type="password" value={acmeEabHmac} onChange={(e) => setAcmeEabHmac(e.target.value)} placeholder="••••••••" className="og-input font-mono" /></label>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2 pt-2">
            <button type="button" disabled={busy != null} onClick={() => void act("acme-del", () => deleteAcmeConfig(), "ACME config reset", [["acme-status"]])} className="og-btn og-btn-danger og-btn-sm">Reset</button>
            <div className="flex gap-1.5">
              <button type="button" disabled={busy != null} onClick={() => void act("acme-issue", () => issueAcmeCert({ force: true }), "Certificate renewal started", [["acme-status"]])} className="og-btn og-btn-sm">Renew Now</button>
              <button
                type="button"
                disabled={busy != null}
                onClick={() => void act("acme-save", () => saveAcmeConfig({ enabled: true, issuer: acmeIssuer, dnsProvider: acmeDnsProv.trim(), domains: acmeDomains.split(",").map((x) => x.trim()).filter(Boolean), email: acmeEmail.trim(), eabKid: acmeEabKid.trim(), ...(acmeEabHmac.trim() ? { eabHmacKey: acmeEabHmac.trim() } : {}) }), "ACME configuration saved", [["acme-status"]])}
                className="og-btn og-btn-primary og-btn-sm"
              >
                Save ACME
              </button>
            </div>
          </div>
        </div>
      )}

      {mode === "totp" && (
        <div className="space-y-3">
          <QueryErrorBanner title="TOTP status unavailable" error={totpQ.error} onRetry={() => void totpQ.refetch()} />
          <div className="flex items-center justify-between rounded-xl border border-rule bg-fill/50 p-3 text-xs">
            <span>Status</span>
            <StatusPill tone={totpQ.data?.enabled ? "good" : "warn"}>{totpQ.data?.enabled ? "Enabled" : "Disabled"}</StatusPill>
          </div>
          {!totpQ.data?.enabled && !totpSetup && (
            <button
              type="button"
              disabled={busy != null}
              onClick={async () => {
                setBusy("totp-setup");
                try {
                  setTotpSetup(await setupTotp({ algorithm: "SHA1" }));
                  push("TOTP secret generated", "success");
                } catch (e) {
                  push("Setup failed", "error", e instanceof Error ? e.message : String(e));
                } finally {
                  setBusy(null);
                }
              }}
              className="og-btn og-btn-primary og-btn-sm"
            >
              Begin TOTP Enrollment
            </button>
          )}
          {totpSetup && (
            <div className="space-y-2 rounded-xl border border-rule bg-fill/50 p-3 text-xs">
              <div className="font-semibold text-ink">Authenticator Secret &amp; URI</div>
              <div className="break-all rounded bg-raised p-2 font-mono text-[11px]">{totpSetup.secret}</div>
              <div className="break-all rounded bg-raised p-2 font-mono text-[10px] text-muted">{totpSetup.otpauthUri}</div>
              <div className="font-semibold text-ink">8 Single-Use Recovery Codes</div>
              <div className="grid grid-cols-2 gap-1 font-mono text-[11px]">
                {totpSetup.recoveryCodes.map((c) => <span key={c} className="rounded bg-raised px-2 py-1">{c}</span>)}
              </div>
            </div>
          )}
          <div className="flex gap-2">
            <input value={totpCode} onChange={(e) => setTotpCode(e.target.value)} placeholder="6-digit code or recovery code" className="og-input font-mono tabular" />
            <button type="button" disabled={busy != null || !totpCode.trim()} onClick={() => void act("totp-verify", () => verifyTotp(totpCode.trim()), "TOTP verified", [["totp-status"]]).then(() => { setTotpCode(""); setTotpSetup(null); })} className="og-btn og-btn-primary og-btn-sm shrink-0">Verify</button>
            {totpQ.data?.enabled && (
              <button type="button" disabled={busy != null || !totpCode.trim()} onClick={() => void act("totp-dis", () => disableTotp({ code: totpCode.trim() }), "TOTP disabled", [["totp-status"]]).then(() => setTotpCode(""))} className="og-btn og-btn-danger og-btn-sm shrink-0">Disable</button>
            )}
          </div>
        </div>
      )}

      {mode === "tokens" && (
        <div className="space-y-3">
          <QueryErrorBanner title="API tokens unavailable" error={tokQ.error} onRetry={() => void tokQ.refetch()} />
          <div className="grid grid-cols-3 gap-1.5">
            <input value={tokName} onChange={(e) => setTokName(e.target.value)} placeholder="Token name" className="og-input" />
            <select value={tokKind} onChange={(e) => setTokKind(e.target.value)} className="og-input font-mono"><option value="read">read</option><option value="metrics">metrics</option><option value="admin">admin</option></select>
            <button
              type="button"
              disabled={busy != null || !tokName.trim()}
              onClick={async () => {
                setBusy("tok-new");
                try {
                  const res = await createApiToken({ name: tokName.trim(), kind: tokKind });
                  setCreatedTok(typeof res.token === "string" ? res.token : null);
                  setTokName("");
                  push("API token created", "success");
                  void qc.invalidateQueries({ queryKey: ["api-tokens"] });
                } catch (e) {
                  push("Token creation failed", "error", e instanceof Error ? e.message : String(e));
                } finally {
                  setBusy(null);
                }
              }}
              className="og-btn og-btn-primary og-btn-sm"
            >
              Create
            </button>
          </div>
          {createdTok && (
            <div className="rounded-xl border border-good/40 bg-good-soft p-2.5 text-xs">
              <div className="font-semibold text-ink">Copy token now (shown once):</div>
              <div className="mt-1 break-all font-mono text-[11px] text-ink">{createdTok}</div>
            </div>
          )}
          <div className="space-y-1.5">
            {arr(tokQ.data?.tokens).map((t) => (
              <div key={s(t.id)} className="flex items-center justify-between rounded-lg border border-rule px-2.5 py-2 text-xs">
                <div><span className="font-semibold text-ink">{s(t.name)}</span> <StatusPill tone="neutral" mono>{s(t.kind)}</StatusPill></div>
                <button type="button" disabled={busy != null} onClick={() => void act(`tok-del-${s(t.id)}`, () => deleteApiToken(s(t.id)), "Token revoked", [["api-tokens"]])} className="og-btn og-btn-ghost og-btn-sm text-bad-ink"><Trash2 className="h-3.5 w-3.5" /></button>
              </div>
            ))}
          </div>
        </div>
      )}

      {mode === "identity" && (
        <div className="space-y-4">
          <QueryErrorBanner title="Modem identity unavailable" error={secQ.error} onRetry={() => void secQ.refetch()} />
          <div className="space-y-1.5 rounded-xl border border-rule bg-fill/50 p-3 text-xs">
            <div className="font-semibold text-ink">Modem Hardware Identifiers</div>
            <div className="flex justify-between"><span className="text-muted">IMEI</span><span className="font-mono text-ink">{s(secQ.data?.imei, NO_DATA)}</span></div>
            <div className="flex justify-between"><span className="text-muted">ICCID</span><span className="font-mono text-ink">{s(secQ.data?.iccid, NO_DATA)}</span></div>
            <div className="flex justify-between"><span className="text-muted">IMSI</span><span className="font-mono text-ink">{s(secQ.data?.imsi, NO_DATA)}</span></div>
          </div>

          <div className="space-y-2">
            <div className="text-xs font-semibold text-ink">Change Admin Password</div>
            <input type="password" value={curPw} onChange={(e) => setCurPw(e.target.value)} placeholder="Current password" className="og-input" />
            <input type="password" value={newPw} onChange={(e) => setNewPw(e.target.value)} placeholder="New password" className="og-input" />
            <div className="flex justify-end">
              <button type="button" disabled={busy != null || !curPw || !newPw} onClick={() => void act("pw", () => changePassword({ currentPassword: curPw, newPassword: newPw }), "Password updated", []).then(() => { setCurPw(""); setNewPw(""); })} className="og-btn og-btn-primary og-btn-sm">Update Password</button>
            </div>
          </div>

          <div className="space-y-2 border-t border-rule pt-3">
            <div className="text-xs font-semibold text-ink">Write Modem IMEI (Requires Confirmation)</div>
            <div className="flex gap-1.5">
              <input value={newImei} onChange={(e) => setNewImei(e.target.value)} placeholder="15-digit IMEI" className="og-input font-mono tabular" />
              <button type="button" disabled={!newImei.trim()} onClick={() => setConfirmImei(true)} className="og-btn og-btn-danger og-btn-sm shrink-0">Set IMEI</button>
            </div>
            {confirmImei && (
              <InlineConfirmBox phrase="WRITE-IMEI" value={imeiPhrase} onChange={setImeiPhrase} label={`Write IMEI ${newImei.trim()} to modem NV?`} busy={busy === "imei"} onCancel={() => setConfirmImei(false)} onConfirm={() => void act("imei", () => setModemImei({ imei: newImei.trim(), confirm: true }), "IMEI updated", [["modem-secrets"]]).then(() => setConfirmImei(false))} />
            )}
          </div>
        </div>
      )}

      {mode === "linkwatch" && (
        <div className="space-y-3">
          <QueryErrorBanner title="LinkWatch unavailable" error={lwQ.error} onRetry={() => void lwQ.refetch()} />
          <label className="flex items-center gap-2 text-xs text-ink"><input type="checkbox" checked={lwEnabled} onChange={(e) => setLwEnabled(e.target.checked)} />Enable LinkWatch Self-Healing Ladder</label>
          <label className="block space-y-1 text-xs"><span className="text-muted">Probe Target IP / Host</span><input value={lwTarget} onChange={(e) => setLwTarget(e.target.value)} className="og-input font-mono" /></label>
          <div className="grid grid-cols-2 gap-2">
            <label className="space-y-1 text-xs"><span className="text-muted">Interval (s)</span><input value={lwInterval} onChange={(e) => setLwInterval(e.target.value)} className="og-input font-mono tabular" /></label>
            <label className="space-y-1 text-xs"><span className="text-muted">Failures Before Escalation</span><input value={lwFailures} onChange={(e) => setLwFailures(e.target.value)} className="og-input font-mono tabular" /></label>
          </div>
          <div className="flex justify-end">
            <button type="button" disabled={busy != null} onClick={() => void act("lw", () => saveLinkwatch({ enabled: lwEnabled, target: lwTarget.trim(), intervalSec: Number(lwInterval) || 30, failures: Number(lwFailures) || 3 }), "LinkWatch saved", [["linkwatch"]])} className="og-btn og-btn-primary og-btn-sm">Save LinkWatch</button>
          </div>
        </div>
      )}

      {mode === "notify" && (
        <div className="space-y-4">
          <QueryErrorBanner title="Notifications/SMS unavailable" error={notQ.error ?? smsQ.error} onRetry={() => void notQ.refetch()} />
          <div className="space-y-2">
            <label className="flex items-center gap-2 text-xs text-ink"><input type="checkbox" checked={notEnabled} onChange={(e) => setNotEnabled(e.target.checked)} />Enable Webhook Notifications</label>
            <input value={notWebhook} onChange={(e) => setNotWebhook(e.target.value)} placeholder="https://hooks.example.com/..." className="og-input font-mono" />
            <div className="flex justify-end gap-1.5">
              <button type="button" disabled={busy != null} onClick={() => void act("not-test", () => testNotify({}), "Test notification sent", [])} className="og-btn og-btn-sm">Send Test</button>
              <button type="button" disabled={busy != null} onClick={() => void act("not-save", () => saveNotifyConfig({ enabled: notEnabled, webhookUrl: notWebhook.trim() }), "Notification config saved", [["notify-cfg"]])} className="og-btn og-btn-primary og-btn-sm">Save Webhook</button>
            </div>
          </div>

          <div className="space-y-2 border-t border-rule pt-3">
            <div className="text-xs font-semibold text-ink">SMS Inbox ({arr(smsQ.data?.messages).length})</div>
            <div className="grid grid-cols-3 gap-1.5">
              <input value={smsTo} onChange={(e) => setSmsTo(e.target.value)} placeholder="+1555..." className="og-input font-mono" />
              <input value={smsText} onChange={(e) => setSmsText(e.target.value)} placeholder="Message…" className="og-input" />
              <button type="button" disabled={busy != null || !smsTo.trim() || !smsText.trim()} onClick={() => void act("sms-send", () => sendSmsMessage({ to: smsTo.trim(), text: smsText.trim() }), "SMS queued", [["sms-inbox"]]).then(() => setSmsText(""))} className="og-btn og-btn-primary og-btn-sm">Send SMS</button>
            </div>
            <div className="max-h-48 space-y-1.5 overflow-y-auto">
              {arr(smsQ.data?.messages).map((m, idx) => (
                <div key={idx} className="flex items-start justify-between gap-2 rounded-lg border border-rule p-2 text-xs">
                  <div className="min-w-0"><div className="font-mono font-semibold text-ink">{s(m.sender, NO_DATA)}</div><div className="break-words text-ink-2">{s(m.text)}</div></div>
                  <button type="button" disabled={busy != null} onClick={() => void act(`sms-del-${idx}`, () => deleteSmsMessage({ indices: m.indices }), "SMS deleted", [["sms-inbox"]])} className="og-btn og-btn-ghost og-btn-sm text-bad-ink"><Trash2 className="h-3.5 w-3.5" /></button>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </InspectorSheet>
  );
}
