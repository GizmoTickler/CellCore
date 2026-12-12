import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Trash2 } from "lucide-react";
import {
  changePassword, createApiToken, deleteAcmeConfig, deleteApiToken, deleteSmsMessage, disableTotp, getAcmeStatus,
  getApiTokens, getLinkwatch, getModemSecrets, getNotifyConfig, getSmsInbox, getTotpStatus, issueAcmeCert,
  saveAcmeConfig, saveLinkwatch, saveNotifyConfig, sendSmsMessage, setModemImei, setupTotp, testNotify, verifyTotp,
  type TotpSetupResponse,
} from "@/lib/api";
import { eabProblems, normalizeKeyType, type CertKeyType } from "@/lib/acme-form";
import { NO_DATA } from "@/lib/format";
import { InspectorSheet, QueryErrorBanner } from "@/components/ui";
import { InlineConfirmBox, StatusPill } from "@/components/shell/OrbitalPrimitives";
import { useToastStore } from "@/stores/toast-store";

export type VaultSheetMode = "acme" | "totp" | "tokens" | "identity" | "linkwatch" | "notify";
type Rec = Record<string, unknown>;
const rec = (v: unknown): Rec => (v && typeof v === "object" ? (v as Rec) : {});
const arr = (v: unknown): Rec[] => (Array.isArray(v) ? (v as Rec[]) : []);
const s = (v: unknown, fb = ""): string => (typeof v === "string" ? v : v != null ? String(v) : fb);

const DNS_PROVIDERS = [
  ["zonecore", "ZoneCore v2.1 Native REST"], ["cloudflare", "Cloudflare DNS"], ["route53", "AWS Route53"],
  ["digitalocean", "DigitalOcean"], ["hetzner", "Hetzner DNS"], ["porkbun", "Porkbun"],
  ["duckdns", "DuckDNS"], ["desec", "deSEC"], ["rfc2136", "RFC 2136 TSIG"], ["webhook", "Custom Webhook"],
] as const;

export function VaultInspectorSheets({ open, mode, onClose }: { open: boolean; mode: VaultSheetMode; onClose: () => void }) {
  const qc = useQueryClient();
  const push = useToastStore((st) => st.push);
  const [busy, setBusy] = useState<string | null>(null);

  const [acmeIssuer, setAcmeIssuer] = useState("google");
  const [acmeValidation, setAcmeValidation] = useState<"dns01" | "http01">("dns01");
  const [acmeKeyType, setAcmeKeyType] = useState<CertKeyType>("p384");
  const [acmeDomains, setAcmeDomains] = useState("");
  const [acmeEmail, setAcmeEmail] = useState("");
  const [acmeEabKid, setAcmeEabKid] = useState("");
  const [acmeEabHmac, setAcmeEabHmac] = useState("");
  const [acmeDnsProv, setAcmeDnsProv] = useState("zonecore");
  const [zcUrl, setZcUrl] = useState("");
  const [zcToken, setZcToken] = useState("");
  const [zcZone, setZcZone] = useState("");
  const [zcSni, setZcSni] = useState("");
  const [zcCaPem, setZcCaPem] = useState("");
  const [genCredKey, setGenCredKey] = useState("apiToken");
  const [genCredVal, setGenCredVal] = useState("");

  const [totpSetup, setTotpSetup] = useState<TotpSetupResponse | null>(null);
  const [totpCode, setTotpCode] = useState("");

  const [tokName, setTokName] = useState("");
  const [tokKind, setTokKind] = useState<"read" | "rw">("read");
  const [tokDays, setTokDays] = useState("");
  const [createdTok, setCreatedTok] = useState<string | null>(null);

  const [curPw, setCurPw] = useState("");
  const [newPw, setNewPw] = useState("");
  const [newImei, setNewImei] = useState("");
  const [imeiPw, setImeiPw] = useState("");
  const [imeiApplyNow, setImeiApplyNow] = useState(false);
  const [confirmImei, setConfirmImei] = useState(false);
  const [imeiPhrase, setImeiPhrase] = useState("");

  const [lwEnabled, setLwEnabled] = useState(true);
  const [lwTarget, setLwTarget] = useState("1.1.1.1");
  const [lwInterval, setLwInterval] = useState("30");
  const [lwFailures, setLwFailures] = useState("3");
  const [lwRefresh, setLwRefresh] = useState(true);
  const [lwSimFailover, setLwSimFailover] = useState(false);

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
      const creds = rec(cfg.dnsCredentials);
      setAcmeIssuer(s(cfg.issuer, "google"));
      setAcmeValidation(cfg.validation === "http01" ? "http01" : "dns01");
      setAcmeKeyType(normalizeKeyType(cfg.keyType));
      setAcmeDomains(Array.isArray(cfg.domains) ? cfg.domains.join(", ") : "");
      setAcmeEmail(s(cfg.email));
      setAcmeEabKid(s(cfg.eabKid));
      setAcmeEabHmac("");
      setAcmeDnsProv(s(cfg.dnsProvider, "zonecore"));
      setZcUrl(s(creds.apiUrl ?? creds.endpoint));
      setZcToken("");
      setZcZone(s(creds.zone));
      setZcSni(s(creds.tlsSni));
      setZcCaPem("");
      setGenCredVal("");
    } else if (mode === "linkwatch" && lwQ.data) {
      const cfg = rec(lwQ.data.config);
      setLwEnabled(Boolean(lwQ.data.enabled));
      setLwTarget(s(cfg.pingTarget ?? lwQ.data.pingTarget, "1.1.1.1"));
      setLwInterval(s(cfg.pingInterval ?? lwQ.data.pingInterval, "30"));
      setLwFailures(s(cfg.pingFailures ?? lwQ.data.pingFailures, "3"));
      setLwRefresh((cfg.connectionRefresh ?? lwQ.data.connectionRefresh) !== false);
      setLwSimFailover(Boolean(cfg.autoSimFailover ?? lwQ.data.autoSimFailover));
    } else if (mode === "notify" && notQ.data) {
      const wh = rec(notQ.data.webhook);
      setNotEnabled(Boolean(notQ.data.enabled));
      setNotWebhook(s(wh.url ?? notQ.data.webhookUrl));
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

  const acmeCfg = rec(acmeQ.data?.config);
  const hasStoredEab = Boolean(acmeQ.data?.hasEabHmacKey ?? acmeCfg.hasEabHmacKey);
  const eabWarn = eabProblems(acmeIssuer, acmeEabKid, acmeEabHmac, hasStoredEab);

  const titles: Record<VaultSheetMode, string> = {
    acme: "GTS EAB / ZoneCore DNS-01 ACME", totp: "RFC 6238 TOTP Step-Up MFA", tokens: "Scoped API Tokens",
    identity: "Password & Modem Identity", linkwatch: "LinkWatch Self-Healing Ladder", notify: "Alerts & SMS Inbox",
  };

  return (
    <InspectorSheet open={open} onClose={onClose} title={titles[mode]} widthClass="md:w-[520px] lg:w-[560px]">
      {mode === "acme" && (
        <div className="space-y-3">
          <QueryErrorBanner title="ACME status unavailable" error={acmeQ.error} onRetry={() => void acmeQ.refetch()} />
          <div className="grid grid-cols-3 gap-2">
            <label className="space-y-1 text-xs">
              <span className="text-muted">Issuer</span>
              <select value={acmeIssuer} onChange={(e) => setAcmeIssuer(e.target.value)} className="og-input font-mono">
                <option value="google">Google Trust Services</option><option value="letsencrypt">Let&apos;s Encrypt</option><option value="zerossl">ZeroSSL</option>
              </select>
            </label>
            <label className="space-y-1 text-xs">
              <span className="text-muted">Challenge</span>
              <select value={acmeValidation} onChange={(e) => setAcmeValidation(e.target.value as "dns01" | "http01")} className="og-input font-mono">
                <option value="dns01">DNS-01</option><option value="http01">HTTP-01</option>
              </select>
            </label>
            <label className="space-y-1 text-xs">
              <span className="text-muted">Key Type</span>
              <select value={acmeKeyType} onChange={(e) => setAcmeKeyType(normalizeKeyType(e.target.value))} className="og-input font-mono">
                <option value="p384">ECDSA P-384</option><option value="p256">ECDSA P-256</option>
              </select>
            </label>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <label className="space-y-1 text-xs"><span className="text-muted">Domains (comma-separated)</span><input value={acmeDomains} onChange={(e) => setAcmeDomains(e.target.value)} placeholder="gateway.example.com" className="og-input font-mono" /></label>
            <label className="space-y-1 text-xs"><span className="text-muted">Account Email</span><input value={acmeEmail} onChange={(e) => setAcmeEmail(e.target.value)} className="og-input" /></label>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <label className="space-y-1 text-xs">
              <span className="text-muted">EAB Key ID {eabWarn.kid ? `(${eabWarn.kid})` : ""}</span>
              <input value={acmeEabKid} onChange={(e) => setAcmeEabKid(e.target.value)} className="og-input font-mono" />
            </label>
            <label className="space-y-1 text-xs">
              <span className="text-muted">EAB HMAC Key {hasStoredEab ? "(stored)" : eabWarn.hmac ? "(required)" : ""}</span>
              <input type="password" value={acmeEabHmac} onChange={(e) => setAcmeEabHmac(e.target.value)} placeholder="••••••••" className="og-input font-mono" />
            </label>
          </div>

          {acmeValidation === "dns01" && (
            <div className="space-y-2 rounded-xl border border-rule bg-fill/40 p-2.5">
              <label className="block space-y-1 text-xs">
                <span className="text-muted">DNS-01 Solver</span>
                <select value={acmeDnsProv} onChange={(e) => setAcmeDnsProv(e.target.value)} className="og-input font-mono">
                  {DNS_PROVIDERS.map(([val, lbl]) => <option key={val} value={val}>{lbl}</option>)}
                </select>
              </label>
              {acmeDnsProv === "zonecore" ? (
                <div className="space-y-2">
                  <div className="grid grid-cols-2 gap-2">
                    <input value={zcUrl} onChange={(e) => setZcUrl(e.target.value)} placeholder="https://192.168.120.240:8443" className="og-input font-mono text-xs" />
                    <input type="password" value={zcToken} onChange={(e) => setZcToken(e.target.value)} placeholder="ZoneCore Bearer apiToken" className="og-input font-mono text-xs" />
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    <input value={zcZone} onChange={(e) => setZcZone(e.target.value)} placeholder="Zone (e.g. example.com)" className="og-input font-mono text-xs" />
                    <input value={zcSni} onChange={(e) => setZcSni(e.target.value)} placeholder="TLS SNI (dns.example.com)" className="og-input font-mono text-xs" />
                  </div>
                  <textarea value={zcCaPem} onChange={(e) => setZcCaPem(e.target.value)} rows={2} placeholder="Optional custom CA PEM (-----BEGIN CERTIFICATE-----)" className="og-input font-mono text-[11px]" />
                </div>
              ) : (
                <div className="grid grid-cols-2 gap-2">
                  <input value={genCredKey} onChange={(e) => setGenCredKey(e.target.value)} placeholder="Credential key (e.g. apiToken)" className="og-input font-mono text-xs" />
                  <input type="password" value={genCredVal} onChange={(e) => setGenCredVal(e.target.value)} placeholder="Secret value" className="og-input font-mono text-xs" />
                </div>
              )}
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-2 pt-2">
            <button type="button" disabled={busy != null} onClick={() => void act("acme-del", () => deleteAcmeConfig(), "ACME config reset", [["acme-status"]])} className="og-btn og-btn-danger og-btn-sm">Reset</button>
            <div className="flex gap-1.5">
              <button type="button" disabled={busy != null} onClick={() => void act("acme-issue", () => issueAcmeCert({}), "Certificate issuance started", [["acme-status"]])} className="og-btn og-btn-sm">Issue / Renew</button>
              <button
                type="button"
                disabled={busy != null}
                onClick={() => {
                  const dnsCredentials: Record<string, string> = {};
                  if (acmeValidation === "dns01") {
                    if (acmeDnsProv === "zonecore") {
                      if (zcUrl.trim()) dnsCredentials.apiUrl = zcUrl.trim();
                      if (zcToken.trim()) dnsCredentials.apiToken = zcToken.trim();
                      if (zcZone.trim()) dnsCredentials.zone = zcZone.trim();
                      if (zcSni.trim()) dnsCredentials.tlsSni = zcSni.trim();
                      if (zcCaPem.trim()) dnsCredentials.caPem = zcCaPem.trim();
                    } else if (genCredKey.trim() && genCredVal.trim()) {
                      dnsCredentials[genCredKey.trim()] = genCredVal.trim();
                    }
                  }
                  void act(
                    "acme-save",
                    () =>
                      saveAcmeConfig({
                        enabled: true,
                        issuer: acmeIssuer,
                        validation: acmeValidation,
                        keyType: acmeKeyType,
                        dnsProvider: acmeDnsProv,
                        domains: acmeDomains.split(",").map((x) => x.trim()).filter(Boolean),
                        email: acmeEmail.trim(),
                        eabKid: acmeEabKid.trim(),
                        ...(acmeEabHmac.trim() ? { eabHmacKey: acmeEabHmac.trim() } : {}),
                        ...(Object.keys(dnsCredentials).length > 0 ? { dnsCredentials } : {}),
                      }),
                    "ACME configuration saved",
                    [["acme-status"]]
                  );
                }}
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
          <div className="grid grid-cols-4 gap-1.5">
            <input value={tokName} onChange={(e) => setTokName(e.target.value)} placeholder="Token name" className="og-input" />
            <select value={tokKind} onChange={(e) => setTokKind(e.target.value as "read" | "rw")} className="og-input font-mono">
              <option value="read">read</option>
              <option value="rw">rw</option>
            </select>
            <input value={tokDays} onChange={(e) => setTokDays(e.target.value)} placeholder="Days (opt)" className="og-input font-mono tabular" />
            <button
              type="button"
              disabled={busy != null || !tokName.trim()}
              onClick={async () => {
                setBusy("tok-new");
                try {
                  const days = Number(tokDays);
                  const res = await createApiToken({
                    name: tokName.trim(),
                    kind: tokKind,
                    ...(Number.isFinite(days) && days > 0 ? { expiresInDays: Math.round(days) } : {}),
                  });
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
            <div className="text-xs font-semibold text-ink">Write Modem IMEI (Requires Admin Password)</div>
            <div className="grid grid-cols-2 gap-1.5">
              <input value={newImei} onChange={(e) => setNewImei(e.target.value)} placeholder="15-digit Luhn IMEI" className="og-input font-mono tabular" />
              <input type="password" value={imeiPw} onChange={(e) => setImeiPw(e.target.value)} placeholder="Admin password" className="og-input" />
            </div>
            <div className="flex items-center justify-between">
              <label className="flex items-center gap-2 text-xs text-ink-2">
                <input type="checkbox" checked={imeiApplyNow} onChange={(e) => setImeiApplyNow(e.target.checked)} />
                Restart radio immediately (AT+CFUN=1,1)
              </label>
              <button type="button" disabled={!newImei.trim() || !imeiPw} onClick={() => setConfirmImei(true)} className="og-btn og-btn-danger og-btn-sm">Set IMEI</button>
            </div>
            {confirmImei && (
              <InlineConfirmBox phrase="WRITE-IMEI" value={imeiPhrase} onChange={setImeiPhrase} label={`Write IMEI ${newImei.trim()} to modem NV?`} busy={busy === "imei"} onCancel={() => setConfirmImei(false)} onConfirm={() => void act("imei", () => setModemImei({ imei: newImei.trim(), password: imeiPw, applyNow: imeiApplyNow }), "IMEI updated", [["modem-secrets"]]).then(() => { setConfirmImei(false); setImeiPw(""); })} />
            )}
          </div>
        </div>
      )}

      {mode === "linkwatch" && (
        <div className="space-y-3">
          <QueryErrorBanner title="LinkWatch unavailable" error={lwQ.error} onRetry={() => void lwQ.refetch()} />
          {lwQ.data?.runtime != null && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rule bg-fill/50 px-3 py-2 text-xs">
              <span className="text-muted">Runtime State</span>
              <StatusPill tone={lwEnabled ? "good" : "neutral"} mono>
                {s(rec(lwQ.data.runtime).status ?? rec(lwQ.data.runtime).state, lwEnabled ? "Armed" : "Idle")}
              </StatusPill>
            </div>
          )}
          <label className="flex items-center gap-2 text-xs text-ink"><input type="checkbox" checked={lwEnabled} onChange={(e) => setLwEnabled(e.target.checked)} />Enable LinkWatch Self-Healing Ladder</label>
          <label className="block space-y-1 text-xs"><span className="text-muted">Probe Target IP / Host</span><input value={lwTarget} onChange={(e) => setLwTarget(e.target.value)} className="og-input font-mono" /></label>
          <div className="grid grid-cols-2 gap-2">
            <label className="space-y-1 text-xs"><span className="text-muted">Interval (s)</span><input value={lwInterval} onChange={(e) => setLwInterval(e.target.value)} className="og-input font-mono tabular" /></label>
            <label className="space-y-1 text-xs"><span className="text-muted">Failures Before Escalation</span><input value={lwFailures} onChange={(e) => setLwFailures(e.target.value)} className="og-input font-mono tabular" /></label>
          </div>
          <div className="grid grid-cols-2 gap-2 text-xs text-ink">
            <label className="flex items-center gap-2"><input type="checkbox" checked={lwRefresh} onChange={(e) => setLwRefresh(e.target.checked)} />PDP Bearer Refresh</label>
            <label className="flex items-center gap-2"><input type="checkbox" checked={lwSimFailover} onChange={(e) => setLwSimFailover(e.target.checked)} />Auto Dual-SIM Failover</label>
          </div>
          <div className="flex justify-end">
            <button type="button" disabled={busy != null} onClick={() => void act("lw", () => saveLinkwatch({ enabled: lwEnabled, pingTarget: lwTarget.trim(), pingInterval: Number(lwInterval) || 30, pingFailures: Number(lwFailures) || 3, connectionRefresh: lwRefresh, autoSimFailover: lwSimFailover }), "LinkWatch saved", [["linkwatch"], ["tray-linkwatch"]])} className="og-btn og-btn-primary og-btn-sm">Save LinkWatch</button>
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
              <button type="button" disabled={busy != null} onClick={() => void act("not-test", () => testNotify({ sink: "webhook" }), "Test notification sent", [])} className="og-btn og-btn-sm">Send Test</button>
              <button
                type="button"
                disabled={busy != null}
                onClick={() =>
                  void act(
                    "not-save",
                    () => saveNotifyConfig({ enabled: notEnabled, webhook: { enabled: notEnabled, url: notWebhook.trim() } }),
                    "Notification config saved",
                    [["notify-cfg"]]
                  )
                }
                className="og-btn og-btn-primary og-btn-sm"
              >
                Save Webhook
              </button>
            </div>
          </div>

          <div className="space-y-2 border-t border-rule pt-3">
            <div className="text-xs font-semibold text-ink">SMS Inbox ({arr(smsQ.data?.messages).length})</div>
            <div className="grid grid-cols-3 gap-1.5">
              <input value={smsTo} onChange={(e) => setSmsTo(e.target.value)} placeholder="+1555..." className="og-input font-mono" />
              <input value={smsText} onChange={(e) => setSmsText(e.target.value)} placeholder="Message…" className="og-input" />
              <button
                type="button"
                disabled={busy != null || !smsTo.trim() || !smsText.trim()}
                onClick={() => void act("sms-send", () => sendSmsMessage({ phone: smsTo.trim(), message: smsText.trim() }), "SMS sent", [["sms-inbox"]]).then(() => setSmsText(""))}
                className="og-btn og-btn-primary og-btn-sm"
              >
                Send SMS
              </button>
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
