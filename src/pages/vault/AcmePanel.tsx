import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertCircle, CheckCircle2, Globe, Lock, RefreshCw } from "lucide-react";
import { deleteAcmeConfig, getAcmeStatus, issueAcmeCert, saveAcmeConfig } from "@/lib/api";
import { eabProblems, issuerRequiresEab, normalizeKeyType, type CertKeyType } from "@/lib/acme-form";
import { formatDateTime, formatWhen, NO_DATA } from "@/lib/format";
import { Callout, CopyButton, QueryErrorBanner } from "@/components/ui";
import { StatusPill } from "@/components/shell/OrbitalPrimitives";
import { useToastStore } from "@/stores/toast-store";
import { ConfirmButton, Info, num, rec, str, type Rec } from "./form";

/** Certificate authorities and DNS providers the daemon supports (acme/mod.rs, acme/dns.rs). */
interface ProviderField {
  key: string;
  label: string;
  placeholder: string;
  help?: string;
  secret?: boolean;
  multiline?: boolean;
  optional?: boolean;
}

const ISSUERS = [
  ["google", "Google Trust Services"],
  ["google_staging", "Google Trust Services (Staging)"],
  ["letsencrypt", "Let's Encrypt"],
  ["letsencrypt_staging", "Let's Encrypt (Staging)"],
  ["zerossl", "ZeroSSL"],
  ["custom", "Custom ACME Directory"],
] as const;

const DNS_PROVIDERS: ReadonlyArray<{ id: string; label: string; fields: ReadonlyArray<ProviderField> }> = [
  {
    id: "zonecore",
    label: "ZoneCore v2.1 Native REST",
    fields: [
      { key: "apiUrl", label: "API URL", placeholder: "https://dns.example.local:8443" },
      { key: "apiToken", label: "API Bearer Token", placeholder: "zc_token_...", secret: true },
      { key: "zone", label: "DNS Zone", placeholder: "example.com", optional: true },
      {
        key: "tlsSni",
        label: "TLS SNI Hostname",
        placeholder: "Only when API URL is a raw IP (e.g. https://192.0.2.53:8443)",
        help: "Optional — only used when API URL is a raw IP literal (e.g. https://192.0.2.53:8443).",
        optional: true,
      },
      { key: "caPem", label: "Custom CA PEM", placeholder: "-----BEGIN CERTIFICATE-----", multiline: true, optional: true },
    ],
  },
  {
    id: "cloudflare",
    label: "Cloudflare DNS API v4",
    fields: [
      { key: "apiToken", label: "API Token (Zone:DNS:Edit)", placeholder: "Cloudflare Bearer token", secret: true },
      { key: "zoneId", label: "Zone ID", placeholder: "Auto-discovered if blank", optional: true },
    ],
  },
  {
    id: "route53",
    label: "AWS Route 53 (SigV4)",
    fields: [
      { key: "accessKeyId", label: "Access Key ID", placeholder: "AKIA..." },
      { key: "secretAccessKey", label: "Secret Access Key", placeholder: "AWS Secret Key", secret: true },
      { key: "hostedZoneId", label: "Hosted Zone ID", placeholder: "Z0123456789ABCDEF" },
    ],
  },
  {
    id: "porkbun",
    label: "Porkbun API v3",
    fields: [
      { key: "apiKey", label: "API Key", placeholder: "pk1_..." },
      { key: "secretApiKey", label: "Secret API Key", placeholder: "sk1_...", secret: true },
    ],
  },
  {
    id: "rfc2136",
    label: "RFC 2136 Dynamic DNS (TSIG)",
    fields: [
      { key: "server", label: "DNS Server (host[:port])", placeholder: "ns1.example.local:53" },
      { key: "zone", label: "Zone", placeholder: "example.com", optional: true },
      { key: "tsigKeyName", label: "TSIG Key Name (HMAC-SHA256)", placeholder: "acme-key.", optional: true },
      { key: "tsigSecret", label: "TSIG Base64 Secret", placeholder: "Base64 key material", secret: true, optional: true },
    ],
  },
  {
    id: "digitalocean",
    label: "DigitalOcean DNS API v2",
    fields: [{ key: "apiToken", label: "API Token", placeholder: "dop_v1_...", secret: true }],
  },
  {
    id: "hetzner",
    label: "Hetzner DNS API",
    fields: [{ key: "apiToken", label: "Auth-API-Token", placeholder: "Hetzner DNS token", secret: true }],
  },
  {
    id: "duckdns",
    label: "DuckDNS",
    fields: [{ key: "token", label: "DuckDNS Token", placeholder: "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx", secret: true }],
  },
  {
    id: "desec",
    label: "deSEC",
    fields: [{ key: "apiToken", label: "API Token", placeholder: "deSEC API token", secret: true }],
  },
  {
    id: "webhook",
    label: "Custom HTTPS Webhook",
    fields: [
      { key: "url", label: "Webhook HTTPS URL", placeholder: "https://dns-hook.example.local/acme" },
      { key: "bearerToken", label: "Bearer Token", placeholder: "Optional Authorization token", secret: true, optional: true },
    ],
  },
];

function normalizeValidation(v: unknown): "dns-01" | "http-01" {
  return v === "http-01" || v === "http01" ? "http-01" : "dns-01";
}

export function AcmePanel({ open }: { open: boolean }) {
  const qc = useQueryClient();
  const push = useToastStore((st) => st.push);
  const [busy, setBusy] = useState<string | null>(null);

  const [enabled, setEnabled] = useState(true);
  const [issuer, setIssuer] = useState("google");
  const [customDirUrl, setCustomDirUrl] = useState("");
  const [validation, setValidation] = useState<"dns-01" | "http-01">("dns-01");
  const [keyType, setKeyType] = useState<CertKeyType>("p384");
  const [domains, setDomains] = useState("");
  const [email, setEmail] = useState("");
  const [eabKid, setEabKid] = useState("");
  const [eabHmac, setEabHmac] = useState("");
  const [dnsProv, setDnsProv] = useState("zonecore");
  const [credValues, setCredValues] = useState<Record<string, string>>({});
  const [propSecs, setPropSecs] = useState("30");
  const [renewDays, setRenewDays] = useState("30");
  const [dirty, setDirty] = useState(false);
  const [saveError, setSaveError] = useState("");
  const [pollGraceUntil, setPollGraceUntil] = useState(0);

  const acmeQ = useQuery({
    queryKey: ["acme-status"],
    queryFn: () => getAcmeStatus<Rec>(),
    enabled: open,
    refetchInterval: (q) => (rec(q.state.data?.runState).running || Date.now() < pollGraceUntil ? 2_000 : false),
  });

  useEffect(() => {
    if (pollGraceUntil <= 0) return;
    const rem = pollGraceUntil - Date.now();
    if (rem <= 0) {
      setPollGraceUntil(0);
      return;
    }
    const id = window.setTimeout(() => setPollGraceUntil(0), rem);
    return () => window.clearTimeout(id);
  }, [pollGraceUntil]);

  useEffect(() => {
    // Issuance polls every 2 s; that must not undo what is being typed.
    if (!open || dirty || !acmeQ.data) return;
    const cfg = rec(acmeQ.data.config);
    setEnabled(cfg.enabled !== false);
    setIssuer(str(cfg.issuer, "google"));
    setCustomDirUrl(str(cfg.customDirectoryUrl));
    setValidation(normalizeValidation(cfg.validation));
    setKeyType(normalizeKeyType(cfg.keyType));
    setDomains(Array.isArray(cfg.domains) ? cfg.domains.map(String).join(", ") : "");
    setEmail(str(cfg.email));
    setEabKid(str(cfg.eabKid));
    setEabHmac("");
    setDnsProv(str(cfg.dnsProvider, "zonecore"));
    setCredValues({});
    setPropSecs(str(cfg.propagationSeconds, "30"));
    setRenewDays(str(cfg.renewBeforeDays, "30"));
  }, [open, dirty, acmeQ.data]);

  const act = async (key: string, fn: () => Promise<unknown>, okMsg: string, saved = false) => {
    setBusy(key);
    if (saved) setSaveError("");
    try {
      await fn();
      push(okMsg, "success");
      await qc.invalidateQueries({ queryKey: ["acme-status"] });
      if (saved) setDirty(false);
    } catch (e) {
      if (saved) setSaveError(e instanceof Error ? e.message : String(e));
      push("That did not work", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  };

  const cfg = rec(acmeQ.data?.config);
  const cert = rec(acmeQ.data?.cert ?? acmeQ.data?.activeCert);
  const runState = rec(acmeQ.data?.runState);
  const savedKeys = new Set(Array.isArray(cfg.savedDnsCredentialKeys) ? cfg.savedDnsCredentialKeys.map(String) : []);
  const hasStoredEab = Boolean(cfg.hasEabHmacKey ?? acmeQ.data?.hasEabHmacKey);
  const showEab = issuerRequiresEab(issuer) || issuer === "custom";
  const eabWarn = eabProblems(issuer, eabKid, eabHmac, hasStoredEab);
  const providerSpec = DNS_PROVIDERS.find((p) => p.id === dnsProv) ?? DNS_PROVIDERS[0];
  const certSans = Array.isArray(cert.sans) ? cert.sans.map(String) : [];
  const daysLeft = num(cert.daysRemaining);
  const runLog = Array.isArray(runState.log) ? runState.log.map(String) : [];

  // Address, TLS name and CA decide who receives the stored credential; the gateway refuses a move without it.
  const storedSecret = str(cfg.dnsProvider) === dnsProv && providerSpec.fields.some((f) => f.secret && savedKeys.has(f.key));
  const movesDns =
    validation === "dns-01" &&
    storedSecret &&
    ["apiUrl", "url", "server", "tlsSni", "caPem"].some((k) => providerSpec.fields.some((f) => f.key === k) && (credValues[k] ?? "").trim()) &&
    !providerSpec.fields.some((f) => f.secret && (credValues[f.key] ?? "").trim());

  const forget = (key: string, label: string) =>
    void act("acme-forget", () => saveAcmeConfig({ removeDnsCredentials: [key] }), `${label} removed`, false);

  const handleSave = (clearEab = false) => {
    const dnsCredentials: Record<string, string> = {};
    if (validation === "dns-01") {
      for (const f of providerSpec.fields) {
        const val = (credValues[f.key] ?? "").trim();
        if (val) dnsCredentials[f.key] = val;
      }
    }
    void act(
      clearEab ? "acme-clear-eab" : "acme-save",
      () =>
        saveAcmeConfig({
          enabled,
          issuer,
          validation,
          keyType,
          dnsProvider: dnsProv,
          domains: domains.split(/[,\s]+/).map((x) => x.trim()).filter(Boolean),
          email: email.trim(),
          ...(issuer === "custom" ? { customDirectoryUrl: customDirUrl.trim() } : {}),
          ...(clearEab
            ? { clearEab: true }
            : {
                eabKid: eabKid.trim(),
                ...(eabHmac.trim() ? { eabHmacKey: eabHmac.trim() } : {}),
              }),
          ...(Object.keys(dnsCredentials).length > 0 ? { dnsCredentials } : {}),
          propagationSeconds: Math.max(5, Math.min(300, Number(propSecs) || 30)),
          renewBeforeDays: Math.max(7, Math.min(60, Number(renewDays) || 30)),
        }),
      clearEab ? "EAB credentials cleared" : "Certificate settings saved",
      true
    );
  };

  return (
    <div className="space-y-3 text-xs" onChangeCapture={() => setDirty(true)}>
      <QueryErrorBanner title="Certificate status unavailable" error={acmeQ.error} onRetry={() => void acmeQ.refetch()} />

      <div className="space-y-1.5 rounded-xl border border-rule bg-fill/50 p-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="inline-flex items-center gap-1.5 font-semibold text-ink">
            <Lock className="h-3.5 w-3.5 text-accent" aria-hidden />
            Current certificate ({str(cert.source, NO_DATA)})
          </span>
          <div className="flex items-center gap-1.5">
            {str(cert.keyType) && <StatusPill tone="neutral" mono>{str(cert.keyType)}</StatusPill>}
            <StatusPill tone={daysLeft == null ? "neutral" : daysLeft > 14 ? "good" : daysLeft > 5 ? "warn" : "bad"} mono>
              {daysLeft != null ? `${daysLeft} days left` : NO_DATA}
            </StatusPill>
          </div>
        </div>
        <Info
          cols={1}
          rows={[
            ["Name", str(cert.subject)],
            ["Issued by", str(cert.issuer)],
            ["Expires", str(cert.notAfter)],
            ["Host names", certSans.join(", ")],
            ["Last renewal attempt", formatWhen(num(runState.lastAttemptTs))],
            ["Last renewal", formatDateTime(num(runState.lastSuccessTs))],
          ]}
        />
      </div>

      {(Boolean(runState.running) || Boolean(runState.lastError) || Boolean(runState.lastMessage) || runLog.length > 0) && (
        <div className="space-y-1.5 rounded-xl border border-rule bg-fill/40 p-2.5">
          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5 font-semibold text-ink">
              {runState.running ? (
                <RefreshCw className="h-3.5 w-3.5 animate-spin text-accent" aria-hidden />
              ) : runState.lastError ? (
                <AlertCircle className="h-3.5 w-3.5 text-bad-ink" aria-hidden />
              ) : (
                <CheckCircle2 className="h-3.5 w-3.5 text-good-ink" aria-hidden />
              )}
              {runState.running ? "Requesting a certificate…" : str(runState.lastError || runState.lastMessage, "Last run")}
            </span>
            {runLog.length > 0 && <CopyButton value={runLog.join("\n")} label="Log" />}
          </div>
          {runLog.length > 0 && (
            <pre className="max-h-28 overflow-auto rounded-lg bg-raised p-2 font-mono text-[10px] text-ink-2">
              {runLog.join("\n")}
            </pre>
          )}
        </div>
      )}

      <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
        <label className="space-y-1">
          <span className="text-muted">Issuer</span>
          <select value={issuer} onChange={(e) => setIssuer(e.target.value)} className="og-input font-mono text-xs">
            {ISSUERS.map(([val, lbl]) => <option key={val} value={val}>{lbl}</option>)}
          </select>
        </label>
        <label className="space-y-1">
          <span className="text-muted">Challenge</span>
          <select value={validation} onChange={(e) => setValidation(normalizeValidation(e.target.value))} className="og-input font-mono text-xs">
            <option value="dns-01">DNS-01</option>
            <option value="http-01">HTTP-01</option>
          </select>
        </label>
        <label className="space-y-1">
          <span className="text-muted">Key type</span>
          <select value={keyType} onChange={(e) => setKeyType(normalizeKeyType(e.target.value))} className="og-input font-mono text-xs">
            <option value="p384">ECDSA P-384</option>
            <option value="p256">ECDSA P-256</option>
          </select>
        </label>
      </div>

      {issuer === "custom" && (
        <label className="block space-y-1">
          <span className="text-muted">Directory URL</span>
          <input value={customDirUrl} onChange={(e) => setCustomDirUrl(e.target.value)} placeholder="https://ca.example.local/acme/directory" className="og-input font-mono text-xs" />
        </label>
      )}

      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
        <label className="space-y-1">
          <span className="text-muted">Domains (comma-separated)</span>
          <input value={domains} onChange={(e) => setDomains(e.target.value)} placeholder="gateway.example.com" className="og-input font-mono text-xs" />
        </label>
        <label className="space-y-1">
          <span className="text-muted">Account email</span>
          <input value={email} onChange={(e) => setEmail(e.target.value)} placeholder="ops@example.com" className="og-input text-xs" />
        </label>
      </div>

      {showEab && (
        <div className="space-y-2 rounded-xl border border-rule bg-fill/35 p-2.5">
          <div className="flex items-center justify-between">
            <span className="font-semibold text-ink">External account binding (EAB)</span>
            {hasStoredEab && (
              <button type="button" disabled={busy != null} onClick={() => handleSave(true)} className="og-btn og-btn-ghost og-btn-sm text-bad-ink">
                Clear stored EAB
              </button>
            )}
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <label className="space-y-1">
              <span className="text-muted">EAB key ID {eabWarn.kid ? `(${eabWarn.kid})` : ""}</span>
              <input value={eabKid} onChange={(e) => setEabKid(e.target.value)} placeholder="Key ID" className="og-input font-mono text-xs" />
            </label>
            <label className="space-y-1">
              <span className="text-muted">EAB HMAC key {hasStoredEab ? "(stored)" : eabWarn.hmac ? "(required)" : ""}</span>
              <input type="password" value={eabHmac} onChange={(e) => setEabHmac(e.target.value)} placeholder={hasStoredEab ? "Leave blank to keep stored" : "Base64URL HMAC key"} className="og-input font-mono text-xs" />
            </label>
          </div>
        </div>
      )}

      {validation === "http-01" ? (
        <div className="flex items-start gap-2 rounded-xl border border-rule bg-fill/40 p-3 text-ink-2">
          <Globe className="mt-0.5 h-4 w-4 shrink-0 text-accent" aria-hidden />
          <div>
            <div className="font-semibold text-ink">HTTP-01 challenge</div>
            <p className="mt-0.5 text-[11px] text-muted">
              Needs no DNS credentials, but the certificate authority must reach port 80 of this gateway. That port is always closed on the
              cellular side, so this works only when another internet connection forwards it here. Otherwise use DNS-01, which is also needed for
              wildcard domains.
            </p>
          </div>
        </div>
      ) : (
        <div className="space-y-2 rounded-xl border border-rule bg-fill/40 p-2.5">
          <label className="block space-y-1">
            <span className="text-muted">DNS provider</span>
            <select
              value={dnsProv}
              onChange={(e) => {
                setDnsProv(e.target.value);
                setCredValues({});
              }}
              className="og-input font-mono text-xs"
            >
              {DNS_PROVIDERS.map((p) => <option key={p.id} value={p.id}>{p.label}</option>)}
            </select>
          </label>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            {providerSpec.fields.map((f) => {
              const isStored = savedKeys.has(f.key) && str(cfg.dnsProvider) === dnsProv;
              const val = credValues[f.key] ?? "";
              return (
                <label key={f.key} className={`space-y-1 ${f.multiline ? "sm:col-span-2" : ""}`}>
                  <span className="flex items-center justify-between gap-1 text-[11px] text-muted">
                    <span>{f.label}{f.optional ? " (opt)" : ""}</span>
                    {isStored && (
                      <span className="text-[10px] text-good-ink">
                        stored
                        {f.optional && (
                          <button type="button" disabled={busy != null} onClick={() => forget(f.key, f.label)} aria-label={`Remove the stored ${f.label}`} className="ml-1.5 text-muted underline hover:text-ink">
                            remove
                          </button>
                        )}
                      </span>
                    )}
                  </span>
                  {f.multiline ? (
                    <textarea
                      rows={2}
                      value={val}
                      onChange={(e) => setCredValues((prev) => ({ ...prev, [f.key]: e.target.value }))}
                      placeholder={isStored ? "Leave blank to keep stored PEM" : f.placeholder}
                      className="og-input font-mono text-[11px]"
                    />
                  ) : (
                    <input
                      type={f.secret ? "password" : "text"}
                      value={val}
                      onChange={(e) => setCredValues((prev) => ({ ...prev, [f.key]: e.target.value }))}
                      placeholder={isStored ? "Leave blank to keep stored" : f.placeholder}
                      className="og-input font-mono text-xs"
                    />
                  )}
                  {f.help && <span className="block text-[10px] text-muted">{f.help}</span>}
                </label>
              );
            })}
          </div>
          {movesDns && (
            <Callout tone="warn" title="Enter the DNS credential again if this is another server">
              The stored credential is not sent to a changed address, TLS name or CA.
            </Callout>
          )}
        </div>
      )}

      <div className="grid grid-cols-1 items-end gap-2 sm:grid-cols-3">
        <label className="flex items-center gap-2 pb-1.5 text-ink">
          <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
          Renew automatically
        </label>
        <label className="space-y-1">
          <span className="text-muted">DNS wait (s)</span>
          <input type="number" min={5} max={300} value={propSecs} onChange={(e) => setPropSecs(e.target.value)} className="og-input font-mono tabular text-xs" />
        </label>
        <label className="space-y-1">
          <span className="text-muted">Renew before (days)</span>
          <input type="number" min={7} max={60} value={renewDays} onChange={(e) => setRenewDays(e.target.value)} className="og-input font-mono tabular text-xs" />
        </label>
      </div>

      {saveError && <Callout tone="bad" title="Not saved">{saveError}</Callout>}
      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-rule pt-2.5">
        <ConfirmButton
          label="Remove certificate"
          confirmLabel="Remove it and use a self-signed one"
          disabled={busy != null || str(cert.source) !== "acme"}
          onConfirm={() => void act("acme-del", () => deleteAcmeConfig(), "Certificate removed, renewal is off; the settings are kept", true)}
        />
        <div className="flex gap-1.5">
          <button
            type="button"
            disabled={busy != null || dirty || Boolean(runState.running)}
            title={dirty ? "Save the settings first" : undefined}
            onClick={() =>
              void act(
                "acme-issue",
                async () => {
                  await issueAcmeCert({});
                  setPollGraceUntil(Date.now() + 10_000);
                },
                "Certificate requested"
              )
            }
            className="og-btn og-btn-sm"
          >
            {runState.running ? "Issuing…" : "Request or renew"}
          </button>
          <button type="button" disabled={busy != null} onClick={() => handleSave(false)} className="og-btn og-btn-primary og-btn-sm">
            {busy === "acme-save" ? "Saving…" : "Save settings"}
          </button>
        </div>
      </div>
    </div>
  );
}
