import React, { useEffect, useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Loader2 } from "lucide-react";
import { apiFetch } from "../../lib/api";
import { eabProblems, isRsaKey, normalizeKeyType, type CertKeyType } from "../../lib/acme-form.ts";
import { useToastStore } from "../../stores/toast-store";
import { Button, Callout, Card, CardHeader, Field, Input, KV, KVGrid, QueryErrors, SegmentedTabs, Select, Skeleton, StateWord, Switch, type Tone } from "../../components/ui";
import { NumberUnit, Pre, SecretInput } from "../admin/shared";

type AcmeIssuer =
  | "letsencrypt"
  | "letsencrypt_staging"
  | "zerossl"
  | "google"
  | "google_staging"
  | "custom";

type ValidationMethod = "dns-01" | "http-01";

type DnsProvider =
  | "cloudflare"
  | "route53"
  | "digitalocean"
  | "hetzner"
  | "porkbun"
  | "duckdns"
  | "desec"
  | "rfc2136"
  | "webhook";

interface ActiveCertInfo {
  source: string;
  path: string;
  subject: string;
  issuer: string;
  sans: string[];
  notBefore: string;
  notAfter: string;
  daysRemaining: number | null;
  /** Public-key algorithm of the served certificate: "ECDSA P-384", "RSA-2048". */
  keyType?: string;
}

interface AcmeConfigRedacted {
  enabled: boolean;
  issuer: AcmeIssuer;
  /** The key the next certificate gets; absent on older daemons (they issue P-256 or RSA). */
  keyType?: CertKeyType;
  /** The saved issuer needs eabKid and eabHmacKey before it can issue. */
  requiresEab?: boolean;
  customDirectoryUrl: string;
  email: string;
  domains: string[];
  validation: ValidationMethod;
  eabKid: string;
  hasEabHmacKey: boolean;
  dnsProvider: DnsProvider;
  savedDnsCredentialKeys: string[];
  propagationSeconds: number;
  renewBeforeDays: number;
}

interface AcmeRunState {
  running: boolean;
  lastAttemptTs: number | null;
  lastSuccessTs: number | null;
  lastError: string | null;
  lastMessage: string | null;
  log: string[];
}

interface AcmeResponse {
  status: string;
  cert: ActiveCertInfo;
  config: AcmeConfigRedacted;
  runState: AcmeRunState;
}

const ISSUER_OPTIONS: Array<{ id: AcmeIssuer; label: string; eab?: "required" | "optional"; hint: string }> = [
  {
    id: "google",
    label: "Google Trust Services (default)",
    eab: "required",
    hint: "Needs an account key made with: gcloud publicca external-account-keys create. A key registers one account and expires 7 days after it is made if unused; it is only needed for the first request.",
  },
  { id: "google_staging", label: "Google Trust Services (test)", eab: "required", hint: "Google's test authority. Needs a test account key." },
  { id: "letsencrypt", label: "Let's Encrypt", hint: "Free certificates valid for 90 days. No account key needed." },
  { id: "letsencrypt_staging", label: "Let's Encrypt (test)", hint: "Test certificates that browsers do not trust. Use it to try the setup without hitting rate limits." },
  { id: "zerossl", label: "ZeroSSL", eab: "required", hint: "Free certificates valid for 90 days. Needs the account key from the Developer tab at ZeroSSL." },
  { id: "custom", label: "Another ACME authority", eab: "optional", hint: "step-ca, Vault, Buypass or any authority with an ACME (RFC 8555) directory address." },
];

interface DnsFieldDef {
  key: string;
  label: string;
  placeholder: string;
  secret?: boolean;
  optional?: boolean;
}

const DNS_PROVIDERS: Array<{ id: DnsProvider; label: string; fields: DnsFieldDef[] }> = [
  {
    id: "cloudflare",
    label: "Cloudflare",
    fields: [
      { key: "apiToken", label: "API token", placeholder: "With the Zone, DNS, Edit permission", secret: true },
      { key: "zoneId", label: "Zone ID", placeholder: "Blank: found automatically", optional: true },
    ],
  },
  {
    id: "route53",
    label: "AWS Route 53",
    fields: [
      { key: "accessKeyId", label: "Access key ID", placeholder: "AKIA..." },
      { key: "secretAccessKey", label: "Secret access key", placeholder: "Secret key", secret: true },
      { key: "hostedZoneId", label: "Hosted zone ID", placeholder: "Z0123456789ABCDEF" },
    ],
  },
  {
    id: "digitalocean",
    label: "DigitalOcean",
    fields: [{ key: "apiToken", label: "Personal access token", placeholder: "dop_v1_...", secret: true }],
  },
  {
    id: "hetzner",
    label: "Hetzner DNS",
    fields: [{ key: "apiToken", label: "API token", placeholder: "API token", secret: true }],
  },
  {
    id: "porkbun",
    label: "Porkbun",
    fields: [
      { key: "apiKey", label: "API key", placeholder: "pk1_..." },
      { key: "secretApiKey", label: "Secret API key", placeholder: "sk1_...", secret: true },
    ],
  },
  {
    id: "duckdns",
    label: "DuckDNS",
    fields: [{ key: "token", label: "Token", placeholder: "The token from your DuckDNS page", secret: true }],
  },
  {
    id: "desec",
    label: "deSEC",
    fields: [{ key: "apiToken", label: "API token", placeholder: "API token", secret: true }],
  },
  {
    id: "rfc2136",
    label: "Your own DNS server (RFC 2136)",
    fields: [
      { key: "server", label: "DNS server, address and port", placeholder: "192.168.120.53:53" },
      { key: "zone", label: "Zone", placeholder: "example.com" },
      { key: "tsigKeyName", label: "TSIG key name", placeholder: "acme-update." },
      { key: "tsigSecret", label: "TSIG secret", placeholder: "HMAC-SHA256, Base64", secret: true },
    ],
  },
  {
    id: "webhook",
    label: "A webhook of yours",
    fields: [
      { key: "url", label: "Webhook URL", placeholder: "https://dns-hook.example.com/acme" },
      { key: "bearerToken", label: "Bearer token", placeholder: "Only if the webhook needs one", secret: true, optional: true },
    ],
  },
];

export function AcmeCertCard() {
  const qc = useQueryClient();
  const pushToast = useToastStore((s) => s.push);

  const acmeQuery = useQuery({
    queryKey: ["system-acme"],
    queryFn: () => apiFetch<AcmeResponse>("/api/v1/system/acme"),
    refetchInterval: (q) => (q.state.data?.runState?.running ? 2000 : 30000),
  });

  const data = acmeQuery.data;
  const [hydrated, setHydrated] = useState(false);
  const [enabled, setEnabled] = useState(false);
  const [issuer, setIssuer] = useState<AcmeIssuer>("google");
  const [keyType, setKeyType] = useState<CertKeyType>("p384");
  const [customUrl, setCustomUrl] = useState("");
  const [email, setEmail] = useState("");
  const [domainsText, setDomainsText] = useState("");
  const [validation, setValidation] = useState<ValidationMethod>("dns-01");
  const [eabKid, setEabKid] = useState("");
  const [eabHmac, setEabHmac] = useState("");
  const [eabTouched, setEabTouched] = useState<{ kid?: boolean; hmac?: boolean }>({});
  const [dnsProvider, setDnsProvider] = useState<DnsProvider>("cloudflare");
  const [dnsCreds, setDnsCreds] = useState<Record<string, string>>({});
  const [propagationSecs, setPropagationSecs] = useState("30");
  const [renewDays, setRenewDays] = useState("30");
  const [busy, setBusy] = useState<"save" | "issue" | null>(null);

  useEffect(() => {
    if (!data || hydrated) return;
    const c = data.config;
    setEnabled(c.enabled);
    setIssuer(c.issuer);
    setKeyType(normalizeKeyType(c.keyType));
    setCustomUrl(c.customDirectoryUrl);
    setEmail(c.email);
    setDomainsText(c.domains.join(", "));
    setValidation(c.validation);
    setEabKid(c.eabKid);
    setDnsProvider(c.dnsProvider);
    setPropagationSecs(String(c.propagationSeconds || 30));
    setRenewDays(String(c.renewBeforeDays || 30));
    setHydrated(true);
  }, [data, hydrated]);

  const issuerMeta = useMemo(() => ISSUER_OPTIONS.find((o) => o.id === issuer) ?? ISSUER_OPTIONS[0], [issuer]);
  const providerMeta = useMemo(() => DNS_PROVIDERS.find((p) => p.id === dnsProvider) ?? DNS_PROVIDERS[0], [dnsProvider]);
  const savedKeys = useMemo(() => new Set(data?.config.savedDnsCredentialKeys ?? []), [data]);

  async function saveConfig(): Promise<boolean> {
    setBusy("save");
    try {
      const domains = domainsText
        .split(/[,\s]+/)
        .map((d) => d.trim())
        .filter(Boolean);
      await apiFetch<AcmeResponse>("/api/v1/system/acme", {
        method: "PUT",
        body: JSON.stringify({
          enabled,
          issuer,
          keyType,
          customDirectoryUrl: customUrl,
          email,
          domains,
          validation,
          eabKid,
          ...(eabHmac.trim() ? { eabHmacKey: eabHmac.trim() } : {}),
          dnsProvider,
          dnsCredentials: dnsCreds,
          propagationSeconds: Number(propagationSecs) || 30,
          renewBeforeDays: Number(renewDays) || 30,
        }),
      });
      setEabHmac("");
      setDnsCreds({});
      await qc.invalidateQueries({ queryKey: ["system-acme"] });
      pushToast("Certificate settings saved", "success");
      return true;
    } catch (e) {
      pushToast("Couldn't save the certificate settings", "error", e instanceof Error ? e.message : String(e));
      return false;
    } finally {
      setBusy(null);
    }
  }

  async function handleIssue() {
    if (eabMissing) return;
    const ok = await saveConfig();
    if (!ok) return;
    setBusy("issue");
    try {
      await apiFetch("/api/v1/system/acme/issue", { method: "POST", body: "{}" });
      pushToast(
        "Certificate request started",
        "success",
        "Progress is shown on this page. HTTPS switches to the new certificate by itself."
      );
      await qc.invalidateQueries({ queryKey: ["system-acme"] });
    } catch (e) {
      pushToast("Couldn't start the certificate request", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  const cert = data?.cert;
  const runState = data?.runState;
  const days = cert?.daysRemaining ?? null;
  const trusted = cert?.source === "acme";
  const certTone: Tone = days != null && days < 0 ? "bad" : trusted ? (days != null && days <= 14 ? "bad" : days != null && days <= 30 ? "warn" : "good") : "muted";
  const certWord = days != null && days < 0 ? "Expired" : trusted ? (days != null && days <= 30 ? "Trusted, expires soon" : "Trusted") : cert?.source === "self-signed" ? "Self-signed" : cert?.source || "Unknown";
  const requesting = busy === "issue" || Boolean(runState?.running);
  // The server's verdict applies to the saved issuer; a different choice in the form is judged here.
  const eab = eabProblems(issuer, eabKid, eabHmac, Boolean(data?.config.hasEabHmacKey), data && issuer === data.config.issuer ? data.config.requiresEab : undefined);
  const eabMissing = Boolean(eab.kid || eab.hmac);
  // A field says what it lacks once it was visited; untouched, the note under the Request button
  // says it (a fresh form full of red "Required" read as something already wrong).
  const rsa = isRsaKey(cert?.keyType);
  const savedKeyType = data ? normalizeKeyType(data.config.keyType) : keyType;

  return (
    <Card id="qm-sec-cert" className="scroll-mt-4">
      <CardHeader
        title="HTTPS certificate"
        subtitle="A certificate from a public authority removes the browser's warning when you open this console. The gateway requests it and renews it by itself, using the ACME protocol."
      />

      <QueryErrors className="mb-4" queries={[["the certificate settings", acmeQuery]]} />

      {!data && acmeQuery.isLoading ? (
        <div className="min-h-[56rem]"><Skeleton className="h-40" /></div>
      ) : (
        <>
          {cert && (
            <div className="mb-6">
              <h3 className="mb-1 text-xs font-[550] text-ink-2">In use now</h3>
              <KVGrid cols={2} className="border-t border-rule">
                <KV label="Certificate" text>
                  <StateWord tone={certTone}>{certWord}</StateWord>
                </KV>
                <KV label="Expires">
                  {days != null ? (days >= 0 ? `in ${days} days` : `${Math.abs(days)} days ago`) : "—"}
                  {cert.notAfter ? ` · ${cert.notAfter}` : ""}
                </KV>
                <KV label="Key" text>
                  {cert.keyType ? rsa ? <StateWord tone="warn">{cert.keyType}</StateWord> : cert.keyType : "—"}
                </KV>
                <KV label="Issued to">{cert.subject || "—"}</KV>
                <KV label="Issued by">{cert.issuer || "—"}</KV>
                {cert.sans.length > 0 && (
                  <KV label="Valid for" className="sm:col-span-2">
                    {cert.sans.slice(0, 8).join(", ")}
                    {cert.sans.length > 8 ? ` and ${cert.sans.length - 8} more` : ""}
                  </KV>
                )}
              </KVGrid>
              {!trusted && (
                <p className="mt-2 max-w-prose text-xs text-muted">The gateway made this certificate itself, so browsers cannot verify it and show a warning. The connection is still encrypted.</p>
              )}
              {rsa && (
                <Callout tone="warn" className="mt-3" title="This certificate has an RSA key">
                  Signing with RSA is slow on the modem&apos;s processor, so every new connection to this console waits longer. Request a new certificate below; it
                  gets an ECDSA {keyType === "p256" ? "P-256" : "P-384"} key.
                </Callout>
              )}
            </div>
          )}

          <h3 className="mb-1 text-xs font-[550] text-ink-2">Request a trusted certificate</h3>
          <div className="border-t border-rule">
            <Field label="Renew automatically" hint="Checks every 6 hours and renews before the certificate expires. HTTPS keeps working while it switches.">
              <div className="flex items-center gap-3">
                <Switch checked={enabled} onChange={setEnabled} ariaLabel="Renew automatically" />
                <span className="text-xs text-muted">{enabled ? "On" : "Off"}</span>
              </div>
            </Field>

            <Field label="Certificate authority" htmlFor="cc-acme-issuer" hint={issuerMeta.hint}>
              <Select id="cc-acme-issuer" value={issuer} onChange={(e) => setIssuer(e.target.value as AcmeIssuer)}>
                {ISSUER_OPTIONS.map((o) => (
                  <option key={o.id} value={o.id}>
                    {o.label}
                  </option>
                ))}
              </Select>
            </Field>

            <Field
              label="Key type"
              hint={
                <>
                  P-384 is the default. P-256 makes each new connection a few milliseconds faster (6 against 10 ms measured on this modem).
                  {data && keyType !== savedKeyType ? " Takes effect at the next request or renewal; the certificate in use stays until then." : ""}
                </>
              }
            >
              <SegmentedTabs
                ariaLabel="Certificate key type"
                value={keyType}
                onChange={(v) => setKeyType(v)}
                options={[
                  { id: "p384", label: "ECDSA P-384" },
                  { id: "p256", label: "ECDSA P-256" },
                ]}
              />
            </Field>

            {issuer === "custom" && (
              <Field label="Directory address" htmlFor="cc-acme-custom-url" hint="The authority's ACME directory URL.">
                <Input id="cc-acme-custom-url" type="url" className="!max-w-md font-mono" spellCheck={false} value={customUrl} onChange={(e) => setCustomUrl(e.target.value)} placeholder="https://ca.internal/acme/acme/directory" />
              </Field>
            )}

            {issuerMeta.eab && (
              <>
                <Field
                  label="Account key ID"
                  htmlFor="cc-acme-eab-kid"
                  hint={`External account binding (EAB), ${issuerMeta.eab === "required" ? "required by this authority" : "only if the authority asks for it"}.`}
                  error={eabTouched.kid ? eab.kid : undefined}
                >
                  <Input id="cc-acme-eab-kid" className="font-mono" spellCheck={false} autoComplete="off" value={eabKid} onChange={(e) => setEabKid(e.target.value)} onBlur={() => setEabTouched((t) => ({ ...t, kid: true }))} />
                </Field>
                <Field
                  label="Account key secret"
                  htmlFor="cc-acme-eab-hmac"
                  hint={data?.config.hasEabHmacKey ? "A secret is saved. Leave blank to keep it." : "The HMAC key that came with the key ID."}
                  error={eabTouched.hmac ? eab.hmac : undefined}
                >
                  <SecretInput id="cc-acme-eab-hmac" autoComplete="new-password" value={eabHmac} onChange={(e) => setEabHmac(e.target.value)} onBlur={() => setEabTouched((t) => ({ ...t, hmac: true }))} placeholder={data?.config.hasEabHmacKey ? "Saved" : ""} />
                </Field>
              </>
            )}

            <Field label="Names on the certificate" htmlFor="cc-acme-domains" hint="The host names you open this console with, separated by commas. A wildcard such as *.example.com needs the DNS record method.">
              <Input id="cc-acme-domains" className="!max-w-md font-mono" spellCheck={false} autoCapitalize="off" value={domainsText} onChange={(e) => setDomainsText(e.target.value)} placeholder="gateway.example.com" />
            </Field>

            <Field label="Contact email" htmlFor="cc-acme-email" hint="The authority sends expiry notices here.">
              <Input id="cc-acme-email" type="email" inputMode="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="admin@example.com" />
            </Field>

            <Field
              label="How to prove you own the name"
              hint={
                validation === "http-01"
                  ? "HTTP-01: the authority fetches a file from this gateway on port 80, so the name must reach the gateway from the internet."
                  : "DNS-01: the gateway adds a temporary record at your DNS provider. Works for a gateway that cannot be reached from the internet, and for wildcards."
              }
            >
              <SegmentedTabs
                ariaLabel="Validation method"
                stretch
                value={validation}
                onChange={(v) => setValidation(v as ValidationMethod)}
                options={[
                  { id: "dns-01", label: "DNS record" },
                  { id: "http-01", label: "HTTP on port 80" },
                ]}
              />
            </Field>

            {validation === "dns-01" && (
              <>
                <Field label="DNS provider" htmlFor="cc-acme-dns-provider" hint="Where the DNS records for the name are managed.">
                  <Select
                    id="cc-acme-dns-provider"
                    value={dnsProvider}
                    onChange={(e) => {
                      setDnsProvider(e.target.value as DnsProvider);
                      setDnsCreds({});
                    }}
                  >
                    {DNS_PROVIDERS.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.label}
                      </option>
                    ))}
                  </Select>
                </Field>

                {providerMeta.fields.map((f) => {
                  const isSaved = data?.config.dnsProvider === dnsProvider && savedKeys.has(f.key);
                  const common = {
                    id: `cc-dns-${f.key}`,
                    value: dnsCreds[f.key] ?? "",
                    onChange: (e: React.ChangeEvent<HTMLInputElement>) => setDnsCreds((prev) => ({ ...prev, [f.key]: e.target.value })),
                    placeholder: isSaved ? "Saved" : f.placeholder,
                    autoComplete: "off",
                  };
                  return (
                    <Field
                      key={`${dnsProvider}-${f.key}`}
                      label={f.label}
                      htmlFor={`cc-dns-${f.key}`}
                      hint={isSaved ? "A value is saved. Leave blank to keep it." : f.optional ? "Optional." : undefined}
                    >
                      {f.secret ? <SecretInput {...common} autoComplete="new-password" /> : <Input {...common} className="font-mono" spellCheck={false} />}
                    </Field>
                  );
                })}

                <Field label="Wait for the DNS record" htmlFor="cc-acme-prop" hint="How long to wait after adding the record before asking the authority to check it.">
                  <NumberUnit id="cc-acme-prop" unit="seconds" min={5} max={300} value={propagationSecs} onChange={(e) => setPropagationSecs(e.target.value)} />
                </Field>
              </>
            )}

            <Field label="Renew ahead of expiry by" htmlFor="cc-acme-renew">
              <NumberUnit id="cc-acme-renew" unit="days" min={7} max={60} value={renewDays} onChange={(e) => setRenewDays(e.target.value)} />
            </Field>
          </div>

          <div className="mt-4 flex flex-wrap items-center gap-2">
            <Button variant="primary" onClick={handleIssue} disabled={busy != null || Boolean(runState?.running) || eabMissing} loading={requesting}>
              {runState?.running ? "Requesting…" : "Save and request now"}
            </Button>
            <Button onClick={saveConfig} disabled={busy != null} loading={busy === "save"}>
              Save only
            </Button>
          </div>

          {eabMissing && !runState?.running && (
            <p className="mt-2 text-xs text-muted" role="status">
              {issuerMeta.label.replace(" (default)", "")} needs the account key ID and secret before it issues a certificate.
            </p>
          )}

          {runState && (runState.running || runState.lastError || runState.lastMessage || runState.log.length > 0) && (
            <div className="mt-4 space-y-2" aria-live="polite">
              {runState.running ? (
                <Callout
                  tone="info"
                  role="status"
                  title={
                    <span className="inline-flex items-center gap-2">
                      <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden /> Requesting the certificate
                    </span>
                  }
                >
                  This takes up to a few minutes. HTTPS keeps using the current certificate until the new one is ready.
                </Callout>
              ) : runState.lastError ? (
                <Callout tone="bad" title="The last request failed">
                  <span className="font-mono">{runState.lastError}</span> The certificate in use has not changed.
                </Callout>
              ) : runState.lastMessage ? (
                <Callout tone="good" title={runState.lastMessage} />
              ) : null}
              {runState.log.length > 0 && <Pre className="max-h-40">{runState.log.join("\n")}</Pre>}
            </div>
          )}
        </>
      )}
    </Card>
  );
}
