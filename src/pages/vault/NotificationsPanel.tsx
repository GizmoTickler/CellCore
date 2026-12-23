import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Mail, Plus, Send, Trash2, Webhook } from "lucide-react";
import {
  getNotifyConfig,
  getSmsInbox,
  saveNotifyConfig,
  testNotify,
} from "@/lib/api";
import { formatDateTime, formatWhen } from "@/lib/format";
import type { NotifyResponse } from "@/types/obs";
import type { SmsMessage } from "@/types/system";
import { Callout, QueryErrorBanner, SegmentedTabs } from "@/components/ui";
import { StatusPill } from "@/components/shell/OrbitalPrimitives";
import { useToastStore } from "@/stores/toast-store";
import { ConfirmButton, Info, errText, serverChanged } from "./form";
import { SmsPanel } from "./SmsPanel";


interface HeaderDraft {
  name: string;
  value: string;
  valueSet: boolean;
}

const EVENT_GROUPS: ReadonlyArray<{ title: string; keys: ReadonlyArray<string> }> = [
  {
    title: "Failover and WAN",
    keys: ["failover_start", "failover_end", "registration_lost", "registration_regained", "bearer_change", "public_ip_change", "quecwatch_recovery", "r10_action", "vpn"],
  },
  {
    title: "Radio and temperature",
    keys: ["handover", "band_change", "rat_change", "ca_change", "antenna_degraded", "thermal_throttle", "sar_backoff", "modem_ssr", "cell_lock_bypassed", "radio_reverted"],
  },
  {
    title: "Data and messages",
    keys: ["usage_threshold", "standby_leak", "sms_received"],
  },
  {
    title: "Security and system",
    keys: ["air_cipher_null", "login_throttled", "ota_install", "certificate", "safe_mode", "daemon_start", "scheduled_reboot", "work_deferred", "forced_action"],
  },
];

const SUPPRESSED: Record<string, string> = {
  disabled: "Alerts were off",
  type_off: "Event type not selected",
  quiet_hours: "Quiet hours",
  dedupe: "Repeat of a recent alert",
  rate_limit: "Hourly limit reached",
};

const KIND_LABEL: Record<string, string> = {
  quecwatch_recovery: "LinkWatch restarted the link",
  r10_action: "Command from the failover router",
  modem_ssr: "Modem processor restarted",
  air_cipher_null: "Radio link without encryption",
};

function formatKindLabel(key: string): string {
  if (KIND_LABEL[key]) return KIND_LABEL[key];
  const words = key.replace(/_/g, " ").replace(/\b(ip|sms|sar|ota|vpn|rat|ca|ssr)\b/g, (w) => w.toUpperCase());
  return words.charAt(0).toUpperCase() + words.slice(1);
}

export function NotificationsPanel({ open, messages }: { open: boolean; messages?: boolean }) {
  const qc = useQueryClient();
  const push = useToastStore((st) => st.push);
  const [subTab, setSubTab] = useState<"alerts" | "sms">(messages ? "sms" : "alerts");
  const [busy, setBusy] = useState<string | null>(null);

  const [enabled, setEnabled] = useState(false);
  const [dedupeSecs, setDedupeSecs] = useState("900");
  const [ratePerHour, setRatePerHour] = useState("12");
  const [quietEnabled, setQuietEnabled] = useState(false);
  const [quietStart, setQuietStart] = useState("22:00");
  const [quietEnd, setQuietEnd] = useState("07:00");
  const [quietAllowCritical, setQuietAllowCritical] = useState(true);

  const [whEnabled, setWhEnabled] = useState(false);
  const [whUrl, setWhUrl] = useState("");
  const [whFormat, setWhFormat] = useState<"json" | "alertmanager">("json");
  const [whHeaders, setWhHeaders] = useState<HeaderDraft[]>([]);

  const [ntfyEnabled, setNtfyEnabled] = useState(false);
  const [ntfyUrl, setNtfyUrl] = useState("");
  const [ntfyToken, setNtfyToken] = useState("");
  const [ntfyClearToken, setNtfyClearToken] = useState(false);

  const [emailEnabled, setEmailEnabled] = useState(false);
  const [emailRecipient, setEmailRecipient] = useState("");
  const [smtpHost, setSmtpHost] = useState("smtp.gmail.com");
  const [smtpPort, setSmtpPort] = useState("587");
  const [smtpSender, setSmtpSender] = useState("");
  const [smtpUser, setSmtpUser] = useState("");
  const [smtpPassword, setSmtpPassword] = useState("");
  const [smsFwdEnabled, setSmsFwdEnabled] = useState(false);
  const [smsFwdInterval, setSmsFwdInterval] = useState("300");
  const [kinds, setKinds] = useState<Record<string, boolean>>({});
  const [dirty, setDirty] = useState(false);
  const [saveError, setSaveError] = useState("");

  const notQ = useQuery({
    queryKey: ["notify-cfg"],
    queryFn: () => getNotifyConfig<NotifyResponse>(),
    enabled: open,
  });
  const smsQ = useQuery({
    queryKey: ["sms-inbox"],
    queryFn: () => getSmsInbox<{ messages: SmsMessage[] }>(),
    enabled: open,
  });

  useEffect(() => {
    // Edits stay put while the status counters refresh in the background.
    if (!open || dirty || !notQ.data?.config) return;
    const c = notQ.data.config;
    setEnabled(Boolean(c.enabled));
    setDedupeSecs(String(c.dedupeSecs ?? 900));
    setRatePerHour(String(c.ratePerHour ?? 12));
    setQuietEnabled(Boolean(c.quiet?.enabled));
    setQuietStart(c.quiet?.start || "22:00");
    setQuietEnd(c.quiet?.end || "07:00");
    setQuietAllowCritical(c.quiet?.allowCritical !== false);
    setWhEnabled(Boolean(c.webhook?.enabled));
    setWhUrl(c.webhook?.url || "");
    setWhFormat(c.webhook?.format === "alertmanager" ? "alertmanager" : "json");
    setWhHeaders((c.webhook?.headers ?? []).map((h) => ({ name: h.name, value: "", valueSet: Boolean(h.valueSet) })));
    setNtfyEnabled(Boolean(c.ntfy?.enabled));
    setNtfyUrl(c.ntfy?.url || "");
    setNtfyToken("");
    setNtfyClearToken(false);
    setEmailEnabled(Boolean(c.email?.enabled));
    setEmailRecipient(c.email?.recipient || "");
    setSmtpHost(c.email?.smtpHost || "smtp.gmail.com");
    setSmtpPort(String(c.email?.smtpPort ?? 587));
    setSmtpSender(c.email?.smtpSender || "");
    setSmtpUser(c.email?.smtpUser || "");
    setSmtpPassword("");
    setSmsFwdEnabled(Boolean(c.smsForward?.enabled));
    setSmsFwdInterval(String(c.smsForward?.intervalSecs ?? 300));
    setKinds({ ...(c.kinds ?? {}) });
  }, [open, dirty, notQ.data]);

  /** Saves, then loads what the gateway stored before the form follows it again. */
  const store = async () => {
    setSaveError("");
    try {
      await saveNotifyConfig(buildPayload());
    } catch (e) {
      setSaveError(errText(e));
      throw e;
    }
    await qc.invalidateQueries({ queryKey: ["notify-cfg"] });
    setDirty(false);
  };

  const status = notQ.data?.status;
  const ntfyTokenSet = Boolean(notQ.data?.config?.ntfy?.tokenSet);
  const smtpConfigured = Boolean(notQ.data?.config?.email?.smtpConfigured ?? status?.emailReady);
  const mailProgram = notQ.data?.config?.email?.programInstalled !== false;
  const allKindKeys = Object.keys(kinds);
  const groupedSet = new Set(EVENT_GROUPS.flatMap((g) => g.keys));
  const extraKeys = allKindKeys.filter((k) => !groupedSet.has(k));
  const count = (v?: Record<string, number>) => (v ? Object.values(v).reduce((a, b) => a + b, 0) : null);
  const suppressed = Object.entries(status?.suppressed ?? {}).filter(([, v]) => v > 0);

  // Stored secrets stay with the server they were entered for; the gateway refuses a move without them.
  const saved = notQ.data?.config;
  const moved = {
    webhook: Boolean(saved && whUrl.trim() && serverChanged(saved.webhook.url, whUrl.trim()) && whHeaders.some((h) => h.valueSet && !h.value.trim())),
    ntfy: Boolean(saved && ntfyUrl.trim() && serverChanged(saved.ntfy.url, ntfyUrl.trim()) && ntfyTokenSet && !ntfyToken.trim() && !ntfyClearToken),
    smtp: Boolean(saved && smtpConfigured && !smtpPassword && (smtpHost.trim().toLowerCase() !== (saved.email.smtpHost ?? "").toLowerCase() || Number(smtpPort) !== saved.email.smtpPort)),
  };

  const buildPayload = () => {
    const headerPayload = whHeaders
      .filter((h) => h.name.trim())
      .map((h) => (h.value.trim() ? { name: h.name.trim(), value: h.value.trim() } : { name: h.name.trim() }));
    const ntfyPayload: Record<string, unknown> = { enabled: ntfyEnabled, url: ntfyUrl.trim() };
    if (ntfyClearToken) ntfyPayload.token = "";
    else if (ntfyToken.trim()) ntfyPayload.token = ntfyToken.trim();
    const emailPayload: Record<string, unknown> = { enabled: emailEnabled, recipient: emailRecipient.trim() };
    const wantsSmtp = Boolean(smtpSender.trim() || smtpPassword || smtpConfigured);
    if (wantsSmtp) {
      emailPayload.smtpHost = smtpHost.trim() || "smtp.gmail.com";
      emailPayload.smtpPort = Math.max(1, Math.min(65535, Number(smtpPort) || 587));
      Object.assign(emailPayload, { smtpUser: smtpUser.trim() }, smtpSender.trim() ? { smtpSender: smtpSender.trim() } : {});
      if (smtpPassword) emailPayload.smtpPassword = smtpPassword;
    }
    return {
      enabled,
      dedupeSecs: Math.max(0, Math.min(86_400, Number(dedupeSecs) || 0)),
      ratePerHour: Math.max(1, Math.min(120, Number(ratePerHour) || 12)),
      quiet: { enabled: quietEnabled, start: quietStart.trim(), end: quietEnd.trim(), allowCritical: quietAllowCritical },
      webhook: { enabled: whEnabled, url: whUrl.trim(), format: whFormat, headers: headerPayload },
      ntfy: ntfyPayload,
      email: emailPayload,
      smsForward: { enabled: smsFwdEnabled, intervalSecs: Math.max(120, Math.min(86_400, Number(smsFwdInterval) || 300)) },
      kinds,
    };
  };

  const handleSave = async () => {
    setBusy("notify-save");
    try {
      await store();
      push("Alert settings saved", "success");
    } catch (e) {
      push("Alert settings were not saved", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  };

  const removeMail = async () => {
    setBusy("notify-save");
    try {
      await saveNotifyConfig({ email: { removeAccount: true } });
      setEmailEnabled(false);
      setSmtpPassword("");
      push("Mail account removed", "success");
    } catch (e) {
      push("The mail account was not removed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      void qc.invalidateQueries({ queryKey: ["notify-cfg"] });
      setBusy(null);
    }
  };

  const handleTest = async (sink: "webhook" | "ntfy" | "email", label: string) => {
    setBusy(`test-${sink}`);
    try {
      if (dirty) await store();
      const res = await testNotify({ sink });
      const results = Array.isArray(res?.results) ? res.results : [];
      const failed = results.filter((r) => !r.ok);
      if (results.length === 0) {
        push(`${label} test alert failed`, "error", "No notification channel was tested.");
      } else if (failed.length > 0) {
        push(`${label} test alert failed`, "error", failed.map((r) => r.error || `${r.sink} delivery failed`).join("; "));
      } else {
        push(`${label} test alert sent`, "success");
      }
    } catch (e) {
      push(`${label} test alert failed`, "error", e instanceof Error ? e.message : String(e));
    } finally {
      void qc.invalidateQueries({ queryKey: ["notify-cfg"] });
      setBusy(null);
    }
  };

  return (
    <div className="space-y-3 text-xs">
      <QueryErrorBanner title="Alerts or messages unavailable" error={notQ.error ?? smsQ.error} onRetry={() => { void notQ.refetch(); void smsQ.refetch(); }} />

      <SegmentedTabs
        ariaLabel="Alerts or messages"
        value={subTab}
        onChange={setSubTab}
        options={[
          { id: "alerts", label: "Alerts" },
          { id: "sms", label: smsQ.data ? `Text messages (${smsQ.data.messages.length})` : "Text messages" },
        ]}
      />

      {subTab === "alerts" && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rule bg-fill/50 p-3">
            <label className="flex items-center gap-2 font-semibold text-ink">
              <input type="checkbox" checked={enabled} onChange={(e) => { setEnabled(e.target.checked); setDirty(true); }} />
              Send alerts
            </label>
            {enabled && !whEnabled && !ntfyEnabled && !emailEnabled && <span className="text-warn-ink">Turn on webhook, ntfy or email below; nothing is sent without one.</span>}
          </div>

          {status && (
            <div className="space-y-2 rounded-xl border border-rule bg-fill/50 p-3">
              <Info
                rows={[
                  ["Last sent", status.lastSentAt ? formatWhen(status.lastSentAt) : "Never"],
                  ["Sent", count(status.sent)],
                  ["Failed", count(status.failed)],
                  ["Held back", count(status.suppressed)],
                  ["Dropped", status.dropped],
                ]}
              />
              {suppressed.length > 0 && (
                <p className="text-[11px] text-muted">Held back: {suppressed.map(([why, v]) => `${SUPPRESSED[why] ?? why} (${v})`).join(", ")}. Counted since CellCore started.</p>
              )}
            </div>
          )}
          {status?.lastError && (
            <Callout tone="warn" title={`The last ${status.lastError.sink} alert failed`}>
              {status.lastError.error} ({formatDateTime(status.lastError.ts)})
            </Callout>
          )}

          {/* Sink 1: Webhook / Alertmanager */}
          <div className="space-y-2 rounded-xl border border-rule p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label className="flex items-center gap-2 font-semibold text-ink">
                <input type="checkbox" checked={whEnabled} onChange={(e) => { setWhEnabled(e.target.checked); setDirty(true); }} />
                <Webhook className="h-3.5 w-3.5 text-accent" aria-hidden />
                Webhook or Alertmanager
              </label>
              <button type="button" disabled={busy != null}  onClick={() => void handleTest("webhook", "Webhook")} className="og-btn og-btn-sm">
                <Send className="h-3 w-3" aria-hidden /> Send test
              </button>
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              <input value={whUrl} onChange={(e) => { setWhUrl(e.target.value); setDirty(true); }} placeholder="https://hooks.example.local/alerts" aria-label="Webhook address" className="og-input sm:col-span-2 font-mono text-xs" />
              <select value={whFormat} onChange={(e) => { setWhFormat(e.target.value === "alertmanager" ? "alertmanager" : "json"); setDirty(true); }} aria-label="Webhook format" className="og-input font-mono text-xs">
                <option value="json">JSON</option>
                <option value="alertmanager">Alertmanager</option>
              </select>
            </div>
            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="text-[11px] text-muted">Headers ({whHeaders.length}/8)</span>
                <button
                  type="button"
                  disabled={whHeaders.length >= 8}
                  onClick={() => { setWhHeaders((prev) => [...prev, { name: "", value: "", valueSet: false }]); setDirty(true); }}
                  className="og-btn og-btn-ghost og-btn-sm"
                >
                  <Plus className="h-3 w-3" aria-hidden /> Add header
                </button>
              </div>
              {whHeaders.map((h, idx) => (
                <div key={idx} className="grid grid-cols-[minmax(0,2fr)_minmax(0,3fr)_auto] items-center gap-1.5">
                  <input value={h.name} onChange={(e) => { setWhHeaders((prev) => prev.map((x, i) => (i === idx ? { ...x, name: e.target.value } : x))); setDirty(true); }} placeholder="Authorization" aria-label={`Header ${idx + 1} name`} className="og-input font-mono text-[11px]" />
                  <input type="password" value={h.value} onChange={(e) => { setWhHeaders((prev) => prev.map((x, i) => (i === idx ? { ...x, value: e.target.value } : x))); setDirty(true); }} placeholder={h.valueSet ? "Stored (blank keeps)" : "Header value"} aria-label={`Header ${idx + 1} value`} className="og-input font-mono text-[11px]" />
                  <button type="button" onClick={() => { setWhHeaders((prev) => prev.filter((_, i) => i !== idx)); setDirty(true); }} className="og-btn og-btn-ghost og-btn-sm text-bad-ink" aria-label="Remove header">
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              ))}
            </div>
            {moved.webhook && <Callout tone="warn" title="Enter the header values again">You changed the webhook server. Stored values are not sent to another server.</Callout>}
          </div>

          {/* Sink 2: ntfy */}
          <div className="space-y-2 rounded-xl border border-rule p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label className="flex items-center gap-2 font-semibold text-ink">
                <input type="checkbox" checked={ntfyEnabled} onChange={(e) => { setNtfyEnabled(e.target.checked); setDirty(true); }} />
                ntfy push
              </label>
              <button type="button" disabled={busy != null}  onClick={() => void handleTest("ntfy", "ntfy")} className="og-btn og-btn-sm">
                <Send className="h-3 w-3" aria-hidden /> Send test
              </button>
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <input value={ntfyUrl} onChange={(e) => { setNtfyUrl(e.target.value); setDirty(true); }} placeholder="https://ntfy.sh/my-topic" aria-label="ntfy topic address" className="og-input font-mono text-xs" />
              <div className="flex items-center gap-1.5">
                <input type="password" value={ntfyToken} onChange={(e) => { setNtfyToken(e.target.value); setNtfyClearToken(false); setDirty(true); }} placeholder={ntfyTokenSet && !ntfyClearToken ? "Token stored (blank keeps)" : "Access token (optional)"} aria-label="ntfy access token" className="og-input font-mono text-xs" />
                {ntfyTokenSet && !ntfyClearToken && (
                  <button type="button" onClick={() => { setNtfyClearToken(true); setDirty(true); }} className="og-btn og-btn-ghost og-btn-sm shrink-0 text-bad-ink">Clear</button>
                )}
              </div>
            </div>
            {moved.ntfy && <Callout tone="warn" title="Enter the access token again, or clear it">You changed the ntfy server. The stored token is not sent to another server.</Callout>}
          </div>

          {/* Sink 3: SMTP Email */}
          <div className="space-y-2 rounded-xl border border-rule p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label className="flex items-center gap-2 font-semibold text-ink">
                <input type="checkbox" checked={emailEnabled} onChange={(e) => { setEmailEnabled(e.target.checked); setDirty(true); }} />
                <Mail className="h-3.5 w-3.5 text-accent" aria-hidden />
                Email (SMTP)
                <StatusPill tone={status?.emailReady && mailProgram ? "good" : emailEnabled ? "warn" : "neutral"}>
                  {status?.emailReady && mailProgram ? "Ready" : !mailProgram ? "Mail program missing" : "Not set up"}
                </StatusPill>
              </label>
              <button type="button" disabled={busy != null}  onClick={() => void handleTest("email", "Email")} className="og-btn og-btn-sm">
                <Send className="h-3 w-3" aria-hidden /> Send test
              </button>
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              <input value={emailRecipient} onChange={(e) => { setEmailRecipient(e.target.value); setDirty(true); }} placeholder="Recipient (ops@example.com)" aria-label="Alert recipient email" className="og-input sm:col-span-2 font-mono text-xs" />
              <input type="number" min={1} max={65535} value={smtpPort} onChange={(e) => { setSmtpPort(e.target.value); setDirty(true); }} placeholder="587" aria-label="SMTP port" className="og-input font-mono tabular text-xs" />
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <input value={smtpHost} onChange={(e) => { setSmtpHost(e.target.value); setDirty(true); }} placeholder="smtp.gmail.com" aria-label="SMTP host" className="og-input font-mono text-xs" />
              <input value={smtpSender} onChange={(e) => { setSmtpSender(e.target.value); setDirty(true); }} placeholder="Sender (alerts@example.com)" aria-label="SMTP sender email" className="og-input font-mono text-xs" />
              <input value={smtpUser} onChange={(e) => { setSmtpUser(e.target.value); setDirty(true); }} placeholder="User name, if not the sender" aria-label="SMTP user name" autoCapitalize="off" className="og-input font-mono text-xs" />
              <input type="password" value={smtpPassword} onChange={(e) => { setSmtpPassword(e.target.value); setDirty(true); }} placeholder={smtpConfigured ? "Password stored (blank keeps)" : "SMTP app password"} aria-label="SMTP password" className="og-input font-mono text-xs" />
            </div>
            {!mailProgram && <p className="text-muted">Email needs the program msmtp, which is not installed. Install it with "opkg install msmtp", or use webhook or ntfy.</p>}
            {smtpConfigured && (
              <div className="flex justify-end">
                <ConfirmButton label="Remove mail account" confirmLabel="Remove account and password" disabled={busy != null} onConfirm={() => void removeMail()} />
              </div>
            )}
            {moved.smtp && <Callout tone="warn" title="Enter the email password again">You changed the mail server. The stored password is not sent to another server.</Callout>}
          </div>

          {/* Quiet Hours, Rate Limits & SMS Forwarding */}
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
            <div className="space-y-2 rounded-xl border border-rule bg-fill/35 p-2.5">
              <label className="flex items-center gap-2 font-semibold text-ink">
                <input type="checkbox" checked={quietEnabled} onChange={(e) => { setQuietEnabled(e.target.checked); setDirty(true); }} />
                Quiet hours
              </label>
              <div className="grid grid-cols-2 gap-1.5">
                <label className="space-y-0.5">
                  <span className="text-[11px] text-muted">Start (HH:MM)</span>
                  <input value={quietStart} onChange={(e) => { setQuietStart(e.target.value); setDirty(true); }} placeholder="22:00" className="og-input font-mono text-xs" />
                </label>
                <label className="space-y-0.5">
                  <span className="text-[11px] text-muted">End (HH:MM)</span>
                  <input value={quietEnd} onChange={(e) => { setQuietEnd(e.target.value); setDirty(true); }} placeholder="07:00" className="og-input font-mono text-xs" />
                </label>
              </div>
              <label className="flex items-center gap-2 text-[11px] text-ink-2">
                <input type="checkbox" checked={quietAllowCritical} onChange={(e) => { setQuietAllowCritical(e.target.checked); setDirty(true); }} />
                Allow critical alerts during quiet hours
              </label>
            </div>

            <div className="space-y-2 rounded-xl border border-rule bg-fill/35 p-2.5">
              <div className="font-semibold text-ink">Limits and SMS forwarding</div>
              <div className="grid grid-cols-2 gap-1.5">
                <label className="space-y-0.5">
                  <span className="text-[11px] text-muted">Skip repeats for (s)</span>
                  <input type="number" min={0} max={86400} value={dedupeSecs} onChange={(e) => { setDedupeSecs(e.target.value); setDirty(true); }} className="og-input font-mono tabular text-xs" />
                </label>
                <label className="space-y-0.5">
                  <span className="text-[11px] text-muted">At most per hour</span>
                  <input type="number" min={1} max={120} value={ratePerHour} onChange={(e) => { setRatePerHour(e.target.value); setDirty(true); }} className="og-input font-mono tabular text-xs" />
                </label>
              </div>
              <div className="flex items-center justify-between gap-2">
                <label className="flex items-center gap-1.5 text-[11px] text-ink-2">
                  <input type="checkbox" checked={smsFwdEnabled} onChange={(e) => { setSmsFwdEnabled(e.target.checked); setDirty(true); }} />
                  Forward text messages
                </label>
                <input type="number" min={120} max={86400} value={smsFwdInterval} onChange={(e) => { setSmsFwdInterval(e.target.value); setDirty(true); }} aria-label="Check for SMS every (seconds, 120 or more)" title="Seconds, 120 or more" className="og-input w-24 font-mono tabular text-[11px]" />
              </div>
              {smsFwdEnabled !== Boolean(kinds.sms_received) && (
                <p className="text-[11px] text-warn-ink">{smsFwdEnabled ? 'Also tick "SMS received" below, or nothing is sent.' : '"SMS received" is ticked below, but messages are only looked for with this on.'}</p>
              )}
            </div>
          </div>

          {/* Per-Event Routing Matrix */}
          <div className="space-y-2 rounded-xl border border-rule p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-semibold text-ink">Events to report ({Object.values(kinds).filter(Boolean).length}/{allKindKeys.length})</span>
              <div className="flex gap-1">
                <button type="button" onClick={() => { setKinds((prev) => Object.fromEntries(Object.keys(prev).map((k) => [k, true]))); setDirty(true); }} className="og-btn og-btn-ghost og-btn-sm">All</button>
                <button
                  type="button"
                  onClick={() => {
                    const defs = notQ.data?.types ?? [];
                    if (defs.length) { setKinds(Object.fromEntries(defs.map((t) => [t.type, t.default]))); setDirty(true); }
                  }}
                  className="og-btn og-btn-ghost og-btn-sm"
                >
                  Defaults
                </button>
              </div>
            </div>
            <div className="max-h-52 space-y-2.5 overflow-y-auto pr-1">
              {[...EVENT_GROUPS, ...(extraKeys.length ? [{ title: "Other", keys: extraKeys }] : [])].map((grp) => {
                const present = grp.keys.filter((k) => k in kinds);
                if (!present.length) return null;
                return (
                  <div key={grp.title} className="space-y-1">
                    <div className="text-[10px] font-semibold uppercase tracking-wider text-muted">{grp.title}</div>
                    <div className="grid grid-cols-2 gap-1">
                      {present.map((k) => (
                        <label key={k} className="flex cursor-pointer items-center gap-1.5 rounded-md border border-rule/70 bg-fill/25 px-2 py-1 text-[11px] text-ink-2 hover:border-rule-strong">
                          <input type="checkbox" checked={Boolean(kinds[k])} onChange={(e) => { setKinds((prev) => ({ ...prev, [k]: e.target.checked })); setDirty(true); }} />
                          <span className="truncate">{formatKindLabel(k)}</span>
                        </label>
                      ))}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {saveError && <Callout tone="bad" title="Not saved">{saveError}</Callout>}
          <div className="flex justify-end border-t border-rule pt-2">
            <button type="button" disabled={busy != null} onClick={() => void handleSave()} className="og-btn og-btn-primary og-btn-sm">
              {busy === "notify-save" ? "Saving…" : "Save alerts"}
            </button>
          </div>
        </div>
      )}

      {subTab === "sms" && <SmsPanel />}
    </div>
  );
}
