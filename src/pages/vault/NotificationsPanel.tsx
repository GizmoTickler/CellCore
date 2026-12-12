import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Bell, Mail, Plus, Send, Trash2, Webhook } from "lucide-react";
import {
  deleteSmsMessage,
  getNotifyConfig,
  getSmsInbox,
  saveNotifyConfig,
  sendSmsMessage,
  testNotify,
} from "@/lib/api";
import { NO_DATA } from "@/lib/format";
import type { NotifyResponse } from "@/types/obs";
import { CopyButton, QueryErrorBanner } from "@/components/ui";
import { StatusPill } from "@/components/shell/OrbitalPrimitives";
import { useToastStore } from "@/stores/toast-store";

type Rec = Record<string, unknown>;
const arr = (v: unknown): Rec[] => (Array.isArray(v) ? (v as Rec[]) : []);
const s = (v: unknown, fb = ""): string => (typeof v === "string" ? v : v != null ? String(v) : fb);

interface HeaderDraft {
  name: string;
  value: string;
  valueSet: boolean;
}

const EVENT_GROUPS: ReadonlyArray<{ title: string; keys: ReadonlyArray<string> }> = [
  {
    title: "Failover & WAN",
    keys: ["failover_start", "failover_end", "registration_lost", "registration_regained", "bearer_change", "public_ip_change", "quecwatch_recovery", "r10_action", "vpn"],
  },
  {
    title: "Radio & Thermal",
    keys: ["handover", "band_change", "rat_change", "ca_change", "antenna_degraded", "thermal_throttle", "sar_backoff", "modem_ssr", "cell_lock_bypassed", "radio_reverted"],
  },
  {
    title: "Data & SMS",
    keys: ["usage_threshold", "standby_leak", "sms_received"],
  },
  {
    title: "Security & System",
    keys: ["air_cipher_null", "login_throttled", "ota_install", "safe_mode", "daemon_start", "scheduled_reboot", "work_deferred", "forced_action"],
  },
];

function formatKindLabel(key: string): string {
  return key.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

export function NotificationsPanel({ open }: { open: boolean }) {
  const qc = useQueryClient();
  const push = useToastStore((st) => st.push);
  const [subTab, setSubTab] = useState<"alerts" | "sms">("alerts");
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
  const [smtpPassword, setSmtpPassword] = useState("");
  const [smsFwdEnabled, setSmsFwdEnabled] = useState(false);
  const [smsFwdInterval, setSmsFwdInterval] = useState("300");
  const [kinds, setKinds] = useState<Record<string, boolean>>({});
  const [dirty, setDirty] = useState(false);

  const [smsTo, setSmsTo] = useState("");
  const [smsText, setSmsText] = useState("");

  const notQ = useQuery({
    queryKey: ["notify-cfg"],
    queryFn: () => getNotifyConfig<NotifyResponse>(),
    enabled: open,
  });
  const smsQ = useQuery({
    queryKey: ["sms-inbox"],
    queryFn: () => getSmsInbox<Rec>(),
    enabled: open,
  });

  useEffect(() => {
    if (!open || !notQ.data?.config) return;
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
    setSmtpPassword("");
    setSmsFwdEnabled(Boolean(c.smsForward?.enabled));
    setSmsFwdInterval(String(c.smsForward?.intervalSecs ?? 300));
    setKinds({ ...(c.kinds ?? {}) });
    setDirty(false);
  }, [open, notQ.data]);

  const act = async (key: string, fn: () => Promise<unknown>, okMsg: string, invalidate: string[][]) => {
    setBusy(key);
    try {
      await fn();
      push(okMsg, "success");
      for (const k of invalidate) void qc.invalidateQueries({ queryKey: k });
    } catch (e) {
      push("Operation failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  };

  const status = notQ.data?.status;
  const ntfyTokenSet = Boolean(notQ.data?.config?.ntfy?.tokenSet);
  const smtpConfigured = Boolean(notQ.data?.config?.email?.smtpConfigured ?? status?.emailReady);
  const allKindKeys = Object.keys(kinds);
  const groupedSet = new Set(EVENT_GROUPS.flatMap((g) => g.keys));
  const extraKeys = allKindKeys.filter((k) => !groupedSet.has(k));
  const messages = arr(smsQ.data?.messages);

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
      if (smtpSender.trim()) emailPayload.smtpSender = smtpSender.trim();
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

  const handleSave = () => {
    void act(
      "notify-save",
      async () => {
        await saveNotifyConfig(buildPayload());
        setDirty(false);
        setSmtpPassword("");
      },
      "Notification studio settings saved",
      [["notify-cfg"]]
    );
  };

  const handleTest = async (sink: "webhook" | "ntfy" | "email", label: string) => {
    setBusy(`test-${sink}`);
    try {
      if (dirty) {
        await saveNotifyConfig(buildPayload());
        setDirty(false);
        setSmtpPassword("");
      }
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
      <QueryErrorBanner title="Notifications/SMS unavailable" error={notQ.error ?? smsQ.error} onRetry={() => { void notQ.refetch(); void smsQ.refetch(); }} />

      <div className="flex gap-1.5 rounded-xl border border-rule bg-fill/60 p-1">
        <button type="button" onClick={() => setSubTab("alerts")} className={`og-btn og-btn-sm flex-1 ${subTab === "alerts" ? "og-btn-primary" : "og-btn-ghost"}`}>
          <Bell className="h-3.5 w-3.5" aria-hidden /> Alert Sinks &amp; Routing
        </button>
        <button type="button" onClick={() => setSubTab("sms")} className={`og-btn og-btn-sm flex-1 ${subTab === "sms" ? "og-btn-primary" : "og-btn-ghost"}`}>
          SMS Inbox ({messages.length})
        </button>
      </div>

      {subTab === "alerts" && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rule bg-fill/50 p-3">
            <label className="flex items-center gap-2 font-semibold text-ink">
              <input type="checkbox" checked={enabled} onChange={(e) => { setEnabled(e.target.checked); setDirty(true); }} />
              Enable Alert Dispatch
            </label>
            {status && (
              <div className="flex flex-wrap items-center gap-1.5 font-mono text-[10px]">
                <StatusPill tone="good" mono>Sent {Object.values(status.sent ?? {}).reduce((a, b) => a + b, 0)}</StatusPill>
                <StatusPill tone={Object.values(status.failed ?? {}).some((v) => v > 0) ? "bad" : "neutral"} mono>
                  Failed {Object.values(status.failed ?? {}).reduce((a, b) => a + b, 0)}
                </StatusPill>
                {status.dropped > 0 && <StatusPill tone="warn" mono>Dropped {status.dropped}</StatusPill>}
              </div>
            )}
          </div>

          {status?.lastError && (
            <div className="rounded-lg border border-bad/40 bg-bad-soft px-2.5 py-1.5 text-[11px] text-bad-ink">
              Last error ({status.lastError.sink}): {status.lastError.error}
            </div>
          )}

          {/* Sink 1: Webhook / Alertmanager */}
          <div className="space-y-2 rounded-xl border border-rule p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label className="flex items-center gap-2 font-semibold text-ink">
                <input type="checkbox" checked={whEnabled} onChange={(e) => { setWhEnabled(e.target.checked); setDirty(true); }} />
                <Webhook className="h-3.5 w-3.5 text-accent" aria-hidden />
                Webhook / Alertmanager
              </label>
              <button type="button" disabled={busy != null} onClick={() => void handleTest("webhook", "Webhook")} className="og-btn og-btn-sm">
                <Send className="h-3 w-3" aria-hidden /> Send Test Alert
              </button>
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              <input value={whUrl} onChange={(e) => { setWhUrl(e.target.value); setDirty(true); }} placeholder="https://hooks.example.local/alerts" className="og-input sm:col-span-2 font-mono text-xs" />
              <select value={whFormat} onChange={(e) => { setWhFormat(e.target.value === "alertmanager" ? "alertmanager" : "json"); setDirty(true); }} className="og-input font-mono text-xs">
                <option value="json">JSON</option>
                <option value="alertmanager">Alertmanager</option>
              </select>
            </div>
            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="text-[11px] text-muted">Custom Headers ({whHeaders.length}/8)</span>
                <button
                  type="button"
                  disabled={whHeaders.length >= 8}
                  onClick={() => { setWhHeaders((prev) => [...prev, { name: "", value: "", valueSet: false }]); setDirty(true); }}
                  className="og-btn og-btn-ghost og-btn-sm"
                >
                  <Plus className="h-3 w-3" aria-hidden /> Add Header
                </button>
              </div>
              {whHeaders.map((h, idx) => (
                <div key={idx} className="flex items-center gap-1.5">
                  <input value={h.name} onChange={(e) => { setWhHeaders((prev) => prev.map((x, i) => (i === idx ? { ...x, name: e.target.value } : x))); setDirty(true); }} placeholder="Authorization" className="og-input w-2/5 font-mono text-[11px]" />
                  <input type="password" value={h.value} onChange={(e) => { setWhHeaders((prev) => prev.map((x, i) => (i === idx ? { ...x, value: e.target.value } : x))); setDirty(true); }} placeholder={h.valueSet ? "Stored (blank keeps)" : "Header value"} className="og-input flex-1 font-mono text-[11px]" />
                  <button type="button" onClick={() => { setWhHeaders((prev) => prev.filter((_, i) => i !== idx)); setDirty(true); }} className="og-btn og-btn-ghost og-btn-sm text-bad-ink" aria-label="Remove header">
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              ))}
            </div>
          </div>

          {/* Sink 2: ntfy */}
          <div className="space-y-2 rounded-xl border border-rule p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label className="flex items-center gap-2 font-semibold text-ink">
                <input type="checkbox" checked={ntfyEnabled} onChange={(e) => { setNtfyEnabled(e.target.checked); setDirty(true); }} />
                ntfy Push Topic
              </label>
              <button type="button" disabled={busy != null} onClick={() => void handleTest("ntfy", "ntfy")} className="og-btn og-btn-sm">
                <Send className="h-3 w-3" aria-hidden /> Send Test Alert
              </button>
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <input value={ntfyUrl} onChange={(e) => { setNtfyUrl(e.target.value); setDirty(true); }} placeholder="https://ntfy.sh/my-topic" className="og-input font-mono text-xs" />
              <div className="flex items-center gap-1.5">
                <input type="password" value={ntfyToken} onChange={(e) => { setNtfyToken(e.target.value); setNtfyClearToken(false); setDirty(true); }} placeholder={ntfyTokenSet && !ntfyClearToken ? "Token stored (blank keeps)" : "Access token (optional)"} className="og-input font-mono text-xs" />
                {ntfyTokenSet && !ntfyClearToken && (
                  <button type="button" onClick={() => { setNtfyClearToken(true); setDirty(true); }} className="og-btn og-btn-ghost og-btn-sm shrink-0 text-bad-ink">Clear</button>
                )}
              </div>
            </div>
          </div>

          {/* Sink 3: SMTP Email */}
          <div className="space-y-2 rounded-xl border border-rule p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label className="flex items-center gap-2 font-semibold text-ink">
                <input type="checkbox" checked={emailEnabled} onChange={(e) => { setEmailEnabled(e.target.checked); setDirty(true); }} />
                <Mail className="h-3.5 w-3.5 text-accent" aria-hidden />
                SMTP Email
                <StatusPill tone={status?.emailReady ? "good" : "neutral"}>
                  {status?.emailReady ? "SMTP Ready" : "Unconfigured"}
                </StatusPill>
              </label>
              <button type="button" disabled={busy != null} onClick={() => void handleTest("email", "SMTP")} className="og-btn og-btn-sm">
                <Send className="h-3 w-3" aria-hidden /> Send Test Alert
              </button>
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              <input value={emailRecipient} onChange={(e) => { setEmailRecipient(e.target.value); setDirty(true); }} placeholder="Recipient (ops@example.com)" aria-label="Alert recipient email" className="og-input sm:col-span-2 font-mono text-xs" />
              <input type="number" min={1} max={65535} value={smtpPort} onChange={(e) => { setSmtpPort(e.target.value); setDirty(true); }} placeholder="587" aria-label="SMTP port" className="og-input font-mono tabular text-xs" />
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              <input value={smtpHost} onChange={(e) => { setSmtpHost(e.target.value); setDirty(true); }} placeholder="smtp.gmail.com" aria-label="SMTP host" className="og-input font-mono text-xs" />
              <input value={smtpSender} onChange={(e) => { setSmtpSender(e.target.value); setDirty(true); }} placeholder="Sender (alerts@example.com)" aria-label="SMTP sender email" className="og-input font-mono text-xs" />
              <input type="password" value={smtpPassword} onChange={(e) => { setSmtpPassword(e.target.value); setDirty(true); }} placeholder={smtpConfigured ? "Password stored (blank keeps)" : "SMTP app password"} aria-label="SMTP password" className="og-input font-mono text-xs" />
            </div>
          </div>

          {/* Quiet Hours, Rate Limits & SMS Forwarding */}
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
            <div className="space-y-2 rounded-xl border border-rule bg-fill/35 p-2.5">
              <label className="flex items-center gap-2 font-semibold text-ink">
                <input type="checkbox" checked={quietEnabled} onChange={(e) => { setQuietEnabled(e.target.checked); setDirty(true); }} />
                Quiet Hours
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
              <div className="font-semibold text-ink">Throttling &amp; SMS Forwarding</div>
              <div className="grid grid-cols-2 gap-1.5">
                <label className="space-y-0.5">
                  <span className="text-[11px] text-muted">Dedupe (s)</span>
                  <input type="number" min={0} max={86400} value={dedupeSecs} onChange={(e) => { setDedupeSecs(e.target.value); setDirty(true); }} className="og-input font-mono tabular text-xs" />
                </label>
                <label className="space-y-0.5">
                  <span className="text-[11px] text-muted">Max / Hour</span>
                  <input type="number" min={1} max={120} value={ratePerHour} onChange={(e) => { setRatePerHour(e.target.value); setDirty(true); }} className="og-input font-mono tabular text-xs" />
                </label>
              </div>
              <div className="flex items-center justify-between gap-2">
                <label className="flex items-center gap-1.5 text-[11px] text-ink-2">
                  <input type="checkbox" checked={smsFwdEnabled} onChange={(e) => { setSmsFwdEnabled(e.target.checked); setDirty(true); }} />
                  Forward SMS
                </label>
                <input type="number" min={120} max={86400} value={smsFwdInterval} onChange={(e) => { setSmsFwdInterval(e.target.value); setDirty(true); }} title="SMS poll interval (seconds, min 120)" className="og-input w-24 font-mono tabular text-[11px]" />
              </div>
            </div>
          </div>

          {/* Per-Event Routing Matrix */}
          <div className="space-y-2 rounded-xl border border-rule p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-semibold text-ink">Event Routing Matrix ({Object.values(kinds).filter(Boolean).length}/{allKindKeys.length})</span>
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

          <div className="flex justify-end border-t border-rule pt-2">
            <button type="button" disabled={busy != null} onClick={handleSave} className="og-btn og-btn-primary og-btn-sm">
              {busy === "notify-save" ? "Saving…" : "Save Notifications"}
            </button>
          </div>
        </div>
      )}

      {subTab === "sms" && (
        <div className="space-y-3">
          <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-3">
            <input value={smsTo} onChange={(e) => setSmsTo(e.target.value)} placeholder="+1555..." className="og-input font-mono text-xs" />
            <input value={smsText} onChange={(e) => setSmsText(e.target.value)} placeholder="Message…" className="og-input text-xs" />
            <button
              type="button"
              disabled={busy != null || !smsTo.trim() || !smsText.trim()}
              onClick={() =>
                void act("sms-send", () => sendSmsMessage({ phone: smsTo.trim(), message: smsText.trim() }), "SMS sent", [["sms-inbox"]]).then(() =>
                  setSmsText("")
                )
              }
              className="og-btn og-btn-primary og-btn-sm"
            >
              Send SMS
            </button>
          </div>
          <div className="max-h-96 space-y-1.5 overflow-y-auto">
            {messages.length === 0 ? (
              <div className="rounded-xl border border-rule bg-fill/40 p-3 text-muted">No SMS messages stored on SIM.</div>
            ) : (
              messages.map((m, idx) => (
                <div key={idx} className="flex items-start justify-between gap-2 rounded-lg border border-rule p-2.5">
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span className="font-mono font-semibold text-ink">{s(m.sender, NO_DATA)}</span>
                      {Boolean(m.timestamp) && <span className="font-mono text-[10px] text-muted">{s(m.timestamp)}</span>}
                    </div>
                    <div className="mt-0.5 break-words text-ink-2">{s(m.text)}</div>
                  </div>
                  <div className="flex shrink-0 items-center gap-1">
                    <CopyButton value={s(m.text)} label="SMS" />
                    <button
                      type="button"
                      disabled={busy != null}
                      onClick={() => void act(`sms-del-${idx}`, () => deleteSmsMessage({ indices: m.indices }), "SMS deleted", [["sms-inbox"]])}
                      className="og-btn og-btn-ghost og-btn-sm text-bad-ink"
                      aria-label="Delete SMS"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      )}
    </div>
  );
}
