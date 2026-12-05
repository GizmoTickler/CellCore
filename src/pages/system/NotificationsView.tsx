import { useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, Send, Trash2 } from "lucide-react";
import { apiFetch } from "../../lib/api";
import { formatBitrate } from "../../lib/utils";
import { useObsStore } from "../../stores/obs-store";
import { useToastStore } from "../../stores/toast-store";
import type { FailoverStatus, NotifyResponse } from "../../types/obs";
import { Button, Callout, Card, CardHeader, Field, Group, Input, SaveBar, Select, Skeleton, StateWord, Switch } from "../../components/ui";
import { EVENT_GROUPS, EVENT_META, eventLabel } from "../../components/obs";
import { LoadError, NumberUnit, StackField } from "../admin/shared";
import { useDraft } from "../../lib/draft";

type Sink = "email" | "webhook" | "ntfy";

interface HeaderRow {
  name: string;
  /** Typed value; empty with `saved` = keep the stored secret. */
  value: string;
  saved: boolean;
}

interface Draft {
  enabled: boolean;
  kinds: Record<string, boolean>;
  dedupeMin: string;
  ratePerHour: string;
  quietEnabled: boolean;
  quietStart: string;
  quietEnd: string;
  allowCritical: boolean;
  email: boolean;
  webhook: boolean;
  webhookUrl: string;
  webhookFormat: "json" | "alertmanager";
  headers: HeaderRow[];
  ntfy: boolean;
  ntfyUrl: string;
  /** Typed token; "" = keep (unless clearToken). */
  ntfyToken: string;
  ntfyTokenSet: boolean;
  clearToken: boolean;
  sms: boolean;
  smsMin: string;
}

function toDraft(r: NotifyResponse): Draft {
  const c = r.config;
  return {
    enabled: c.enabled,
    kinds: { ...c.kinds },
    dedupeMin: String(Math.round(c.dedupeSecs / 60)),
    ratePerHour: String(c.ratePerHour),
    quietEnabled: c.quiet.enabled,
    quietStart: c.quiet.start,
    quietEnd: c.quiet.end,
    allowCritical: c.quiet.allowCritical,
    email: c.email.enabled,
    webhook: c.webhook.enabled,
    webhookUrl: c.webhook.url,
    webhookFormat: c.webhook.format,
    headers: c.webhook.headers.map((h) => ({ name: h.name, value: "", saved: h.valueSet })),
    ntfy: c.ntfy.enabled,
    ntfyUrl: c.ntfy.url,
    ntfyToken: "",
    ntfyTokenSet: c.ntfy.tokenSet,
    clearToken: false,
    sms: c.smsForward.enabled,
    smsMin: String(Math.round(c.smsForward.intervalSecs / 60)),
  };
}

/** Request body: secrets only when typed (write-only on the server). */
function toBody(d: Draft) {
  return {
    enabled: d.enabled,
    kinds: d.kinds,
    dedupeSecs: Math.max(0, Math.round(Number(d.dedupeMin) || 0) * 60),
    ratePerHour: Math.round(Number(d.ratePerHour) || 0),
    quiet: { enabled: d.quietEnabled, start: d.quietStart, end: d.quietEnd, allowCritical: d.allowCritical },
    email: { enabled: d.email },
    webhook: {
      enabled: d.webhook,
      url: d.webhookUrl.trim(),
      format: d.webhookFormat,
      headers: d.headers
        .filter((h) => h.name.trim())
        .map((h) => (h.value || !h.saved ? { name: h.name.trim(), value: h.value } : { name: h.name.trim() })),
    },
    ntfy: {
      enabled: d.ntfy,
      url: d.ntfyUrl.trim(),
      ...(d.clearToken ? { token: "" } : d.ntfyToken ? { token: d.ntfyToken } : {}),
    },
    smsForward: { enabled: d.sms, intervalSecs: Math.round(Number(d.smsMin) || 0) * 60 },
  };
}

/** One delivery channel: what it is, its switch, its settings and a test button. */
function Channel({
  title,
  hint,
  on,
  onToggle,
  onTest,
  testing,
  disabled,
  children,
}: {
  title: string;
  hint: React.ReactNode;
  on: boolean;
  onToggle: (v: boolean) => void;
  onTest: () => void;
  testing: boolean;
  disabled: boolean;
  children?: React.ReactNode;
}) {
  return (
    <Group className="space-y-4">
      <div className="flex items-start justify-between gap-4">
        <div className="min-w-0">
          <h3 className="font-semibold text-ink">{title}</h3>
          <div className="mt-0.5 text-xs text-muted">{hint}</div>
        </div>
        <Switch checked={on} onChange={onToggle} ariaLabel={`Send through ${title}`} />
      </div>
      {children}
      <div className="border-t border-rule pt-3">
        <Button size="sm" onClick={onTest} loading={testing} disabled={disabled}>
          {!testing && <Send className="h-3.5 w-3.5" aria-hidden />}
          {testing ? "Sending…" : "Send a test"}
        </Button>
      </div>
    </Group>
  );
}

export function NotificationsCard({ smtpConfigured, emailAccount }: { smtpConfigured: boolean; emailAccount: React.ReactNode }) {
  const qc = useQueryClient();
  const push = useToastStore((s) => s.push);
  const q = useQuery({ queryKey: ["obs-notify"], queryFn: () => apiFetch<NotifyResponse>("/api/v1/notify") });
  const [busy, setBusy] = useState<string | null>(null);
  // Draft: the form follows the server until the first edit; refetches never clobber edits.
  const serverDraft = useMemo(() => (q.data ? toDraft(q.data) : null), [q.data]);
  const [d, setD, draft] = useDraft<Draft | null>(serverDraft, null);

  const set = (patch: Partial<Draft>) => setD((cur) => (cur ? { ...cur, ...patch } : cur));
  const types = q.data?.types ?? [];
  const st = q.data?.status;
  const sentTotal = st ? Object.values(st.sent).reduce((a, b) => a + b, 0) : 0;
  const failedTotal = st ? Object.values(st.failed).reduce((a, b) => a + b, 0) : 0;

  const grouped = useMemo(
    () =>
      EVENT_GROUPS.map((g) => ({
        ...g,
        types: types.filter((t) => EVENT_META[t.type]?.group === g.id),
      })).filter((g) => g.types.length > 0),
    [types]
  );

  async function save(): Promise<boolean> {
    if (!d) return false;
    setBusy("save");
    try {
      const res = await apiFetch<NotifyResponse>("/api/v1/notify", { method: "POST", body: JSON.stringify(toBody(d)) });
      qc.setQueryData(["obs-notify"], res);
      draft.reset();
      push("Notification settings saved", "success");
      return true;
    } catch (e) {
      push("Couldn't save notifications", "error", e instanceof Error ? e.message : undefined);
      return false;
    } finally {
      setBusy(null);
    }
  }

  async function test(sink: Sink | "all") {
    // Test what is on screen: save first so a typed URL or token is used.
    if (!(await save())) return;
    setBusy(`test-${sink}`);
    try {
      const res = await apiFetch<{ results: Array<{ sink: string; ok: boolean; error?: string | null }> }>("/api/v1/notify/test", {
        method: "POST",
        body: JSON.stringify({ sink }),
      });
      for (const r of res.results) {
        if (r.ok) push(`Test sent via ${r.sink}`, "success");
        else push(`Test via ${r.sink} failed`, "error", r.error ?? undefined);
      }
      await qc.invalidateQueries({ queryKey: ["obs-notify"] });
    } catch (e) {
      push("Test failed", "error", e instanceof Error ? e.message : undefined);
    } finally {
      setBusy(null);
    }
  }

  if (q.isError && !d) {
    return (
      <Card>
        <CardHeader title="Notifications" />
        <LoadError title="Couldn't load the notification settings" error={q.error} onRetry={() => void q.refetch()} />
      </Card>
    );
  }
  if (q.isLoading || !d) {
    return (
      <Card>
        <CardHeader title="Notifications" />
        <Skeleton className="h-64" />
      </Card>
    );
  }

  const emailReady = smtpConfigured || Boolean(st?.emailReady);

  return (
    <>
      <Card>
        <CardHeader
          title="Notifications"
          meta={
            !d.enabled ? (
              "Off"
            ) : (
              <span className="qm-fig">
                {sentTotal} sent{failedTotal ? ` · ${failedTotal} failed` : ""}
              </span>
            )
          }
        />
        <div className="border-t border-rule">
          <Field label="Send notifications" hint="Events are always recorded under Diagnostics, Events. This sends them to you as well.">
            <div className="flex items-center gap-3">
              <Switch checked={d.enabled} onChange={(v) => set({ enabled: v })} ariaLabel="Send notifications" />
              <span className="text-xs text-muted">{d.enabled ? "On" : "Off"}</span>
            </div>
          </Field>
        </div>
        {st?.lastError && (
          <Callout tone="warn" className="mt-4" title={`The last message through ${st.lastError.sink} failed`}>
            <span className="font-mono">{st.lastError.error}</span>
          </Callout>
        )}

        <div className="mt-4 grid items-start gap-4 lg:grid-cols-3">
          <Channel
            title="Email"
            hint={emailReady ? "Sends from the account below." : <StateWord tone="warn">Needs an account first</StateWord>}
            on={d.email}
            onToggle={(v) => set({ email: v })}
            onTest={() => void test("email")}
            testing={busy === "test-email"}
            disabled={busy != null}
          >
            {emailAccount}
          </Channel>

          <Channel
            title="Webhook"
            hint="Posts each event to a URL of yours, as JSON or in Alertmanager's format."
            on={d.webhook}
            onToggle={(v) => set({ webhook: v })}
            onTest={() => void test("webhook")}
            testing={busy === "test-webhook"}
            disabled={busy != null}
          >
            <StackField label="URL" htmlFor="qm-wh-url">
              <Input id="qm-wh-url" type="url" inputMode="url" autoComplete="off" spellCheck={false} className="font-mono" value={d.webhookUrl} onChange={(e) => set({ webhookUrl: e.target.value })} placeholder="https://hooks.example.com/modem" />
            </StackField>
            <StackField
              label="Format"
              htmlFor="qm-wh-fmt"
              hint={d.webhookFormat === "alertmanager" ? "Use the full endpoint, for example http://alertmanager:9093/api/v2/alerts. Events resolve after 15 minutes." : undefined}
            >
              <Select id="qm-wh-fmt" value={d.webhookFormat} onChange={(e) => set({ webhookFormat: e.target.value as Draft["webhookFormat"] })}>
                <option value="json">JSON event</option>
                <option value="alertmanager">Alertmanager</option>
              </Select>
            </StackField>
            <div className="space-y-2">
              <div className="text-xs font-[550] text-ink">Request headers</div>
              {d.headers.map((h, i) => (
                <div key={i} className="grid grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto] gap-2">
                  <Input
                    aria-label="Header name"
                    value={h.name}
                    spellCheck={false}
                    onChange={(e) => set({ headers: d.headers.map((x, j) => (j === i ? { ...x, name: e.target.value } : x)) })}
                    placeholder="Authorization"
                  />
                  <Input
                    aria-label={`Value for ${h.name || "header"}`}
                    type="password"
                    autoComplete="new-password"
                    value={h.value}
                    onChange={(e) => set({ headers: d.headers.map((x, j) => (j === i ? { ...x, value: e.target.value } : x)) })}
                    placeholder={h.saved ? "Saved" : "Value"}
                  />
                  <Button variant="ghost" iconOnly aria-label={`Remove header ${h.name}`} onClick={() => set({ headers: d.headers.filter((_, j) => j !== i) })}>
                    <Trash2 className="h-4 w-4" aria-hidden />
                  </Button>
                </div>
              ))}
              {d.headers.length < 8 && (
                <Button variant="ghost" size="sm" onClick={() => set({ headers: [...d.headers, { name: "", value: "", saved: false }] })}>
                  <Plus className="h-3.5 w-3.5" aria-hidden /> Add a header
                </Button>
              )}
              <p className="text-xs text-muted">Header values are kept on the gateway and never shown again. Type a new value to replace one.</p>
            </div>
          </Channel>

          <Channel
            title="ntfy"
            hint="Push messages on your phone through ntfy.sh or your own ntfy server."
            on={d.ntfy}
            onToggle={(v) => set({ ntfy: v })}
            onTest={() => void test("ntfy")}
            testing={busy === "test-ntfy"}
            disabled={busy != null}
          >
            <StackField label="Topic URL" htmlFor="qm-ntfy-url">
              <Input id="qm-ntfy-url" type="url" inputMode="url" autoComplete="off" spellCheck={false} className="font-mono" value={d.ntfyUrl} onChange={(e) => set({ ntfyUrl: e.target.value })} placeholder="https://ntfy.sh/your-topic" />
            </StackField>
            <StackField
              label="Access token"
              htmlFor="qm-ntfy-token"
              hint={d.clearToken ? "The saved token is removed when you save." : d.ntfyTokenSet ? "A token is saved. Type a new one to replace it." : "Only for a protected topic."}
            >
              <div className="flex gap-2">
                <Input id="qm-ntfy-token" type="password" autoComplete="new-password" value={d.ntfyToken} onChange={(e) => set({ ntfyToken: e.target.value, clearToken: false })} placeholder={d.ntfyTokenSet && !d.clearToken ? "Saved" : ""} />
                {d.ntfyTokenSet && !d.clearToken && (
                  <Button className="shrink-0" onClick={() => set({ clearToken: true, ntfyToken: "" })}>
                    Remove
                  </Button>
                )}
              </div>
            </StackField>
          </Channel>
        </div>
        <div className="mt-4">
          <Button onClick={() => void test("all")} disabled={busy != null} loading={busy === "test-all"}>
            {busy !== "test-all" && <Send className="h-4 w-4" aria-hidden />} Test every channel that is on
          </Button>
        </div>
      </Card>

      <Card>
        <CardHeader title="What to send" meta="Per kind of event" />
        <div className="grid gap-x-12 gap-y-6 sm:grid-cols-2 lg:grid-cols-3">
          {grouped.map((g) => (
            <div key={g.id} className="min-w-0">
              <h3 className="border-b border-rule-strong pb-2 font-semibold text-ink">{g.label}</h3>
              <ul>
                {g.types.map((t) => (
                  <li key={t.type} className="flex min-h-9 items-center border-b border-rule py-1.5 last:border-b-0">
                    <Switch checked={d.kinds[t.type] ?? t.default} onChange={(v) => set({ kinds: { ...d.kinds, [t.type]: v } })} label={eventLabel(t.type)} />
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </div>
      </Card>

      <Card>
        <CardHeader title="Limits and quiet hours" />
        <div className="border-t border-rule">
          <Field label="Repeat the same event after" htmlFor="qm-dedupe" hint="An event that keeps happening is sent once, then again only after this long.">
            <NumberUnit id="qm-dedupe" unit="minutes" min={0} max={1440} value={d.dedupeMin} onChange={(e) => set({ dedupeMin: e.target.value })} />
          </Field>
          <Field label="Send at most" htmlFor="qm-rate" hint="A cap across all channels, so a bad night does not flood you.">
            <NumberUnit id="qm-rate" unit="messages an hour" min={1} max={120} value={d.ratePerHour} onChange={(e) => set({ ratePerHour: e.target.value })} />
          </Field>
          <Field label="Quiet hours" hint="Holds back messages that are not urgent during these hours.">
            <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
              <Switch checked={d.quietEnabled} onChange={(v) => set({ quietEnabled: v })} ariaLabel="Quiet hours" />
              <span className="inline-flex items-center gap-2">
                <Input aria-label="Quiet hours start" type="time" value={d.quietStart} onChange={(e) => set({ quietStart: e.target.value })} disabled={!d.quietEnabled} className="!w-28 font-mono" />
                <span className="text-xs text-muted">to</span>
                <Input aria-label="Quiet hours end" type="time" value={d.quietEnd} onChange={(e) => set({ quietEnd: e.target.value })} disabled={!d.quietEnabled} className="!w-28 font-mono" />
              </span>
            </div>
          </Field>
          <Field label="Let critical events through" hint="Lost registration and data use at 95% or more are sent even during quiet hours.">
            <Switch checked={d.allowCritical} onChange={(v) => set({ allowCritical: v })} disabled={!d.quietEnabled} ariaLabel="Let critical events through during quiet hours" />
          </Field>
          <Field
            label="Forward text messages"
            hint="New texts on the SIM become events, so they reach you through the channels above. Each check reads the SIM inbox, which briefly uses the modem's command channel."
          >
            <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
              <Switch checked={d.sms} onChange={(v) => set({ sms: v })} ariaLabel="Forward text messages" />
              {d.sms && (
                <span className="inline-flex items-center gap-2">
                  <span className="text-xs text-muted">check every</span>
                  <NumberUnit aria-label="Check for text messages every" unit="minutes" min={2} max={1440} value={d.smsMin} onChange={(e) => set({ smsMin: e.target.value })} />
                </span>
              )}
            </div>
          </Field>
        </div>
      </Card>

      <SaveBar
        open={draft.dirty}
        message="Unsaved notification changes"
        detail="Takes effect immediately."
        onSave={() => void save()}
        onDiscard={() => draft.reset()}
        saving={busy === "save"}
        disabled={busy != null && busy !== "save"}
        saveLabel="Save notifications"
      />
    </>
  );
}

/** Failover detection tuning; deferral rules explained in plain language. */
export function FailoverCard() {
  const push = useToastStore((s) => s.push);
  const setFailover = useObsStore((s) => s.setFailover);
  const f = useObsStore((s) => s.failover);
  // Drafts: live failover pushes (every few seconds while active) never clobber an edit.
  const [mbps, setMbps, mbpsD] = useDraft(f ? String(Math.round((f.config.baselineBps / 1_000_000) * 10) / 10) : null, "");
  const [sustain, setSustain, sustainD] = useDraft(f ? String(f.config.sustainSecs) : null, "");
  const [release, setRelease, releaseD] = useDraft(f ? String(Math.round(f.config.releaseSecs / 60)) : null, "");
  const [detect, setDetect, detectD] = useDraft(f ? f.config.throughputDetect : null, true);
  const [busy, setBusy] = useState(false);
  const dirty = mbpsD.dirty || sustainD.dirty || releaseD.dirty || detectD.dirty;

  async function save() {
    setBusy(true);
    try {
      const res = await apiFetch<FailoverStatus>("/api/v1/failover/config", {
        method: "POST",
        body: JSON.stringify({
          throughputDetect: detect,
          baselineBps: Math.round((Number(mbps) || 0) * 1_000_000),
          sustainSecs: Math.round(Number(sustain) || 0),
          releaseSecs: Math.round((Number(release) || 0) * 60),
        }),
      });
      setFailover(res);
      for (const x of [mbpsD, sustainD, releaseD, detectD]) x.reset();
      push("Failover detection saved", "success");
    } catch (e) {
      push("Couldn't save failover detection", "error", e instanceof Error ? e.message : undefined);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <CardHeader
        title="Failover"
        subtitle="When this gateway is the backup link and the main link fails, it carries your real traffic. While that lasts it holds back its own disruptive work."
        meta={<StateWord tone={f?.active ? "warn" : "muted"}>{f?.active ? "Carrying failover traffic" : "On standby"}</StateWord>}
      />
      <div className="border-t border-rule">
        <Field label="Detect failover from traffic" hint="Use when the main router cannot tell this gateway that it has failed over. Steady traffic above the level below counts as failover.">
          <div className="flex items-center gap-3">
            <Switch checked={detect} onChange={setDetect} ariaLabel="Detect failover from traffic" />
            <span className="text-xs text-muted">{detect ? "On" : "Off"}</span>
          </div>
        </Field>
        <Field label="Traffic level" htmlFor="qm-fo-mbps" hint="Download plus upload. Set it above what the standby link carries when idle.">
          <NumberUnit id="qm-fo-mbps" unit="Mbps" min={0.1} step={0.1} value={mbps} onChange={(e) => setMbps(e.target.value)} disabled={!detect} />
        </Field>
        <Field label="Above that level for" htmlFor="qm-fo-sustain" hint="How long traffic must stay high before it counts.">
          <NumberUnit id="qm-fo-sustain" unit="seconds" min={10} value={sustain} onChange={(e) => setSustain(e.target.value)} disabled={!detect} />
        </Field>
        <Field label="Back to standby after" htmlFor="qm-fo-release" hint="How long traffic must stay low before failover is considered over.">
          <NumberUnit id="qm-fo-release" unit="minutes" min={1} value={release} onChange={(e) => setRelease(e.target.value)} disabled={!detect} />
        </Field>
      </div>
      <div className="mt-4 flex flex-wrap items-center gap-x-4 gap-y-2">
        <Button variant={dirty ? "primary" : "secondary"} onClick={() => void save()} loading={busy} disabled={!f || !dirty}>
          Save failover detection
        </Button>
        <span className="text-xs text-muted">
          Traffic now <span className="qm-fig text-ink-2">{formatBitrate(f?.avgBps ?? 0)}</span>
          {f?.hint ? ` · the router last reported "${f.hint.role}" ${f.hint.fresh ? `${f.hint.ageSecs} s ago` : "(no longer current)"}` : " · the router sends no failover signal"}
        </span>
      </div>
      <div className="mt-6">
        <h3 className="text-xs font-[550] text-ink-2">While carrying failover traffic</h3>
        <ul className="mt-1.5 max-w-prose list-disc space-y-1 pl-5 text-ink-2 marker:text-muted">
          <li>The scheduled restart waits until the link has been quiet for 10 minutes, and is skipped after 6 hours.</li>
          <li>The cell lock schedule, carrier profile realignment and LinkWatch resets are held.</li>
          <li>Cell scans, updates, speed tests, band and cell locks and restarts ask before they run.</li>
          <li>Recovery commands from the main router always run.</li>
        </ul>
      </div>
    </Card>
  );
}
