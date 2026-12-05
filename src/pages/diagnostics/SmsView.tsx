import { useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ChevronLeft, Trash2 } from "lucide-react";
import { apiFetch } from "../../lib/api";
import { SMS_UNKNOWN_TIME, parseSmsTimestamp } from "../../lib/parsers";
import { cn } from "../../lib/utils";
import { useToastStore } from "../../stores/toast-store";
import type { SmsMessage } from "../../types/cellcore";
import { Button, Card, CopyButton, EmptyState, Input, LoadError, Modal, Skeleton, Textarea } from "../../components/ui";
import { errMsg, useDiagSession, type HeaderFn } from "./shared";

interface Thread {
  key: string;
  sender: string;
  messages: Array<SmsMessage & { when: string; sortKey: string }>;
  last: string;
}

const NEW = "__new__";

function normPhone(p: string) {
  return p.replace(/[^\dA-Za-z]/g, "").replace(/^1(?=\d{10}$)/, "");
}

function shortWhen(when: string) {
  // "2026-11-18 12:21:42" → "18 Nov 12:21", or just the time for today
  if (!when) return SMS_UNKNOWN_TIME;
  const m = when.match(/^(\d{4})-(\d{2})-(\d{2}) (\d{2}:\d{2})/);
  if (!m) return when;
  const d = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]));
  const today = new Date();
  const sameDay = d.toDateString() === today.toDateString();
  return sameDay ? m[4] : `${d.getDate()} ${d.toLocaleDateString([], { month: "short" })} ${m[4]}`;
}

export function SmsView({ header }: { header: HeaderFn }) {
  const qc = useQueryClient();
  const push = useToastStore((s) => s.push);
  const sentSms = useDiagSession((s) => s.sentSms);
  const addSent = useDiagSession((s) => s.addSent);

  const [busy, setBusy] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [smsPhone, setSmsPhone] = useState("");
  const [smsBody, setSmsBody] = useState("");
  const [confirm, setConfirm] = useState<{ indices: number[]; title: string; body: string } | null>(null);

  const smsInboxQuery = useQuery({
    queryKey: ["sms-inbox"],
    queryFn: () => apiFetch<{ messages?: SmsMessage[] }>("/api/v1/sms"),
  });
  const smsMessages = smsInboxQuery.data?.messages ?? [];

  const threads = useMemo<Thread[]>(() => {
    const map = new Map<string, Thread>();
    for (const m of smsMessages) {
      const key = normPhone(m.sender) || m.sender;
      const t = map.get(key) ?? { key, sender: m.sender, messages: [], last: "" };
      const when = parseSmsTimestamp(m.timestamp);
      // undated messages sort before dated ones and never win "last"
      const sortKey = when === SMS_UNKNOWN_TIME ? "" : when;
      t.messages.push({ ...m, indices: Array.isArray(m.indices) ? m.indices : [], when, sortKey });
      if (sortKey > t.last) t.last = sortKey;
      map.set(key, t);
    }
    const out = [...map.values()];
    const first = (m: { indices: number[] }) => m.indices[0] ?? 0;
    for (const t of out) t.messages.sort((a, b) => (a.sortKey < b.sortKey ? -1 : a.sortKey > b.sortKey ? 1 : first(a) - first(b)));
    return out.sort((a, b) => (a.last < b.last ? 1 : -1));
  }, [smsMessages]);

  // On wide screens a thread is always open; on phones `selected` toggles list ↔ conversation.
  const activeKey = selected ?? threads[0]?.key ?? NEW;
  const composingNew = activeKey === NEW;
  const active = threads.find((t) => t.key === activeKey) ?? null;
  const recipient = composingNew ? smsPhone : active?.sender ?? "";
  const sentHere = sentSms.filter((s) => !composingNew && active && normPhone(s.phone) === active.key);

  const smsIsUnicode = /[^\u0000-\u007f]/.test(smsBody);
  const smsSegmentSize = smsIsUnicode ? 70 : 160;
  const smsSegments = smsBody.length === 0 ? 0 : Math.ceil(smsBody.length / smsSegmentSize);

  async function sendSms(e?: React.FormEvent) {
    e?.preventDefault();
    const phone = recipient;
    if (!phone.trim() || !smsBody.trim()) return;
    setBusy("sms-send");
    try {
      await apiFetch("/api/v1/sms", {
        method: "POST",
        body: JSON.stringify({ phone: phone.trim(), message: smsBody }),
      });
      addSent({ phone: phone.trim(), message: smsBody, ts: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false }) });
      setSmsBody("");
      await qc.invalidateQueries({ queryKey: ["sms-inbox"] });
      push("SMS sent", "success", `To ${phone.trim()}`);
      if (composingNew) {
        const k = normPhone(phone);
        if (threads.some((t) => t.key === k)) setSelected(k);
      }
    } catch (err) {
      push("SMS not sent", "error", errMsg(err, "SMS send error"));
    } finally {
      setBusy(null);
    }
  }

  async function deleteSms(raw: number[]) {
    // only real storage slots; never send null/NaN indices
    const indices = raw.filter((i) => Number.isInteger(i) && i >= 0);
    if (indices.length === 0) return;
    setBusy("sms-del");
    try {
      await apiFetch("/api/v1/sms", {
        method: "DELETE",
        body: JSON.stringify({ indices }),
      });
      await qc.invalidateQueries({ queryKey: ["sms-inbox"] });
      push(indices.length > 1 ? "Messages deleted" : "Message deleted", "success");
    } catch (err) {
      push("Delete failed", "error", errMsg(err, "Delete failed"));
    } finally {
      setBusy(null);
      setConfirm(null);
    }
  }

  function startNew() {
    setSelected(NEW);
    setSmsBody("");
  }

  const inboxFailed = smsInboxQuery.isError && !smsInboxQuery.data;

  return (
    <>
      {header(
        <>
          <Button variant="secondary" size="sm" className="max-lg:!flex-none" onClick={() => smsInboxQuery.refetch()} loading={smsInboxQuery.isFetching}>
            Refresh
          </Button>
          <Button variant="primary" size="sm" className="max-lg:!flex-none" onClick={startNew}>
            New message
          </Button>
        </>
      )}

      <Card className="!pb-0">
        <div className="grid grid-cols-1 lg:h-[620px] lg:grid-cols-[320px_minmax(0,1fr)]">
          {/* ── Conversations ── */}
          <aside className={cn("min-h-0 flex-col lg:border-r lg:border-rule lg:pr-6", selected ? "hidden lg:flex" : "flex")} aria-label="Conversations">
            <div className="qm-sec-h">
              <h2 className="qm-eyebrow">Conversations</h2>
              <span className="text-xs text-muted">
                <span className="qm-fig">{smsMessages.length}</span> on the SIM
              </span>
              {smsMessages.length > 0 && (
                <span className="qm-meta">
                  <Button
                    variant="ghost" destructive
                    size="sm"
                    onClick={() =>
                      setConfirm({
                        indices: smsMessages.flatMap((m) => m.indices ?? []),
                        title: "Delete every message?",
                        body: `This deletes all ${smsMessages.length} messages stored on the SIM and the modem.`,
                      })
                    }
                    disabled={busy === "sms-del"}
                  >
                    Delete all…
                  </Button>
                </span>
              )}
            </div>
            <div className="min-h-0 flex-1 overflow-y-auto border-t border-rule">
              {smsInboxQuery.isLoading && (
                <div className="space-y-2 py-3" aria-busy="true">
                  {[0, 1, 2].map((i) => (
                    <Skeleton key={i} className="h-12" />
                  ))}
                </div>
              )}
              {inboxFailed && <LoadError className="mt-3" title="Could not load the messages" error={smsInboxQuery.error} onRetry={() => void smsInboxQuery.refetch()} />}
              {!smsInboxQuery.isLoading && !inboxFailed && threads.length === 0 && (
                <EmptyState
                  title="No messages"
                  hint="Texts sent to this SIM appear here. Carriers often send plan and usage notices this way."
                  action={
                    <Button variant="secondary" size="sm" className="lg:hidden" onClick={startNew}>
                      Write a message
                    </Button>
                  }
                />
              )}
              <ul>
                {threads.map((t) => {
                  const lastMsg = t.messages[t.messages.length - 1];
                  const on = t.key === activeKey;
                  return (
                    <li key={t.key} className="border-b border-rule">
                      <button
                        type="button"
                        onClick={() => setSelected(t.key)}
                        aria-current={on ? "true" : undefined}
                        className={cn("relative block w-full px-3 py-2.5 text-left hover:bg-fill", on && "lg:bg-fill")}
                      >
                        {on && <span className="absolute inset-y-0 left-0 w-0.5 bg-accent max-lg:hidden" aria-hidden />}
                        <span className="flex items-baseline justify-between gap-3">
                          <span className="truncate font-[550] text-ink">{t.sender}</span>
                          <span className="qm-fig shrink-0 text-xs text-muted">{shortWhen(t.last)}</span>
                        </span>
                        <span className="mt-0.5 flex items-baseline gap-3">
                          <span className="truncate text-xs text-muted">{lastMsg?.text}</span>
                          {t.messages.length > 1 && <span className="qm-fig ml-auto shrink-0 text-xs text-muted">{t.messages.length}</span>}
                        </span>
                      </button>
                    </li>
                  );
                })}
              </ul>
            </div>
          </aside>

          {/* ── One conversation ── */}
          <section className={cn("min-h-0 flex-col lg:pl-6", selected ? "flex" : "hidden lg:flex")} aria-label={composingNew ? "New message" : active ? `Conversation with ${active.sender}` : "Conversation"}>
            <div className="qm-sec-h">
              <Button variant="ghost" size="sm" className="-ml-2 lg:hidden" onClick={() => setSelected(null)}>
                <ChevronLeft className="h-4 w-4" aria-hidden />
                All
              </Button>
              {composingNew ? (
                <h2 className="qm-eyebrow">New message</h2>
              ) : active ? (
                <>
                  <h2 className="min-w-0 truncate font-[550] text-ink">{active.sender}</h2>
                  <CopyButton value={active.sender} />
                  <span className="text-xs text-muted max-sm:hidden">
                    <span className="qm-fig">{active.messages.length}</span> received
                    {sentHere.length ? (
                      <>
                        , <span className="qm-fig">{sentHere.length}</span> sent
                      </>
                    ) : null}
                  </span>
                  <span className="qm-meta">
                    <Button
                      variant="ghost" destructive
                      size="sm"
                      onClick={() =>
                        setConfirm({
                          indices: active.messages.flatMap((m) => m.indices),
                          title: `Delete the conversation with ${active.sender}?`,
                          body: `This deletes ${active.messages.length} message${active.messages.length === 1 ? "" : "s"} from the SIM and the modem.`,
                        })
                      }
                    >
                      Delete…
                    </Button>
                  </span>
                </>
              ) : (
                <h2 className="qm-eyebrow">Conversation</h2>
              )}
            </div>

            <div className="min-h-[240px] flex-1 overflow-y-auto border-t border-rule max-lg:max-h-[56vh]">
              {composingNew && (
                <div className="py-4">
                  <label htmlFor="sms-to" className="block text-xs font-[550] text-ink-2">
                    To
                  </label>
                  <Input
                    id="sms-to"
                    value={smsPhone}
                    onChange={(e) => setSmsPhone(e.target.value)}
                    placeholder="+15551234567"
                    inputMode="tel"
                    className="mt-1.5 max-w-[280px] font-mono"
                    autoFocus={selected === NEW}
                  />
                  <p className="mt-2 text-xs text-muted">Include the country code. Replies appear under Conversations.</p>
                </div>
              )}
              {active?.messages.map((m) => (
                <article key={m.indices.join(",") || m.rawPdu || m.when} className="flex items-start gap-3 border-b border-rule py-3">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-baseline gap-x-3 text-xs text-muted">
                      <span className="font-[550] text-ink-2">Received</span>
                      <time className="qm-fig">{m.when}</time>
                      {m.totalParts > 1 && m.receivedParts < m.totalParts ? (
                        <span>
                          {m.receivedParts} of {m.totalParts} parts arrived
                        </span>
                      ) : null}
                    </div>
                    <p className="mt-1 max-w-prose whitespace-pre-wrap break-words text-ink">{m.text}</p>
                  </div>
                  <button
                    type="button"
                    onClick={() =>
                      setConfirm({
                        indices: m.indices,
                        title: "Delete this message?",
                        body: `This deletes this message from ${active.sender} from the SIM and the modem.`,
                      })
                    }
                    disabled={busy === "sms-del"}
                    aria-label="Delete message"
                    title="Delete message"
                    className="qm-hit grid h-7 w-7 shrink-0 place-items-center rounded-[6px] text-muted hover:bg-fill hover:text-ink"
                  >
                    <Trash2 className="h-3.5 w-3.5" aria-hidden />
                  </button>
                </article>
              ))}
              {sentHere.map((s) => (
                <article key={s.id} className="border-b border-l-2 border-b-rule border-l-accent py-3 pl-3">
                  <div className="flex flex-wrap items-baseline gap-x-3 text-xs text-muted">
                    <span className="font-[550] text-ink-2">Sent</span>
                    <time className="qm-fig">{s.ts}</time>
                    <span>Shown until you close this page</span>
                  </div>
                  <p className="mt-1 max-w-prose whitespace-pre-wrap break-words text-ink">{s.message}</p>
                </article>
              ))}
              {!composingNew && !active && !smsInboxQuery.isLoading && <EmptyState title="No conversation open" hint="Pick one from the list, or start a new message." />}
            </div>

            {/* Compose */}
            <form onSubmit={sendSms} className="border-t border-rule-strong py-3">
              <div className="flex items-end gap-2">
                <Textarea
                  rows={2}
                  value={smsBody}
                  onChange={(e) => setSmsBody(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
                      e.preventDefault();
                      void sendSms();
                    }
                  }}
                  placeholder={recipient ? `Message to ${recipient}` : "Write a message"}
                  aria-label="Message"
                  className="max-h-40 min-h-[44px] flex-1"
                  required
                />
                <Button type="submit" variant="primary" disabled={!recipient.trim() || !smsBody.trim()} loading={busy === "sms-send"}>
                  Send
                </Button>
              </div>
              <div className="mt-1.5 flex flex-wrap justify-between gap-2 text-xs text-muted">
                <span>
                  <span className="qm-fig">{smsBody.length}</span> characters, sent as <span className="qm-fig">{smsSegments}</span> {smsSegments === 1 ? "text" : "texts"}
                  {smsIsUnicode ? ". Emoji and accents shorten each text to 70 characters." : ""}
                </span>
                <span className="max-lg:hidden">Ctrl + Enter sends</span>
              </div>
            </form>
          </section>
        </div>
      </Card>

      <Modal open={confirm != null} onClose={() => setConfirm(null)} title={confirm?.title ?? ""}>
        <p>{confirm?.body} It cannot be undone.</p>
        <div className="mt-5 flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">
          <Button variant="secondary" onClick={() => setConfirm(null)}>
            Keep
          </Button>
          <Button variant="danger" onClick={() => confirm && deleteSms(confirm.indices)} loading={busy === "sms-del"}>
            Delete
          </Button>
        </div>
      </Modal>
    </>
  );
}
