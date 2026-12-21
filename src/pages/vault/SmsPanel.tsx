import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Trash2 } from "lucide-react";
import { deleteSmsMessage, getSmsInbox, sendSmsMessage } from "@/lib/api";
import { NO_DATA } from "@/lib/format";
import { CopyButton, EmptyState, Textarea } from "@/components/ui";
import { StatusPill } from "@/components/shell/OrbitalPrimitives";
import type { SmsMessage } from "@/types/system";
import { ConfirmButton, TextField, useAction } from "./form";

const STORE: Record<string, string> = { uim: "On the SIM", nv: "On the modem" };
const TRANSPORT: Record<string, string> = { qmi_wms: "modem messaging service", at_fallback: "AT commands" };

/** The daemon answers `success` even when nothing was removed; `deleted` lists the slots that went. */
async function remove(m: SmsMessage) {
  const res = await deleteSmsMessage({ indices: m.indices, ...(m.storage ? { storage: m.storage } : {}) });
  const gone = Array.isArray(res.deleted) ? res.deleted.length : 0;
  if (gone === 0) throw new Error("The modem did not delete the message.");
  if (gone < m.indices.length) throw new Error(`Only ${gone} of ${m.indices.length} parts were deleted. Try again for the rest.`);
}

export function SmsPanel() {
  const q = useQuery({ queryKey: ["sms-inbox"], queryFn: () => getSmsInbox<{ messages: SmsMessage[]; transport: string }>() });
  const { act, busy } = useAction();
  const [to, setTo] = useState("");
  const [text, setText] = useState("");
  const messages = q.data?.messages ?? [];

  return (
    <div className="space-y-4">
      <form
        className="space-y-3 rounded-xl border border-rule p-3"
        onSubmit={(e) => {
          e.preventDefault();
          void act("send", () => sendSmsMessage({ phone: to.trim(), message: text.trim() }), { ok: "Message sent", fail: "Message was not sent", keys: [["sms-inbox"]], done: () => setText("") });
        }}
      >
        <div className="font-semibold text-ink">New message</div>
        <TextField label="Phone number" type="tel" value={to} onChange={setTo} placeholder="+15555550123" />
        <label className="block space-y-1">
          <span className="text-muted">Message</span>
          <Textarea rows={2} value={text} onChange={(e) => setText(e.target.value)} />
        </label>
        <div className="flex justify-end">
          <button type="submit" disabled={busy != null || !to.trim() || !text.trim()} className="og-btn og-btn-primary og-btn-sm">{busy === "send" ? "Sending…" : "Send"}</button>
        </div>
      </form>

      {q.data && messages.length === 0 && <EmptyState title="No messages" hint="Messages stored on the SIM or the modem appear here." />}
      <ul className="space-y-2">
        {messages.map((m) => {
          const id = `${m.storage ?? ""}-${m.indices.join("-")}`;
          return (
            <li key={id} className="space-y-1.5 rounded-xl border border-rule p-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="min-w-0 break-all font-mono font-semibold text-ink">{m.sender || NO_DATA}</span>
                <span className="flex items-center gap-1">
                  <CopyButton value={m.text} label="Text" />
                  <ConfirmButton
                    ariaLabel={`Delete the message from ${m.sender || "unknown"}`}
                    confirmLabel="Delete"
                    disabled={busy != null}
                    onConfirm={() => void act(`del-${id}`, () => remove(m), { ok: "Message deleted", fail: "Message was not deleted" }).then(() => q.refetch())}
                  >
                    <Trash2 className="h-3.5 w-3.5" aria-hidden />
                  </ConfirmButton>
                </span>
              </div>
              <p className="whitespace-pre-wrap break-words text-ink-2">{m.text}</p>
              <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] text-muted">
                <span className="tabular">{m.timestamp || NO_DATA}</span>
                <span>{m.storage ? (STORE[m.storage.toLowerCase()] ?? m.storage) : NO_DATA}</span>
                {m.totalParts > 1 && (
                  <StatusPill tone={m.receivedParts < m.totalParts ? "warn" : "neutral"}>
                    {m.receivedParts < m.totalParts ? `Incomplete, ${m.receivedParts} of ${m.totalParts} parts` : `${m.totalParts} parts`}
                  </StatusPill>
                )}
              </div>
            </li>
          );
        })}
      </ul>
      {q.data?.transport && <p className="text-[11px] text-muted">Read through {TRANSPORT[q.data.transport] ?? q.data.transport}.</p>}
    </div>
  );
}
