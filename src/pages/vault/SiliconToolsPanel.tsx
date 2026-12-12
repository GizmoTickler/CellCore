import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, PhoneCall, Send, Usb, XCircle } from "lucide-react";
import { QueryErrorBanner } from "@/components/ui";
import { MetricTile, StatusPill, StudioCard, type PillTone } from "@/components/shell/OrbitalPrimitives";
import {
  cancelUssd,
  getUsbGadgetStatus,
  getUssdStatus,
  sendUssd,
  setUsbGadgetMode,
} from "@/lib/api";
import { formatClock, NO_DATA } from "@/lib/format";
import { useToastStore } from "@/stores/toast-store";

const USB_MODES: ReadonlyArray<{ id: string; label: string; hint: string }> = [
  { id: "gsi.ecm", label: "ECM", hint: "CDC-ECM (Linux/macOS)" },
  { id: "gsi.mbim", label: "MBIM", hint: "USB3 MBIM (Windows/Linux)" },
  { id: "gsi.rndis", label: "RNDIS", hint: "RNDIS (Legacy Windows)" },
  { id: "ncm.0", label: "NCM", hint: "CDC-NCM (High-Rate USB)" },
];

function ussdTone(state: string | undefined): PillTone {
  if (state === "awaiting_reply") return "warn";
  if (state === "completed") return "good";
  if (state === "timed_out") return "bad";
  return "neutral";
}

export function SiliconToolsPanel() {
  const qc = useQueryClient();
  const push = useToastStore((st) => st.push);

  const [ussdCode, setUssdCode] = useState("");
  const [ussdBusy, setUssdBusy] = useState(false);

  const [selectedMode, setSelectedMode] = useState<string>("");
  const [usbBusy, setUsbBusy] = useState(false);

  const ussdQ = useQuery({
    queryKey: ["cellular-ussd"],
    queryFn: getUssdStatus,
    refetchInterval: (q) => (q.state.data?.awaitingReply ? 2_000 : 15_000),
  });

  const usbQ = useQuery({
    queryKey: ["system-usb-gadget"],
    queryFn: getUsbGadgetStatus,
    refetchInterval: 20_000,
  });

  const ussd = ussdQ.data;
  const usb = usbQ.data?.usbGadget ?? usbQ.data;

  useEffect(() => {
    if (usb?.activeMode && !selectedMode) {
      setSelectedMode(usb.activeMode);
    }
  }, [usb?.activeMode, selectedMode]);

  async function onUssdSubmit(ev: React.FormEvent) {
    ev.preventDefault();
    const code = ussdCode.trim();
    if (!code) return;
    setUssdBusy(true);
    try {
      const action = ussd?.awaitingReply ? "reply" : "send";
      const res = await sendUssd({ action, code });
      qc.setQueryData(["cellular-ussd"], res);
      setUssdCode("");
      push(action === "reply" ? "USSD reply sent" : "USSD code sent", "success");
    } catch (e) {
      push("USSD request failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setUssdBusy(false);
    }
  }

  async function onUssdCancel() {
    setUssdBusy(true);
    try {
      const res = await cancelUssd();
      qc.setQueryData(["cellular-ussd"], res);
      push("USSD session cancelled", "info");
    } catch (e) {
      push("USSD cancel failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setUssdBusy(false);
    }
  }

  async function onUsbApply() {
    if (!selectedMode || selectedMode === usb?.activeMode) return;
    setUsbBusy(true);
    try {
      const res = await setUsbGadgetMode({ mode: selectedMode });
      qc.setQueryData(["system-usb-gadget"], res);
      void qc.invalidateQueries({ queryKey: ["system-usb-gadget"] });
      void qc.invalidateQueries({ queryKey: ["sys-internals"] });
      push(`USB3 gadget switched to ${selectedMode}`, "success");
    } catch (e) {
      push("USB3 gadget switch failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setUsbBusy(false);
    }
  }

  const supportedSet = new Set(usb?.supportedModes ?? []);
  const targetMode = selectedMode || usb?.activeMode || "";
  const canApplyUsb =
    !usbBusy &&
    Boolean(usb?.present) &&
    Boolean(targetMode) &&
    targetMode !== usb?.activeMode &&
    supportedSet.has(targetMode);

  return (
    <>
      <StudioCard
        title="Interactive USSD (QMI_VOICE)"
        subtitle="Carrier balance, plan queries & interactive menus over native AF_QIPCRTR"
        badge={
          <div className="flex items-center gap-1.5">
            <StatusPill tone={ussdTone(ussd?.state)} dot mono>
              {(ussd?.state ?? "idle").replace("_", " ").toUpperCase()}
            </StatusPill>
            {ussd?.awaitingReply && ussd.expiresInSecs != null && (
              <StatusPill tone="warn" mono>
                <span className="tabular">{ussd.expiresInSecs}s</span>
              </StatusPill>
            )}
            {ussd && !ussd.serviceAvailable && (
              <StatusPill tone="neutral" mono>
                VOICE Offline
              </StatusPill>
            )}
          </div>
        }
      >
        <QueryErrorBanner
          title="USSD status unavailable"
          error={ussdQ.error}
          onRetry={() => void ussdQ.refetch()}
          className="mb-3"
        />

        <form onSubmit={(e) => void onUssdSubmit(e)} className="flex flex-wrap items-end gap-2">
          <div className="min-w-[180px] flex-1">
            <label htmlFor="ussd-code-input" className="mb-1 block text-[11px] font-medium text-muted">
              {ussd?.awaitingReply ? "Interactive Menu Reply" : "USSD Dial Code"}
            </label>
            <input
              id="ussd-code-input"
              type="text"
              value={ussdCode}
              onChange={(e) => setUssdCode(e.target.value)}
              placeholder={ussd?.awaitingReply ? "Reply (e.g. 1)" : "*#06# or #932#"}
              className="og-input font-mono text-xs"
            />
          </div>
          <button
            type="submit"
            disabled={ussdBusy || !ussdCode.trim()}
            className="og-btn og-btn-primary og-btn-sm"
          >
            <Send className="h-3.5 w-3.5" aria-hidden />
            {ussdBusy ? "Sending…" : ussd?.awaitingReply ? "Reply" : "Send"}
          </button>
          <button
            type="button"
            disabled={ussdBusy}
            onClick={() => void onUssdCancel()}
            className="og-btn og-btn-sm"
          >
            <XCircle className="h-3.5 w-3.5" aria-hidden />
            Cancel
          </button>
        </form>

        {ussd?.lastResponse && (
          <div className="mt-3 rounded-xl border border-rule bg-raised/70 p-3 text-xs">
            <div className="mb-1 flex items-center justify-between text-[11px] text-muted">
              <span className="inline-flex items-center gap-1.5 font-semibold text-ink-2">
                <PhoneCall className="h-3.5 w-3.5 text-accent" aria-hidden />
                Last Carrier Response
              </span>
              {ussd.notificationType && <span className="font-mono">{ussd.notificationType}</span>}
            </div>
            <pre className="whitespace-pre-wrap break-words font-mono text-xs text-ink">{ussd.lastResponse}</pre>
          </div>
        )}

        {ussd && ussd.history.length > 0 && (
          <div className="mt-3 max-h-40 space-y-1 overflow-y-auto rounded-xl border border-rule bg-fill/35 p-2 text-xs">
            {[...ussd.history].reverse().slice(0, 8).map((entry, idx) => (
              <div
                key={`${entry.timestamp}-${idx}`}
                className="flex items-start justify-between gap-2 rounded-lg bg-raised/50 px-2 py-1"
              >
                <div className="flex min-w-0 items-start gap-1.5">
                  <span className="mt-0.5 shrink-0 font-mono text-[10px] uppercase text-muted">
                    {entry.direction === "outbound" ? "OUT" : entry.direction === "inbound" ? "IN" : "SYS"}
                  </span>
                  <span className="break-words font-mono text-[11px] text-ink">{entry.text}</span>
                </div>
                <span className="tabular shrink-0 font-mono text-[10px] text-muted">
                  {formatClock(entry.timestamp, true)}
                </span>
              </div>
            ))}
          </div>
        )}
      </StudioCard>

      <StudioCard
        title="USB3 ConfigFS Gadget Personality"
        subtitle="Atomic network function slot switch with automatic UDC rollback · recovery slots preserved"
        badge={
          <div className="flex items-center gap-1.5">
            <StatusPill tone={usb?.present ? "accent" : "neutral"} dot mono>
              {usb?.activeMode || NO_DATA}
            </StatusPill>
            <StatusPill tone={usb?.adbEnabled ? "good" : "warn"} mono>
              {usb?.adbEnabled ? "ADB Preserved" : "ADB Off"}
            </StatusPill>
          </div>
        }
        action={
          <button
            type="button"
            disabled={!canApplyUsb}
            onClick={() => void onUsbApply()}
            className="og-btn og-btn-primary og-btn-sm"
          >
            <Check className="h-3.5 w-3.5" aria-hidden />
            {usbBusy ? "Switching…" : "Apply Mode"}
          </button>
        }
      >
        <QueryErrorBanner
          title="USB3 gadget status unavailable"
          error={usbQ.error}
          onRetry={() => void usbQ.refetch()}
          className="mb-3"
        />

        <div className="mb-3 grid grid-cols-2 gap-2.5 sm:grid-cols-3">
          <MetricTile label="Active Mode" value={usb?.activeMode || NO_DATA} mono />
          <MetricTile label="UDC Controller" value={usb?.udc || NO_DATA} mono />
          <MetricTile label="Saved Boot Mode" value={usb?.configuredMode || usb?.activeMode || NO_DATA} mono />
        </div>

        <div role="group" aria-label="USB3 gadget network mode" className="grid grid-cols-2 gap-2 sm:grid-cols-4">
          {USB_MODES.map((m) => {
            const supported = supportedSet.has(m.id);
            const active = targetMode === m.id;
            return (
              <button
                key={m.id}
                type="button"
                disabled={!supported || usbBusy || !usb?.present}
                aria-pressed={active}
                onClick={() => setSelectedMode(m.id)}
                className={`rounded-xl border px-3 py-2 text-left transition ${
                  active
                    ? "border-accent bg-accent-soft text-accent-ink"
                    : "border-rule bg-raised/60 text-ink hover:border-rule-strong"
                } disabled:cursor-not-allowed disabled:opacity-45`}
              >
                <div className="flex items-center justify-between gap-1">
                  <span className="font-mono text-xs font-semibold">{m.id}</span>
                  <span className="text-[10px] font-semibold uppercase text-muted">{m.label}</span>
                </div>
                <div className="mt-0.5 truncate text-[11px] text-muted">{m.hint}</div>
              </button>
            );
          })}
        </div>

        <div className="mt-3 flex flex-wrap items-center gap-1.5 rounded-xl border border-rule bg-fill/40 px-3 py-2 text-xs">
          <span className="inline-flex items-center gap-1.5 font-semibold text-ink-2">
            <Usb className="h-3.5 w-3.5 text-accent" aria-hidden />
            Preserved Slots
          </span>
          {(usb?.preservedSlots?.length ?? 0) > 0 ? (
            usb!.preservedSlots.map((slot) => (
              <span
                key={slot}
                className="rounded-full border border-rule bg-raised px-2 py-0.5 font-mono text-[11px] text-ink"
              >
                {slot}
              </span>
            ))
          ) : (
            <span className="text-muted">None reported</span>
          )}
        </div>
      </StudioCard>
    </>
  );
}
