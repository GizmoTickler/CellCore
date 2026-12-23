import { useState, type ChangeEvent, type FormEvent } from "react";
import { useQuery } from "@tanstack/react-query";
import { Check, Download, Info, Pencil, Power, QrCode, RefreshCw, Send, Trash2, X } from "lucide-react";
import {
  deleteEsimProfile, disableEsimProfile, downloadEsimProfile, enableEsimProfile, getEsimStatus,
  sendEsimNotifications, setEsimNickname, type EsimProfile, type EsimSlot,
} from "@/lib/api/esim";
import { applyCellularMode } from "@/lib/api/modem";
import { CopyButton, QueryErrorBanner } from "@/components/ui";
import { MetricTile, StatusPill, StudioCard } from "@/components/shell/OrbitalPrimitives";
import { NO_DATA } from "@/lib/format";
import { canReadQrImage, readQrImage } from "@/lib/qr-image";
import { ConfirmStrip } from "./form";
import { SimSwitchStrip } from "./SimSwitchStrip";
import { useAction } from "./use-form";

const nameOf = (p: EsimProfile) => p.profileNickname || p.profileName || p.serviceProviderName || "eSIM profile";

const holds = (s: EsimSlot) => (s.euicc ? "eSIM card" : s.card === "present" ? "SIM" : s.card === "absent" ? "empty" : "not known");

export function EsimPanel() {
  const { busy, run } = useAction("eSIM operation failed");
  /** Null lets the gateway pick: the eSIM card, wherever it is. */
  const [asked, setAsked] = useState<number | null>(null);
  const [switchTo, setSwitchTo] = useState<number | null>(null);
  const q = useQuery({ queryKey: ["esim-status", asked], queryFn: () => getEsimStatus(asked ?? undefined), retry: false });
  const data = q.data;
  const ready = Boolean(data?.euiccPresent);
  const slot = data?.slot ?? asked ?? 1;
  const slots = data?.slots ?? [];
  const profiles = data?.profiles ?? [];
  const waiting = data?.pendingNotifications ?? 0;
  const shown = slots.find((s) => s.slot === slot);
  const others = profiles.filter((p) => p.profileState === "enabled").map(nameOf);

  const switchSim = (to: number) =>
    run("sim", () => applyCellularMode({ simSlot: to }), `Switched to SIM ${to}`, ["esim-status", "cellular-mode"], () => setSwitchTo(null));

  const sendNotices = () =>
    run(
      "notices",
      () => sendEsimNotifications(slot),
      (r) =>
        r.pending > 0
          ? { title: `${r.pending} carrier notice${r.pending === 1 ? "" : "s"} still waiting`, detail: r.errors[0], tone: "error" }
          : { title: "Carrier notices sent" },
      ["esim-status"]
    );

  return (
    <div className="space-y-4">
      <QueryErrorBanner title="eSIM status unavailable" error={q.error} onRetry={() => void q.refetch()} />

      <StudioCard
        title="eSIM card"
        subtitle="A removable card that holds several plans, managed from here"
        badge={
          <StatusPill tone={ready ? "good" : "neutral"} dot>
            {q.isPending ? "Looking" : ready ? "Ready" : "None in use"}
          </StatusPill>
        }
        action={
          <button type="button" disabled={q.isFetching || busy != null} onClick={() => void q.refetch()} className="og-btn og-btn-sm">
            <RefreshCw className={`h-3.5 w-3.5 ${q.isFetching ? "animate-spin" : ""}`} aria-hidden />
            Refresh
          </button>
        }
      >
        {slots.length > 1 && (
          <div className="mb-3 flex flex-wrap gap-1.5" role="group" aria-label="SIM slot">
            {slots.map((s) => (
              <button
                key={s.slot}
                type="button"
                aria-pressed={slot === s.slot}
                onClick={() => { setAsked(s.slot); setSwitchTo(null); }}
                className={`og-btn og-btn-sm ${slot === s.slot ? "og-btn-primary" : ""}`}
              >
                Slot {s.slot}: {holds(s)}{s.active ? ", in use" : ""}
              </button>
            ))}
          </div>
        )}
        {data?.eid && (
          <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rule bg-fill/40 px-3 py-2 text-xs">
            <span className="text-muted">Card ID (EID)</span>
            <span className="flex min-w-0 items-center gap-1.5">
              <span className="tabular min-w-0 break-all font-mono text-ink">{data.eid}</span>
              <CopyButton value={data.eid} />
            </span>
          </div>
        )}
        <div className="grid grid-cols-2 gap-2.5">
          <MetricTile label="Profiles" value={ready ? String(profiles.length) : NO_DATA} hint={data?.svn ? `SGP.22 version ${data.svn}` : undefined} tone={ready ? "accent" : "neutral"} />
          <MetricTile
            label="Carrier notices waiting"
            value={data?.pendingNotifications != null ? String(waiting) : NO_DATA}
            hint={waiting > 0 ? "The carrier has not been told of a change" : undefined}
            tone={waiting > 0 ? "warn" : "neutral"}
          />
        </div>
        {waiting > 0 && (
          <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs text-ink-2">
            <span className="min-w-0 flex-1 basis-56">Some carriers block a new download until they get these. They are sent by themselves for about 45 minutes after a switch.</span>
            <button type="button" disabled={busy != null} onClick={() => void sendNotices()} className="og-btn og-btn-sm">
              <Send className="h-3.5 w-3.5" aria-hidden />
              {busy === "notices" ? "Sending…" : "Send now"}
            </button>
          </div>
        )}

        {data?.reason && (
          <div role="status" className="mt-3 flex flex-wrap items-center gap-2.5 rounded-xl border border-rule bg-fill/60 p-3 text-xs text-ink-2">
            <Info className="h-4 w-4 shrink-0 text-accent" aria-hidden />
            <p className="min-w-0 flex-1 basis-56">{data.reason}.</p>
            {shown && !shown.active && switchTo == null && (
              <button type="button" disabled={busy != null} onClick={() => setSwitchTo(slot)} className="og-btn og-btn-sm">
                Use slot {slot}
              </button>
            )}
          </div>
        )}
        {switchTo != null && (
          <div className="mt-3">
            <SimSwitchStrip slot={switchTo} busy={busy != null} onConfirm={() => void switchSim(switchTo)} onCancel={() => setSwitchTo(null)} />
          </div>
        )}
      </StudioCard>

      <DownloadCard ready={ready} slot={slot} busy={busy} run={run} />

      <StudioCard title={`Profiles on the card (${profiles.length})`} subtitle="One profile can be on at a time">
        {profiles.length === 0 ? (
          <div className="rounded-xl border border-rule bg-fill/40 px-3 py-5 text-center text-xs text-muted">
            {!ready ? "No eSIM card in use." : data?.reason ? "The profiles could not be read." : "No profiles on this card yet."}
          </div>
        ) : (
          <div className="space-y-2.5 text-xs">
            {profiles.map((p) => (
              <ProfileRow key={p.iccid} profile={p} slot={slot} replaces={p.profileState === "enabled" ? undefined : others[0]} busy={busy} run={run} />
            ))}
          </div>
        )}
      </StudioCard>
    </div>
  );
}

type Run = ReturnType<typeof useAction>["run"];

function DownloadCard({ ready, slot, busy, run }: { ready: boolean; slot: number; busy: string | null; run: Run }) {
  const [code, setCode] = useState("");
  const [pin, setPin] = useState("");
  const off = !ready || busy != null;

  const install = (ev: FormEvent) => {
    ev.preventDefault();
    if (off || !code.trim()) return;
    void run(
      "download",
      () => downloadEsimProfile({ activationCode: code.trim(), ...(pin.trim() ? { confirmationCode: pin.trim() } : {}), slot }),
      (r) => ({ title: `${r.profileName || "Profile"} downloaded`, detail: "It is off until you turn it on below." }),
      ["esim-status"],
      () => { setCode(""); setPin(""); }
    );
  };
  const pickQr = (ev: ChangeEvent<HTMLInputElement>) => {
    const file = ev.target.files?.[0];
    ev.target.value = "";
    if (file) void run("qr", () => readQrImage(file), "Code read from the picture", [], setCode);
  };

  return (
    <StudioCard title="Download a profile" subtitle="With the activation code from your carrier">
      <form onSubmit={install} className="space-y-3 text-xs">
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
          <div className="space-y-1 sm:col-span-2">
            <label htmlFor="esim-activation-code" className="block text-muted">Activation code</label>
            <input
              id="esim-activation-code"
              value={code}
              onChange={(e) => setCode(e.target.value)}
              placeholder="LPA:1$smdp.carrier.example$MATCHING-ID"
              disabled={off}
              className="og-input font-mono"
            />
          </div>
          <div className="space-y-1">
            <label htmlFor="esim-confirmation-code" className="block text-muted">Confirmation code</label>
            <input
              id="esim-confirmation-code"
              value={pin}
              onChange={(e) => setPin(e.target.value)}
              placeholder="Only if the carrier gave one"
              disabled={off}
              className="og-input font-mono"
            />
          </div>
        </div>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="min-w-0 flex-1 basis-56 text-[11px] text-muted">
            {ready ? "A QR code from the carrier contains this text, starting with LPA:1$. Downloading does not change the link." : "Needs an eSIM card in use."}
          </span>
          <span className="flex gap-1.5">
            {canReadQrImage() && (
              <label className={`og-btn og-btn-sm ${off ? "pointer-events-none opacity-50" : "cursor-pointer"}`}>
                <QrCode className="h-3.5 w-3.5" aria-hidden />
                Read a QR picture
                <input type="file" accept="image/*" disabled={off} onChange={pickQr} className="sr-only" />
              </label>
            )}
            <button type="submit" disabled={off || !code.trim()} className="og-btn og-btn-primary og-btn-sm">
              <Download className="h-3.5 w-3.5" aria-hidden />
              {busy === "download" ? "Downloading…" : "Download"}
            </button>
          </span>
        </div>
      </form>
    </StudioCard>
  );
}

function ProfileRow({ profile: p, slot, replaces, busy, run }: { profile: EsimProfile; slot: number; replaces?: string; busy: string | null; run: Run }) {
  const [ask, setAsk] = useState<"toggle" | "delete" | null>(null);
  const [nick, setNick] = useState<string | null>(null);
  const on = p.profileState === "enabled";
  const title = nameOf(p);
  const meta = [p.serviceProviderName, p.profileName, p.profileClass].filter(Boolean).join(" · ");
  const body = { iccid: p.iccid, slot, refresh: true };

  const toggle = () =>
    run(
      `toggle-${p.iccid}`,
      () => (on ? disableEsimProfile(body) : enableEsimProfile(body)),
      () => ({ title: `${title} is ${on ? "off" : "on"}`, detail: "The SIM restarts now. The carrier is told once the link is back." }),
      ["esim-status"],
      () => setAsk(null)
    );

  return (
    <div className="space-y-2.5 rounded-xl border border-rule bg-raised/60 p-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0 flex-1 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-semibold text-ink">{title}</span>
            <StatusPill tone={on ? "good" : "neutral"} dot>{on ? "On" : "Off"}</StatusPill>
          </div>
          {meta && <div className="truncate text-[11px] text-muted">{meta}</div>}
          <div className="tabular font-mono text-[11px] text-ink-2">ICCID {p.iccid}</div>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <button type="button" disabled={busy != null} onClick={() => { setAsk(null); setNick(p.profileNickname ?? p.profileName ?? ""); }} className="og-btn og-btn-ghost og-btn-sm" aria-label={`Rename ${title}`}>
            <Pencil className="h-3.5 w-3.5" aria-hidden />Rename
          </button>
          <button type="button" disabled={busy != null} onClick={() => setAsk("toggle")} className={`og-btn og-btn-sm ${on ? "" : "og-btn-primary"}`} aria-label={`Turn ${on ? "off" : "on"} ${title}`}>
            <Power className="h-3.5 w-3.5" aria-hidden />
            {busy === `toggle-${p.iccid}` ? "Switching…" : on ? "Turn off" : "Turn on"}
          </button>
          <button
            type="button"
            disabled={busy != null || on}
            title={on ? "Turn the profile off first" : "Delete profile"}
            onClick={() => setAsk("delete")}
            className="og-btn og-btn-ghost og-btn-sm text-bad-ink"
            aria-label={`Delete ${title}`}
          >
            <Trash2 className="h-3.5 w-3.5" aria-hidden />
          </button>
        </div>
      </div>

      {nick != null && (
        <form
          className="flex flex-wrap items-center gap-1.5"
          onSubmit={(e) => {
            e.preventDefault();
            void run(`nick-${p.iccid}`, () => setEsimNickname({ iccid: p.iccid, nickname: nick.trim(), slot }), "Name saved", ["esim-status"], () => setNick(null));
          }}
        >
          <label htmlFor={`nick-${p.iccid}`} className="sr-only">Name for {p.iccid}</label>
          <input id={`nick-${p.iccid}`} value={nick} onChange={(e) => setNick(e.target.value)} placeholder="Name, up to 64 characters" maxLength={64} className="og-input max-w-xs" />
          <button type="submit" disabled={busy != null} className="og-btn og-btn-primary og-btn-sm">
            <Check className="h-3.5 w-3.5" aria-hidden />Save
          </button>
          <button type="button" onClick={() => setNick(null)} className="og-btn og-btn-ghost og-btn-sm" aria-label="Cancel renaming">
            <X className="h-3.5 w-3.5" aria-hidden />
          </button>
        </form>
      )}

      {ask === "toggle" && (
        <ConfirmStrip
          text={
            on
              ? "The cellular link ends and stays down until a profile is turned on. Make sure you reach this gateway another way."
              : `The link drops and comes back with this plan${replaces ? `, in place of ${replaces}` : ""}. It stays down if the plan does not work here; turn the old one on again then.`
          }
          confirmLabel={on ? "Turn off" : "Turn on"}
          busy={busy != null}
          onConfirm={() => void toggle()}
          onCancel={() => setAsk(null)}
        />
      )}
      {ask === "delete" && (
        <ConfirmStrip
          text="The profile is removed from the card for good. Most activation codes work only once, so you may need a new one from the carrier."
          confirmLabel="Delete profile"
          busy={busy != null}
          onConfirm={() => void run(`del-${p.iccid}`, () => deleteEsimProfile(p.iccid, slot), "Profile deleted", ["esim-status"], () => setAsk(null))}
          onCancel={() => setAsk(null)}
        />
      )}
    </div>
  );
}
