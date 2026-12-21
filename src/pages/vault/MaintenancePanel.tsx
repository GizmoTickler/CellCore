import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { completeSetup, getMaintenance, getSafeMode, getSystemInternals, getSystemSettings, rebootSystem, resetSetup, runReconcile, saveMaintenance, saveSystemSettings, setUsbGadget } from "@/lib/api";
import { formatDateTime, NO_DATA } from "@/lib/format";
import { Callout, QueryErrorBanner } from "@/components/ui";
import { StatusPill } from "@/components/shell/OrbitalPrimitives";
import { useReconnectStore } from "@/stores/reconnect-store";
import { useWsStore } from "@/stores/ws-store";
import type { DaemonSettings, ReconcileReport, SystemInternals } from "@/types/system";
import { slotName } from "./firmware-words";
import { Check, Disclosure, Info, PhraseConfirm, SelectField, TextField, num, rec, str, useAction, useDraft } from "./form";

const DAYS = ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"] as const;
const REBOOT_WAIT = { title: "Restarting the gateway", detail: "Waiting for it to come back. This takes about 75 seconds." };

export function MaintenancePanel() {
  const intQ = useQuery({ queryKey: ["sys-internals"], queryFn: () => getSystemInternals<SystemInternals>() });
  const maintQ = useQuery({ queryKey: ["sys-maint"], queryFn: () => getMaintenance() });
  const safeQ = useQuery({ queryKey: ["sys-safemode"], queryFn: () => getSafeMode() });
  const setQ = useQuery({ queryKey: ["sys-settings"], queryFn: () => getSystemSettings<DaemonSettings>() });
  const { act, busy } = useAction();
  const [confirmReboot, setConfirmReboot] = useState(false);
  const safe = safeQ.data;
  const internals = intQ.data;

  return (
    <div className="space-y-4 text-xs">
      <QueryErrorBanner
        title="Some system details are unavailable"
        error={intQ.error ?? maintQ.error ?? safeQ.error ?? setQ.error}
        onRetry={() => [intQ, maintQ, safeQ, setQ].forEach((q) => void q.refetch())}
      />
      <div className="space-y-2 rounded-xl border border-rule bg-fill/50 p-3">
        <Info
          rows={[
            ["Safe mode", safe ? (safe.active ? "On" : "Off") : null],
            ["Unexpected stops", safe ? `${num(safe.abnormalExits) ?? NO_DATA} of ${num(safe.threshold) ?? NO_DATA}` : null],
            ["Active firmware slot", slotName(internals?.bootSlot)],
            ["Email alerts to", str(rec(maintQ.data?.alerts).recipient)],
          ]}
        />
        <Info cols={1} rows={[["PCIe power saving", internals?.pcieAspm]]} />
        {safe?.heldForUpgrade === true && <Callout tone="info" title="Safe mode is on hold while an update is being checked" />}
      </div>

      {internals && <UsbPort udc={internals.usbUdc} controller={internals.usbController} adb={internals.usbAdbPresent} />}
      {maintQ.data && <RebootSchedule data={rec(maintQ.data.scheduledReboot)} />}
      {setQ.data && <Preferences settings={setQ.data} />}
      <Reconcile last={internals?.lastReconcile} />

      <Disclosure title="Setup guide">
        <p className="text-ink-2">The guide opens by itself until it is marked as finished.</p>
        <div className="flex flex-wrap gap-2">
          <button type="button" disabled={busy != null} onClick={() => void act("done", () => completeSetup(), { ok: "Setup marked as finished" })} className="og-btn og-btn-sm">Mark as finished</button>
          <button type="button" disabled={busy != null} onClick={() => void act("again", () => resetSetup(), { ok: "The guide opens at the next sign-in" })} className="og-btn og-btn-sm">Show it again</button>
        </div>
      </Disclosure>

      <div className="border-t border-rule pt-3">
        {confirmReboot ? (
          <PhraseConfirm
            phrase="REBOOT-NOW"
            label="Restart the gateway now? The cellular link and this console go away for about 75 seconds."
            confirmLabel="Restart"
            busy={busy === "reboot"}
            onCancel={() => setConfirmReboot(false)}
            onConfirm={() =>
              void act("reboot", async () => {
                await rebootSystem({ confirm: true });
                useReconnectStore.getState().begin(REBOOT_WAIT);
              }, { ok: "Restarting", fail: "The gateway did not restart" })
            }
          />
        ) : (
          <button type="button" onClick={() => setConfirmReboot(true)} className="og-btn og-btn-danger og-btn-sm">Restart the gateway</button>
        )}
      </div>
    </div>
  );
}

/** Keyed on the bound controller: `usbAdbPresent` only says that ADB is configured, not that USB is on. */
function UsbPort({ udc, controller, adb }: { udc: string; controller: string; adb: boolean }) {
  const { act, busy } = useAction();
  const [asking, setAsking] = useState(false);
  const on = Boolean(udc) && udc !== "none" && udc !== "disabled";
  const set = (enabled: boolean) =>
    act("usb", () => setUsbGadget({ enabled }), {
      ok: enabled ? "USB and ADB are on" : "USB and ADB are off",
      fail: enabled ? "USB could not be turned on" : "USB could not be turned off",
      keys: [["sys-internals"], ["system-usb-gadget"], ["security-audit"]],
    }).then(() => setAsking(false));

  return (
    <div className="space-y-3 rounded-xl border border-rule p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="flex items-center gap-2 font-semibold text-ink">
          USB port and ADB <StatusPill tone={on ? "good" : "bad"} dot>{on ? "On" : "Off"}</StatusPill>
        </span>
        {on ? (
          <button type="button" disabled={busy != null || asking} onClick={() => setAsking(true)} className="og-btn og-btn-sm text-bad-ink">Turn off</button>
        ) : (
          <button type="button" disabled={busy != null} onClick={() => void set(true)} className="og-btn og-btn-primary og-btn-sm">{busy === "usb" ? "Turning on…" : "Turn on"}</button>
        )}
      </div>
      <Info rows={[["Controller", udc || controller], ["ADB configured", adb ? "Yes" : "No"]]} />
      {!on && <Callout tone="warn" title="The recovery path is off">If the network and this console stop answering, USB and ADB cannot be used to repair the gateway.</Callout>}
      {asking && (
        <PhraseConfirm
          phrase="DISABLE USB"
          label="Turn off USB and ADB? They are the recovery path when the network, SSH or this console stop answering. Without them a gateway that cannot be reached may need to be opened or reflashed. They stay off after a restart."
          confirmLabel="Turn off USB"
          busy={busy === "usb"}
          onCancel={() => setAsking(false)}
          onConfirm={() => void set(false)}
        />
      )}
    </div>
  );
}

function RebootSchedule({ data }: { data: Record<string, unknown> }) {
  const { act, busy } = useAction();
  const d = useDraft({ enabled: Boolean(data.enabled), time: str(data.time), days: Array.isArray(data.days) ? data.days.map(String) : [] });
  const v = d.v;
  const timeOk = /^([01]?\d|2[0-3]):[0-5]\d$/.test(v.time.trim());
  const daysOk = !v.enabled || v.days.length > 0;
  const save = () => {
    const sent = d.edits;
    void act("maint", () => saveMaintenance({ scheduledRebootEnabled: v.enabled, scheduledRebootTime: v.time.trim(), scheduledRebootDays: v.days }), {
      ok: "Restart schedule saved",
      fail: "The schedule was not saved",
      keys: [["sys-maint"]],
      done: () => d.settle(sent),
    });
  };
  return (
    <div className="space-y-3 rounded-xl border border-rule p-3">
      <Check label="Restart on a schedule" checked={v.enabled} onChange={(x) => d.set("enabled", x)} />
      <div role="group" aria-label="Restart days" className="flex flex-wrap gap-1">
        {DAYS.map((day) => (
          <button
            key={day}
            type="button"
            aria-pressed={v.days.includes(day)}
            aria-label={day}
            onClick={() => d.set("days", v.days.includes(day) ? v.days.filter((x) => x !== day) : [...v.days, day])}
            className={`min-h-[30px] rounded-md border px-2.5 text-[11px] capitalize ${v.days.includes(day) ? "border-accent bg-accent-soft text-accent-ink" : "border-rule text-muted"}`}
          >
            {day.slice(0, 3)}
          </button>
        ))}
      </div>
      {!daysOk && <p role="alert" className="text-[11px] text-bad-ink">Pick at least one day.</p>}
      <div className="flex items-start gap-2">
        <TextField label="Time (24 h)" value={v.time} onChange={(x) => d.set("time", x)} placeholder="04:00" error={timeOk ? null : "Use HH:MM, for example 04:00."} className="flex-1" />
        <button type="button" disabled={busy != null || !timeOk || !daysOk} onClick={save} className="og-btn mt-5 shrink-0">Save schedule</button>
      </div>
    </div>
  );
}

function Preferences({ settings }: { settings: DaemonSettings }) {
  const { act, busy } = useAction();
  const d = useDraft<{ temperatureUnit: string; measurementUnit: string; httpsRedirect: boolean }>({ temperatureUnit: settings.temperatureUnit, measurementUnit: settings.measurementUnit, httpsRedirect: settings.httpsRedirect });
  const v = d.v;
  const save = () => {
    const sent = d.edits;
    void act(
      "prefs",
      async () => {
        const res = await saveSystemSettings({ temperatureUnit: v.temperatureUnit, measurementUnit: v.measurementUnit, httpsRedirect: v.httpsRedirect });
        if (res.settings) useWsStore.getState().setSettings(res.settings as DaemonSettings);
      },
      { ok: "Preferences saved", fail: "Preferences were not saved", keys: [["sys-settings"], ["security-audit"]], done: () => d.settle(sent) }
    );
  };
  return (
    <div className="space-y-3 rounded-xl border border-rule p-3">
      <div className="font-semibold text-ink">Units and web access</div>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <SelectField label="Temperature" value={v.temperatureUnit} onChange={(x) => d.set("temperatureUnit", x)} options={[["celsius", "Celsius (°C)"], ["fahrenheit", "Fahrenheit (°F)"]]} />
        <SelectField label="Distance" value={v.measurementUnit} onChange={(x) => d.set("measurementUnit", x)} options={[["mi", "Miles"], ["km", "Kilometres"]]} />
      </div>
      <Check
        label="Send HTTP visitors to HTTPS"
        hint={v.httpsRedirect ? undefined : "Off: HTTP only answers with a short notice. The console is served over HTTPS either way."}
        checked={v.httpsRedirect}
        onChange={(x) => d.set("httpsRedirect", x)}
      />
      <div className="flex justify-end">
        <button type="button" disabled={busy != null || !d.dirty} onClick={save} className="og-btn og-btn-sm">Save preferences</button>
      </div>
    </div>
  );
}

function Reconcile({ last }: { last?: ReconcileReport | null }) {
  const { act, busy } = useAction();
  const [fresh, setFresh] = useState<ReconcileReport | null>(null);
  const report = fresh ?? last ?? null;
  const list = (v: unknown) => (Array.isArray(v) ? v.map(String) : []);
  const actions = list(report?.actions);
  const warnings = list(report?.warnings);
  return (
    <Disclosure title="Reapply system settings" note={report ? `Last run ${formatDateTime(report.timestamp)}` : undefined}>
      <p className="text-ink-2">Checks kernel, power and USB settings against what CellCore expects, and corrects what drifted. This also runs at every start.</p>
      <button
        type="button"
        disabled={busy != null}
        onClick={() => void act("rec", async () => setFresh((await runReconcile()).report as ReconcileReport), { ok: "System settings reapplied", keys: [["sys-internals"]] })}
        className="og-btn og-btn-sm"
      >
        {busy === "rec" ? "Running…" : "Run now"}
      </button>
      {report && (
        <>
          <Info rows={[["USB controller", report.usbUdc], ["Autosleep", report.autosleep], ["Connection table", report.conntrackMax], ["Hash size", report.conntrackHashsize]]} />
          {warnings.map((w) => <Callout key={w} tone="warn" title={w} />)}
          {actions.length ? (
            <ul aria-label="Corrections" className="list-disc space-y-0.5 pl-4 text-ink-2">{actions.map((a) => <li key={a} className="break-words">{a}</li>)}</ul>
          ) : (
            <p className="text-muted">Nothing needed correcting.</p>
          )}
        </>
      )}
    </Disclosure>
  );
}
