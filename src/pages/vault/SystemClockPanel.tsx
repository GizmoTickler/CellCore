import { useState } from "react";
import { Plus, Trash2 } from "lucide-react";
import { saveAdminSystem, type AdminSystemResponse } from "@/lib/api";
import { formatAgo, formatDuration } from "@/lib/format";
import { Callout } from "@/components/ui";
import { StatusPill } from "@/components/shell/OrbitalPrimitives";
import { TimezoneCombobox } from "./TimezoneCombobox";
import { Check, Info, TextField, useAction, useDraft } from "./form";

const HOST = /^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$/;

const offsetText = (ms: number) => (Math.abs(ms) >= 1000 ? `${(ms / 1000).toFixed(1)} s` : `${ms.toFixed(1)} ms`);

/** Host name, time zone and time sync. `servers` are edited as text rows, at most eight. */
export function SystemClockPanel({ system, zones }: { system: AdminSystemResponse; zones: string[] }) {
  const { act, busy } = useAction();
  const [notes, setNotes] = useState<string[]>([]);
  const { ntp, time, sync } = system;
  const other = sync.keeper != null && sync.keeper !== "cellcore" ? sync.keeper : null;
  const d = useDraft({ hostname: system.hostname, zonename: system.zonename, ntpEnabled: ntp.enabled, ntpServer: ntp.server, ntpServers: ntp.servers });
  const v = d.v;
  const servers = v.ntpServers.map((s) => s.trim()).filter(Boolean);
  const duplicate = new Set(servers.map((s) => s.toLowerCase())).size !== servers.length;
  const problem = duplicate ? "Each time server can be listed once." : v.ntpEnabled && servers.length === 0 ? "Add at least one time server, or turn time sync off." : null;

  const save = () => {
    const sent = d.edits;
    void act(
      "sys",
      async () => {
        const res = await saveAdminSystem({ hostname: v.hostname.trim(), zonename: v.zonename, ntpEnabled: v.ntpEnabled, ntpServer: v.ntpServer, ntpServers: servers });
        setNotes(Array.isArray(res.notes) ? res.notes.map(String) : []);
      },
      { ok: "Name and time saved", fail: "Name and time were not saved", keys: [["ow-sys"]], done: () => d.settle(sent) }
    );
  };

  return (
    <div className="space-y-4 text-xs">
      <div className="space-y-2 rounded-xl border border-rule bg-fill/50 p-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="font-semibold text-ink">Clock</span>
          <StatusPill tone={sync.synced || other ? "good" : ntp.enabled || !time.stratumSeen ? "warn" : "neutral"} dot>
            {sync.synced ? "In sync" : other ? `Kept by ${other}` : !ntp.enabled ? "Time sync off" : "Not checked yet"}
          </StatusPill>
        </div>
        <Info
          rows={[
            ["Local time", time.local],
            ["Up for", formatDuration(time.uptime)],
            ["Last check", sync.lastSync != null ? formatAgo(Math.max(0, time.epoch - sync.lastSync)) : null],
            ["Was off by", sync.offsetMs != null ? offsetText(sync.offsetMs) : null],
            ["Time server", sync.source],
            ["Answers the local network", ntp.server ? (sync.serving && sync.synced ? "Yes" : "Not now") : null],
          ]}
        />
        {other && (
          <Callout tone="info" title={`${other} keeps the clock on this gateway`}>
            It was set up outside CellCore, so CellCore leaves the clock to it. The time servers and the switches below take effect once {other} is stopped.
          </Callout>
        )}
        {sync.lastError && !other && <Callout tone="warn" title="The clock could not be checked">{sync.lastError}</Callout>}
      </div>
      <TextField label="Host name" value={v.hostname} onChange={(x) => d.set("hostname", x)} error={HOST.test(v.hostname.trim()) ? null : "Use 1 to 63 letters, digits or hyphens. No dots, and no hyphen at either end."} />
      <div className="space-y-1">
        <span className="block text-muted">Time zone</span>
        <TimezoneCombobox value={v.zonename} zones={zones} onChange={(z) => d.set("zonename", z)} />
      </div>
      <div className="space-y-3 rounded-xl border border-rule p-3">
        <Check label="Set the clock from the internet (NTP)" checked={v.ntpEnabled} onChange={(x) => d.set("ntpEnabled", x)} />
        <Check label="Offer the time to the local network" checked={v.ntpServer} onChange={(x) => d.set("ntpServer", x)} />
        <fieldset className="space-y-2">
          <legend className="mb-1 text-muted">Time servers ({v.ntpServers.length} of 8)</legend>
          {v.ntpServers.map((s, i) => (
            <div key={i} className="flex items-center gap-2">
              <input
                aria-label={`Time server ${i + 1}`}
                value={s}
                onChange={(e) => d.set("ntpServers", v.ntpServers.map((x, j) => (j === i ? e.target.value : x)))}
                placeholder="pool.ntp.org"
                className="og-input font-mono"
              />
              <button type="button" aria-label={`Remove time server ${i + 1}`} onClick={() => d.set("ntpServers", v.ntpServers.filter((_, j) => j !== i))} className="og-btn og-btn-ghost og-btn-sm text-bad-ink">
                <Trash2 className="h-3.5 w-3.5" aria-hidden />
              </button>
            </div>
          ))}
          <button type="button" disabled={v.ntpServers.length >= 8} onClick={() => d.set("ntpServers", [...v.ntpServers, ""])} className="og-btn og-btn-sm">
            <Plus className="h-3.5 w-3.5" aria-hidden /> Add server
          </button>
          {problem && <p role="alert" className="text-[11px] text-bad-ink">{problem}</p>}
        </fieldset>
      </div>
      {notes.length > 0 && (
        <Callout tone="warn" title="Saved, but not everything could be applied">
          {notes.map((n) => <div key={n}>{n}</div>)}
        </Callout>
      )}
      <div className="flex justify-end gap-2">
        {d.dirty && <button type="button" onClick={d.reset} className="og-btn og-btn-sm">Discard changes</button>}
        <button type="button" disabled={busy != null || problem != null || !HOST.test(v.hostname.trim())} onClick={save} className="og-btn og-btn-primary og-btn-sm">
          {busy === "sys" ? "Saving…" : "Save name and time"}
        </button>
      </div>
    </div>
  );
}
