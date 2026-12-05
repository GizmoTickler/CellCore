import { useEffect, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { formatDuration } from "../../lib/utils";
import { Callout, Card, CardHeader, Cols, Field, Input, KV, KVGrid, SaveBar, Select, Skeleton, StateWord, Switch } from "../../components/ui";
import { useToastStore } from "../../stores/toast-store";
import { useWsStore } from "../../stores/ws-store";
import { LoadError, TextArea, adminSend, errText, useAdmin } from "./shared";

interface SystemResp {
  hostname: string;
  zonename: string;
  timezone: string;
  ntp: { present: boolean; enabled: boolean; server: boolean; servers: string[] };
  time: { epoch: number; local: string; uptime: number; ntpdRunning: boolean; ntpdExitCode: number | null; stratumSeen: boolean };
}

export function SystemTimeView() {
  const q = useAdmin<SystemResp>("/system", { refetchInterval: 15000 });
  const zones = useAdmin<{ zones: string[] }>("/system/timezones", { staleTime: Infinity });
  const qc = useQueryClient();
  const toast = useToastStore((s) => s.push);
  const onCell = useWsStore((s) => Boolean(s.modem?.serving?.band && s.modem.serving.band !== "-"));
  const [hostname, setHostname] = useState("");
  const [zone, setZone] = useState("");
  const [ntpOn, setNtpOn] = useState(true);
  const [ntpServe, setNtpServe] = useState(false);
  const [servers, setServers] = useState("");
  const [dirty, setDirty] = useState(false);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (q.data && !dirty) {
      setHostname(q.data.hostname);
      setZone(q.data.zonename);
      setNtpOn(q.data.ntp.enabled);
      setNtpServe(q.data.ntp.server);
      setServers(q.data.ntp.servers.join("\n"));
    }
  }, [q.data, dirty]);

  if (q.isLoading) return <Skeleton className="mt-6 h-80" />;
  if (q.error || !q.data) return <LoadError title="Couldn't load the time and name settings" error={q.error} onRetry={() => q.refetch()} />;
  const d = q.data;
  const touch = <T,>(f: (v: T) => void) => (v: T) => {
    setDirty(true);
    f(v);
  };

  async function save() {
    setSaving(true);
    try {
      await adminSend("POST", "/system", {
        hostname: hostname.trim(),
        zonename: zone,
        ntpEnabled: ntpOn,
        ntpServer: ntpServe,
        ntpServers: servers.split(/[\s,]+/).filter(Boolean),
      });
      toast("Settings saved", "success", "The name and time zone apply now. Time sync restarts if it changed.");
      setDirty(false);
      await qc.invalidateQueries({ queryKey: ["admin", "/system"] });
    } catch (e) {
      toast("Couldn't save the settings", "error", errText(e));
    } finally {
      setSaving(false);
    }
  }

  const hostBad = !/^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(hostname.trim());
  const syncTone = !d.ntp.enabled ? "muted" : d.time.ntpdRunning ? "good" : "warn";
  const syncWord = !d.ntp.enabled ? "Off" : d.time.ntpdRunning ? "Running" : `Stopped${d.time.ntpdExitCode != null ? `, exit code ${d.time.ntpdExitCode}` : ""}`;
  return (
    <>
      <Cols first>
        <Card>
          <CardHeader title="Name and time zone" />
          <div className="border-t border-rule">
            <Field label="Gateway name" htmlFor="adm-host" hint="The host name: shown in logs and to devices on the local network. Letters, digits and hyphens." edited={hostname !== d.hostname} error={hostBad ? "Use letters, digits and hyphens, starting and ending with a letter or digit." : undefined}>
              <Input id="adm-host" className="font-mono" value={hostname} onChange={(e) => touch(setHostname)(e.target.value)} autoComplete="off" autoCapitalize="off" spellCheck={false} aria-invalid={hostBad || undefined} />
            </Field>
            <Field label="Time zone" htmlFor="adm-tz" hint="Used for log times and for scheduled tasks." edited={zone !== d.zonename}>
              <Select id="adm-tz" value={zone} onChange={(e) => touch(setZone)(e.target.value)}>
                {(zones.data?.zones ?? [d.zonename]).map((z) => (
                  <option key={z} value={z}>
                    {z}
                  </option>
                ))}
              </Select>
            </Field>
          </div>
          <CardHeader className="mt-6" title="Time sync" subtitle="Keeps the clock right by asking time servers on the internet (NTP)." />
          <div className="border-t border-rule">
            <Field label="Sync the clock" hint="Off: the clock follows the cellular network's time only." edited={ntpOn !== d.ntp.enabled}>
              <Switch checked={ntpOn} onChange={touch(setNtpOn)} ariaLabel="Sync the clock" />
            </Field>
            <Field label="Time servers" htmlFor="adm-ntp" hint="One per line, a name or an address. Up to 8." edited={servers !== d.ntp.servers.join("\n")}>
              <TextArea id="adm-ntp" rows={4} className="max-w-sm font-mono text-xs" value={servers} onChange={(e) => touch(setServers)(e.target.value)} spellCheck={false} autoCapitalize="off" disabled={!ntpOn} />
            </Field>
            <Field label="Give the time to local devices" hint="Devices on the local network can then use this gateway as their time server." edited={ntpServe !== d.ntp.server}>
              <Switch checked={ntpServe} onChange={touch(setNtpServe)} ariaLabel="Give the time to local devices" />
            </Field>
          </div>
        </Card>

        <Card>
          <CardHeader title="Clock now" meta="Refreshes every 15 s" />
          <div className="qm-fig qm-fig-lg text-ink">{d.time.local || "—"}</div>
          <KVGrid className="mt-3 border-t border-rule">
            <KV label="Time zone">{d.zonename}</KV>
            <KV label="Zone rule">{d.timezone || "—"}</KV>
            <KV label="Running for">{formatDuration(d.time.uptime)}</KV>
            <KV label="Time sync" text>
              <StateWord tone={syncTone}>{syncWord}</StateWord>
            </KV>
            <KV label="Server answered" text>
              <StateWord tone={d.time.stratumSeen ? "good" : "muted"}>{d.time.stratumSeen ? "Yes, since start-up" : "Not since start-up"}</StateWord>
            </KV>
            <KV label="Time servers" className="!items-start">
              <span className="block text-right">
                {d.ntp.servers.length
                  ? d.ntp.servers.map((s) => (
                      <span key={s} className="block break-all">
                        {s}
                      </span>
                    ))
                  : "None"}
              </span>
            </KV>
          </KVGrid>
          {d.ntp.enabled && !d.time.ntpdRunning && (
            <Callout tone="warn" className="mt-3" title="Time sync has stopped">
              {onCell
                ? "The clock still follows the cellular network's time."
                : "With no cellular network either, nothing corrects the clock now; it runs on its own until one of them is back."}{" "}
              Check the server names, or restart the sysntpd service under Services.
            </Callout>
          )}
        </Card>
      </Cols>
      <SaveBar open={dirty} message="Unsaved changes" saving={saving} disabled={hostBad} onSave={save} onDiscard={() => setDirty(false)} />
    </>
  );
}
