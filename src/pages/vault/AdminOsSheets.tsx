import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, Trash2 } from "lucide-react";
import {
  addAdminSshKey, completeSetup, deleteAdminSshKey, downloadAdminBackup, getAdminAccess, getAdminBackup, getAdminCron,
  getAdminProcesses, getAdminRcLocal, getAdminServices, getAdminSystem, getAdminTimezones, getAuditLog,
  getDiagnosticsSnapshot, getMaintenance, getMetricsText, getSafeMode, getSystemInternals, getSystemSettings,
  inspectAdminBackup, rebootSystem, resetSetup, restoreAdminBackup, runAdminServiceAction, runReconcile,
  saveAdminCron, saveAdminDropbear, saveAdminRcLocal, saveAdminSystem, saveMaintenance, saveSystemSettings,
  setUsbGadget, signalAdminProcess, validateAdminCron,
} from "@/lib/api";
import { NO_DATA } from "@/lib/format";
import { InspectorSheet, QueryErrorBanner } from "@/components/ui";
import { InlineConfirmBox, StatusPill } from "@/components/shell/OrbitalPrimitives";
import { useToastStore } from "@/stores/toast-store";

export type AdminOsSheetMode = "audit" | "backup" | "internals" | "openwrt";
type OpenWrtSub = "sys" | "ssh" | "svc" | "cron" | "proc";
type Rec = Record<string, unknown>;
const arr = (v: unknown): Rec[] => (Array.isArray(v) ? (v as Rec[]) : []);
const s = (v: unknown, fb = ""): string => (typeof v === "string" ? v : v != null ? String(v) : fb);

export function AdminOsSheets({ open, mode, onClose }: { open: boolean; mode: AdminOsSheetMode; onClose: () => void }) {
  const qc = useQueryClient();
  const push = useToastStore((st) => st.push);
  const [busy, setBusy] = useState<string | null>(null);
  const [owTab, setOwTab] = useState<OpenWrtSub>("sys");

  const [metricsPreview, setMetricsPreview] = useState("");
  const [diagPreview, setDiagPreview] = useState("");
  const [backupFile, setBackupFile] = useState<File | null>(null);
  const [backupPreview, setBackupPreview] = useState<Rec | null>(null);
  const [confirmReboot, setConfirmReboot] = useState(false);
  const [rebootPhrase, setRebootPhrase] = useState("");
  const [schedReboot, setSchedReboot] = useState(false);
  const [schedTime, setSchedTime] = useState("04:00");
  const [tempUnit, setTempUnit] = useState("celsius");
  const [hostname, setHostname] = useState("");
  const [timezone, setTimezone] = useState("UTC");
  const [ntpEnabled, setNtpEnabled] = useState(true);
  const [sshKey, setSshKey] = useState("");
  const [rcLocal, setRcLocal] = useState("");
  const [cronText, setCronText] = useState("");

  const audQ = useQuery({ queryKey: ["audit-log"], queryFn: () => getAuditLog<Rec>("?limit=40"), enabled: open && mode === "audit" });
  const bakQ = useQuery({ queryKey: ["admin-backup"], queryFn: () => getAdminBackup<Rec>(), enabled: open && mode === "backup" });
  const intQ = useQuery({ queryKey: ["sys-internals"], queryFn: () => getSystemInternals<Rec>(), enabled: open && mode === "internals" });
  const maintQ = useQuery({ queryKey: ["sys-maint"], queryFn: () => getMaintenance<Rec>(), enabled: open && mode === "internals" });
  const safeQ = useQuery({ queryKey: ["sys-safemode"], queryFn: () => getSafeMode<Rec>(), enabled: open && mode === "internals" });
  const setQ = useQuery({ queryKey: ["sys-settings"], queryFn: () => getSystemSettings<Rec>(), enabled: open && mode === "internals" });

  const sysQ = useQuery({ queryKey: ["ow-sys"], queryFn: () => getAdminSystem<Rec>(), enabled: open && mode === "openwrt" && owTab === "sys" });
  const tzQ = useQuery({ queryKey: ["ow-tz"], queryFn: () => getAdminTimezones<Rec>(), enabled: open && mode === "openwrt" && owTab === "sys" });
  const accQ = useQuery({ queryKey: ["ow-acc"], queryFn: () => getAdminAccess<Rec>(), enabled: open && mode === "openwrt" && owTab === "ssh" });
  const svcQ = useQuery({ queryKey: ["ow-svc"], queryFn: () => getAdminServices<Rec>(), enabled: open && mode === "openwrt" && owTab === "svc" });
  const rcQ = useQuery({ queryKey: ["ow-rc"], queryFn: () => getAdminRcLocal<Rec>(), enabled: open && mode === "openwrt" && owTab === "svc" });
  const cronQ = useQuery({ queryKey: ["ow-cron"], queryFn: () => getAdminCron<Rec>(), enabled: open && mode === "openwrt" && owTab === "cron" });
  const procQ = useQuery({ queryKey: ["ow-proc"], queryFn: () => getAdminProcesses<Rec>(), enabled: open && mode === "openwrt" && owTab === "proc" });

  useEffect(() => {
    if (!open) return;
    setConfirmReboot(false);
    if (maintQ.data) {
      setSchedReboot(Boolean(maintQ.data.scheduledRebootEnabled));
      setSchedTime(s(maintQ.data.scheduledRebootTime, "04:00"));
    }
    if (setQ.data) setTempUnit(s(setQ.data.temperatureUnit, "celsius"));
    if (sysQ.data) {
      setHostname(s(sysQ.data.hostname));
      setTimezone(s(sysQ.data.zonename ?? sysQ.data.timezone, "UTC"));
      setNtpEnabled(sysQ.data.ntpEnabled !== false);
    }
    if (rcQ.data && typeof rcQ.data.content === "string") setRcLocal(rcQ.data.content);
    if (cronQ.data && typeof cronQ.data.content === "string") setCronText(cronQ.data.content);
  }, [open, maintQ.data, setQ.data, sysQ.data, rcQ.data, cronQ.data]);

  const act = async (key: string, fn: () => Promise<unknown>, okMsg: string, keys: string[][]) => {
    setBusy(key);
    try {
      await fn();
      push(okMsg, "success");
      for (const k of keys) void qc.invalidateQueries({ queryKey: k });
    } catch (e) {
      push("Operation failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  };

  const titles: Record<AdminOsSheetMode, string> = {
    audit: "Audit Log, Diagnostics & Metrics",
    backup: "Config Backup & Restore",
    internals: "System Internals & Maintenance",
    openwrt: "OpenWrt OS Administration",
  };

  return (
    <InspectorSheet open={open} onClose={onClose} title={titles[mode]} widthClass="md:w-[560px] lg:w-[640px]">
      {mode === "audit" && (
        <div className="space-y-4">
          <QueryErrorBanner title="Audit log unavailable" error={audQ.error} onRetry={() => void audQ.refetch()} />
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={busy != null}
              onClick={async () => {
                setBusy("metrics");
                try {
                  setMetricsPreview((await getMetricsText()).slice(0, 2400));
                  push("Prometheus metrics fetched", "success");
                } catch (e) {
                  push("Metrics fetch failed", "error", e instanceof Error ? e.message : String(e));
                } finally {
                  setBusy(null);
                }
              }}
              className="og-btn og-btn-sm"
            >
              Preview /metrics
            </button>
            <button
              type="button"
              disabled={busy != null}
              onClick={async () => {
                setBusy("diag");
                try {
                  setDiagPreview(JSON.stringify(await getDiagnosticsSnapshot<Rec>(), null, 2).slice(0, 2400));
                  push("Diagnostics snapshot captured", "success");
                } catch (e) {
                  push("Snapshot failed", "error", e instanceof Error ? e.message : String(e));
                } finally {
                  setBusy(null);
                }
              }}
              className="og-btn og-btn-sm"
            >
              Diagnostics Snapshot
            </button>
          </div>
          {metricsPreview && <pre className="max-h-40 overflow-auto rounded-xl border border-rule bg-fill/60 p-2.5 font-mono text-[11px] text-ink-2">{metricsPreview}</pre>}
          {diagPreview && <pre className="max-h-40 overflow-auto rounded-xl border border-rule bg-fill/60 p-2.5 font-mono text-[11px] text-ink-2">{diagPreview}</pre>}
          <div className="space-y-1.5">
            <div className="text-xs font-semibold text-ink">Recent Audit Entries ({arr(audQ.data?.entries).length})</div>
            <div className="max-h-72 space-y-1 overflow-y-auto">
              {arr(audQ.data?.entries).map((e, idx) => (
                <div key={idx} className="rounded-lg border border-rule px-2.5 py-1.5 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate font-mono text-ink">{s(e.method)} {s(e.route)}</span>
                    <StatusPill tone={Number(e.status) >= 400 ? "bad" : "good"} mono>{s(e.status, "200")}</StatusPill>
                  </div>
                  <div className="text-[11px] text-muted"><span className="font-mono">{s(e.peer)}</span> · {s(e.summary)}</div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {mode === "backup" && (
        <div className="space-y-4">
          <QueryErrorBanner title="Backup info unavailable" error={bakQ.error} onRetry={() => void bakQ.refetch()} />
          <div className="flex items-center justify-between rounded-xl border border-rule bg-fill/50 p-3 text-xs">
            <span>Export full appliance configuration archive</span>
            <button
              type="button"
              disabled={busy != null}
              onClick={async () => {
                setBusy("dl-bak");
                try {
                  const blob = await downloadAdminBackup();
                  const url = URL.createObjectURL(blob);
                  const a = document.createElement("a");
                  a.href = url;
                  a.download = `cellcore-backup-${Date.now()}.tar.gz`;
                  a.click();
                  URL.revokeObjectURL(url);
                  push("Backup downloaded", "success");
                } catch (e) {
                  push("Download failed", "error", e instanceof Error ? e.message : String(e));
                } finally {
                  setBusy(null);
                }
              }}
              className="og-btn og-btn-primary og-btn-sm"
            >
              <Download className="h-3.5 w-3.5" aria-hidden />Download Backup
            </button>
          </div>

          <div className="space-y-2 rounded-xl border border-rule p-3 text-xs">
            <div className="font-semibold text-ink">Inspect &amp; Restore Archive</div>
            <input type="file" onChange={(e) => setBackupFile(e.target.files?.[0] ?? null)} className="og-input" />
            <div className="flex gap-2">
              <button
                type="button"
                disabled={busy != null || !backupFile}
                onClick={async () => {
                  if (!backupFile) return;
                  setBusy("insp-bak");
                  try {
                    setBackupPreview(await inspectAdminBackup(backupFile, { "Content-Type": "application/octet-stream" }));
                    push("Backup archive inspected", "success");
                  } catch (e) {
                    push("Inspect failed", "error", e instanceof Error ? e.message : String(e));
                  } finally {
                    setBusy(null);
                  }
                }}
                className="og-btn og-btn-sm"
              >
                Inspect Archive
              </button>
              <button
                type="button"
                disabled={busy != null || !backupFile}
                onClick={() => {
                  if (!backupFile) return;
                  void act("rest-bak", () => restoreAdminBackup(backupFile, { "Content-Type": "application/octet-stream" }), "Backup restored", [["admin-backup"]]);
                }}
                className="og-btn og-btn-danger og-btn-sm"
              >
                Restore Backup
              </button>
            </div>
            {backupPreview && <pre className="max-h-36 overflow-auto rounded bg-fill/60 p-2 font-mono text-[11px]">{JSON.stringify(backupPreview, null, 2).slice(0, 1200)}</pre>}
          </div>
        </div>
      )}

      {mode === "internals" && (
        <div className="space-y-4">
          <QueryErrorBanner title="Internals unavailable" error={intQ.error ?? maintQ.error} onRetry={() => void intQ.refetch()} />
          <div className="flex flex-wrap gap-2">
            <button type="button" disabled={busy != null} onClick={() => void act("rec", () => runReconcile(), "System reconcile completed", [["sys-internals"]])} className="og-btn og-btn-sm">Run Reconcile</button>
            <button type="button" disabled={busy != null} onClick={() => void act("usb", () => setUsbGadget({ enabled: !Boolean(intQ.data?.usbAdbPresent) }), "USB gadget toggled", [["sys-internals"]])} className="og-btn og-btn-sm">{intQ.data?.usbAdbPresent ? "Disable USB/ADB" : "Enable USB/ADB"}</button>
            <button type="button" disabled={busy != null} onClick={() => void act("setup-ok", () => completeSetup(), "Setup marked complete", [["sys-safemode"]])} className="og-btn og-btn-sm">Complete Setup</button>
            <button type="button" disabled={busy != null} onClick={() => void act("setup-rst", () => resetSetup(), "Setup marker reset", [["sys-safemode"]])} className="og-btn og-btn-sm">Reset Setup</button>
          </div>
          <div className="rounded-xl border border-rule bg-fill/50 p-3 text-xs">
            <div>Safe Mode: <span className="font-mono">{safeQ.data?.active ? "ACTIVE" : "Normal"}</span></div>
            <div>Boot Slot: <span className="font-mono">{s(intQ.data?.bootSlot, NO_DATA)}</span> · PCIe ASPM: <span className="font-mono">{s(intQ.data?.pcieAspm, NO_DATA)}</span></div>
          </div>
          <div className="space-y-2 rounded-xl border border-rule p-3 text-xs">
            <div className="font-semibold text-ink">Maintenance &amp; Preferences</div>
            <label className="flex items-center gap-2"><input type="checkbox" checked={schedReboot} onChange={(e) => setSchedReboot(e.target.checked)} />Scheduled Reboot</label>
            <div className="flex gap-2">
              <input value={schedTime} onChange={(e) => setSchedTime(e.target.value)} className="og-input font-mono" />
              <button type="button" disabled={busy != null} onClick={() => void act("maint", () => saveMaintenance({ scheduledRebootEnabled: schedReboot, scheduledRebootTime: schedTime }), "Maintenance saved", [["sys-maint"]])} className="og-btn og-btn-sm shrink-0">Save Schedule</button>
            </div>
            <div className="flex gap-2 pt-1">
              <select value={tempUnit} onChange={(e) => setTempUnit(e.target.value)} className="og-input"><option value="celsius">Celsius (°C)</option><option value="fahrenheit">Fahrenheit (°F)</option></select>
              <button type="button" disabled={busy != null} onClick={() => void act("set", () => saveSystemSettings({ temperatureUnit: tempUnit }), "Preferences saved", [["sys-settings"]])} className="og-btn og-btn-sm shrink-0">Save Units</button>
            </div>
          </div>
          <div className="border-t border-rule pt-3">
            {!confirmReboot ? (
              <button type="button" onClick={() => setConfirmReboot(true)} className="og-btn og-btn-danger og-btn-sm">Reboot Appliance</button>
            ) : (
              <InlineConfirmBox phrase="REBOOT-NOW" value={rebootPhrase} onChange={setRebootPhrase} label="Reboot the SDX75 Linux OS now?" busy={busy === "reboot"} onCancel={() => setConfirmReboot(false)} onConfirm={() => void act("reboot", () => rebootSystem({ confirm: true }), "Reboot initiated", [])} />
            )}
          </div>
        </div>
      )}

      {mode === "openwrt" && (
        <div className="space-y-4">
          <div className="flex flex-wrap gap-1 rounded-xl border border-rule bg-fill/60 p-1">
            {([["sys", "System"], ["ssh", "SSH / Keys"], ["svc", "Services"], ["cron", "Cron"], ["proc", "Processes"]] as const).map(([k, lbl]) => (
              <button key={k} type="button" onClick={() => setOwTab(k)} className={`og-btn og-btn-sm flex-1 ${owTab === k ? "og-btn-primary" : "og-btn-ghost"}`}>{lbl}</button>
            ))}
          </div>

          {owTab === "sys" && (
            <div className="space-y-2.5">
              <QueryErrorBanner title="System config unavailable" error={sysQ.error} onRetry={() => void sysQ.refetch()} />
              <input value={hostname} onChange={(e) => setHostname(e.target.value)} placeholder="Hostname" className="og-input font-mono" />
              <select value={timezone} onChange={(e) => setTimezone(e.target.value)} className="og-input font-mono">
                <option value={timezone}>{timezone}</option>
                {arr(tzQ.data?.timezones).slice(0, 60).map((t, i) => <option key={i} value={s(t.name ?? t)}>{s(t.name ?? t)}</option>)}
              </select>
              <label className="flex items-center gap-2 text-xs text-ink"><input type="checkbox" checked={ntpEnabled} onChange={(e) => setNtpEnabled(e.target.checked)} />Enable NTP Client</label>
              <button
                type="button"
                disabled={busy != null}
                onClick={() =>
                  void act(
                    "ow-sys",
                    () =>
                      saveAdminSystem({
                        hostname: hostname.trim(),
                        zonename: timezone,
                        ntpEnabled,
                        ntpServer: Boolean(sysQ.data?.ntpServer),
                        ntpServers: Array.isArray(sysQ.data?.ntpServers) ? sysQ.data.ntpServers : [],
                      }),
                    "System settings saved",
                    [["ow-sys"]]
                  )
                }
                className="og-btn og-btn-primary og-btn-sm"
              >
                Save Hostname &amp; Timezone
              </button>
            </div>
          )}

          {owTab === "ssh" && (
            <div className="space-y-3">
              <QueryErrorBanner title="Access config unavailable" error={accQ.error} onRetry={() => void accQ.refetch()} />
              {arr(accQ.data?.instances).map((inst) => (
                <div key={s(inst.id)} className="flex items-center justify-between rounded-lg border border-rule px-2.5 py-2 text-xs">
                  <span className="font-mono">Dropbear :{s(inst.port, "22")} ({inst.passwordAuth ? "pw+key" : "key-only"})</span>
                  <button type="button" disabled={busy != null} onClick={() => void act("db", () => saveAdminDropbear({ ...inst, passwordAuth: !Boolean(inst.passwordAuth) }), "Dropbear updated", [["ow-acc"]])} className="og-btn og-btn-sm">Toggle Password Auth</button>
                </div>
              ))}
              <div className="flex gap-1.5">
                <input value={sshKey} onChange={(e) => setSshKey(e.target.value)} placeholder="ssh-ed25519 AAAA..." className="og-input font-mono" />
                <button type="button" disabled={busy != null || !sshKey.trim()} onClick={() => void act("ssh-add", () => addAdminSshKey({ key: sshKey.trim() }), "SSH key added", [["ow-acc"]]).then(() => setSshKey(""))} className="og-btn og-btn-primary og-btn-sm shrink-0">Add Key</button>
              </div>
              {arr(accQ.data?.keys).map((k) => (
                <div key={s(k.fingerprint || k.line)} className="flex items-center justify-between rounded-lg border border-rule px-2.5 py-1.5 text-xs">
                  <span className="truncate font-mono">{s(k.comment || k.fingerprint)}</span>
                  <button type="button" disabled={busy != null} onClick={() => void act(`ssh-del-${s(k.fingerprint)}`, () => deleteAdminSshKey({ fingerprint: s(k.fingerprint) }), "SSH key deleted", [["ow-acc"]])} className="og-btn og-btn-ghost og-btn-sm text-bad-ink"><Trash2 className="h-3.5 w-3.5" /></button>
                </div>
              ))}
            </div>
          )}

          {owTab === "svc" && (
            <div className="space-y-3">
              <QueryErrorBanner title="Services unavailable" error={svcQ.error} onRetry={() => void svcQ.refetch()} />
              <div className="max-h-48 space-y-1 overflow-y-auto">
                {arr(svcQ.data?.services).slice(0, 25).map((sv) => (
                  <div key={s(sv.name)} className="flex items-center justify-between rounded-lg border border-rule px-2.5 py-1.5 text-xs">
                    <span className="font-mono text-ink">{s(sv.name)}</span>
                    <button type="button" disabled={busy != null} onClick={() => void act(`svc-${s(sv.name)}`, () => runAdminServiceAction({ name: s(sv.name), action: "restart" }), `Restarted ${s(sv.name)}`, [["ow-svc"]])} className="og-btn og-btn-sm">Restart</button>
                  </div>
                ))}
              </div>
              <div className="space-y-1.5 border-t border-rule pt-2">
                <div className="text-xs font-semibold text-ink">/etc/rc.local</div>
                <textarea value={rcLocal} onChange={(e) => setRcLocal(e.target.value)} rows={4} className="og-input font-mono text-xs" />
                <button type="button" disabled={busy != null} onClick={() => void act("rc", () => saveAdminRcLocal({ content: rcLocal }), "rc.local saved", [["ow-rc"]])} className="og-btn og-btn-sm">Save rc.local</button>
              </div>
            </div>
          )}

          {owTab === "cron" && (
            <div className="space-y-2.5">
              <QueryErrorBanner title="Cron unavailable" error={cronQ.error} onRetry={() => void cronQ.refetch()} />
              <textarea value={cronText} onChange={(e) => setCronText(e.target.value)} rows={7} className="og-input font-mono text-xs" />
              <div className="flex justify-end gap-1.5">
                <button type="button" disabled={busy != null} onClick={() => void act("cron-val", () => validateAdminCron({ content: cronText }), "Crontab syntax valid", [])} className="og-btn og-btn-sm">Validate</button>
                <button type="button" disabled={busy != null} onClick={() => void act("cron-save", () => saveAdminCron({ content: cronText }), "Crontab saved", [["ow-cron"]])} className="og-btn og-btn-primary og-btn-sm">Save Crontab</button>
              </div>
            </div>
          )}

          {owTab === "proc" && (
            <div className="space-y-1.5">
              <QueryErrorBanner title="Processes unavailable" error={procQ.error} onRetry={() => void procQ.refetch()} />
              <div className="max-h-72 space-y-1 overflow-y-auto">
                {arr(procQ.data?.processes).slice(0, 30).map((p) => (
                  <div key={s(p.pid)} className="flex items-center justify-between gap-2 rounded-lg border border-rule px-2.5 py-1.5 text-xs">
                    <span className="truncate font-mono"><span className="tabular text-muted">{s(p.pid)}</span> {s(p.command ?? p.name)}</span>
                    <button type="button" disabled={busy != null} onClick={() => void act(`sig-${s(p.pid)}`, () => signalAdminProcess({ pid: Number(p.pid), signal: "TERM", starttime: Number(p.starttime ?? 0) }), `Sent SIGTERM to ${s(p.pid)}`, [["ow-proc"]])} className="og-btn og-btn-danger og-btn-sm shrink-0">TERM</button>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </InspectorSheet>
  );
}
