import { useEffect, useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Search, Trash2 } from "lucide-react";
import {
  addAdminSshKey,
  completeSetup,
  deleteAdminSshKey,
  getAdminAccess,
  getAdminProcesses,
  getAdminSystem,
  getAdminTimezones,
  getMaintenance,
  getSafeMode,
  getSystemInternals,
  getSystemSettings,
  rebootSystem,
  resetSetup,
  runReconcile,
  saveAdminDropbear,
  saveAdminSystem,
  saveMaintenance,
  saveSystemSettings,
  setUsbGadget,
  signalAdminProcess,
} from "@/lib/api";
import { NO_DATA } from "@/lib/format";
import { CopyButton, InspectorSheet, QueryErrorBanner } from "@/components/ui";
import { InlineConfirmBox } from "@/components/shell/OrbitalPrimitives";
import { useReconnectStore } from "@/stores/reconnect-store";
import { useToastStore } from "@/stores/toast-store";
import { AdminAuditPanel } from "./AdminAuditPanel";
import { AdminBackupPanel } from "./AdminBackupPanel";
import { TimezoneCombobox } from "./TimezoneCombobox";

export type AdminOsSheetMode = "audit" | "backup" | "internals" | "openwrt";
type OsSub = "sys" | "ssh" | "proc";
type Rec = Record<string, unknown>;
const rec = (v: unknown): Rec => (v && typeof v === "object" ? (v as Rec) : {});
const arr = (v: unknown): Rec[] => (Array.isArray(v) ? (v as Rec[]) : []);
const s = (v: unknown, fb = ""): string => (typeof v === "string" ? v : v != null ? String(v) : fb);

const DAYS = ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"] as const;

export function AdminOsSheets({ open, mode, onClose }: { open: boolean; mode: AdminOsSheetMode; onClose: () => void }) {
  const qc = useQueryClient();
  const push = useToastStore((st) => st.push);
  const [busy, setBusy] = useState<string | null>(null);
  const [osTab, setOsTab] = useState<OsSub>("sys");

  const [confirmReboot, setConfirmReboot] = useState(false);
  const [rebootPhrase, setRebootPhrase] = useState("");
  const [schedReboot, setSchedReboot] = useState(false);
  const [schedTime, setSchedTime] = useState("04:00");
  const [schedDays, setSchedDays] = useState<string[]>(["sunday"]);
  const [tempUnit, setTempUnit] = useState("celsius");
  const [hostname, setHostname] = useState("");
  const [timezone, setTimezone] = useState("UTC");
  const [ntpEnabled, setNtpEnabled] = useState(true);
  const [sshKey, setSshKey] = useState("");
  const [procQuery, setProcQuery] = useState("");

  const intQ = useQuery({ queryKey: ["sys-internals"], queryFn: () => getSystemInternals<Rec>(), enabled: open && mode === "internals" });
  const maintQ = useQuery({ queryKey: ["sys-maint"], queryFn: () => getMaintenance<Rec>(), enabled: open && mode === "internals" });
  const safeQ = useQuery({ queryKey: ["sys-safemode"], queryFn: () => getSafeMode<Rec>(), enabled: open && mode === "internals" });
  const setQ = useQuery({ queryKey: ["sys-settings"], queryFn: () => getSystemSettings<Rec>(), enabled: open && mode === "internals" });

  const sysQ = useQuery({ queryKey: ["ow-sys"], queryFn: () => getAdminSystem(), enabled: open && mode === "openwrt" && osTab === "sys" });
  const tzQ = useQuery({ queryKey: ["ow-tz"], queryFn: () => getAdminTimezones(), enabled: open && mode === "openwrt" && osTab === "sys" });
  const accQ = useQuery({ queryKey: ["ow-acc"], queryFn: () => getAdminAccess(), enabled: open && mode === "openwrt" && osTab === "ssh" });
  const procQ = useQuery({ queryKey: ["ow-proc"], queryFn: () => getAdminProcesses<Rec>(), enabled: open && mode === "openwrt" && osTab === "proc" });

  useEffect(() => {
    if (!open) return;
    setConfirmReboot(false);
    if (maintQ.data) {
      const sr = rec(maintQ.data.scheduledReboot);
      setSchedReboot(Boolean(sr.enabled ?? maintQ.data.scheduledRebootEnabled));
      setSchedTime(s(sr.time ?? maintQ.data.scheduledRebootTime, "04:00"));
      if (Array.isArray(sr.days) && sr.days.length > 0) setSchedDays(sr.days.map(String));
    }
    if (setQ.data) setTempUnit(s(setQ.data.temperatureUnit, "celsius"));
    if (sysQ.data) {
      setHostname(s(sysQ.data.hostname));
      setTimezone(s(sysQ.data.zonename ?? sysQ.data.timezone, "UTC"));
      setNtpEnabled(sysQ.data.ntp?.enabled !== false);
    }
  }, [open, maintQ.data, setQ.data, sysQ.data]);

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

  const allProcs = arr(procQ.data?.processes);
  const filteredProcs = useMemo(() => {
    const q = procQuery.trim().toLowerCase();
    if (!q) return allProcs;
    return allProcs.filter((p) =>
      [s(p.pid), s(p.name), s(p.cmd ?? p.command), s(p.user), s(p.state)].join(" ").toLowerCase().includes(q)
    );
  }, [allProcs, procQuery]);

  const titles: Record<AdminOsSheetMode, string> = {
    audit: "Audit Log, Diagnostics & Metrics",
    backup: "Declarative JSON Config Backup & Diff-Restore",
    internals: "System Internals & Maintenance",
    openwrt: "System OS Administration",
  };

  const alertsInfo = rec(maintQ.data?.alerts);

  return (
    <InspectorSheet open={open} onClose={onClose} title={titles[mode]} widthClass="md:w-[560px] lg:w-[640px]">
      {mode === "audit" && <AdminAuditPanel open={open} />}
      {mode === "backup" && <AdminBackupPanel />}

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
            {Boolean(alertsInfo.smtpConfigured) && (
              <div className="mt-1 text-muted">SMTP Alerts: <span className="font-mono text-ink">{s(alertsInfo.recipient, "Configured")}</span></div>
            )}
          </div>
          <div className="space-y-2 rounded-xl border border-rule p-3 text-xs">
            <div className="font-semibold text-ink">Maintenance &amp; Preferences</div>
            <label className="flex items-center gap-2"><input type="checkbox" checked={schedReboot} onChange={(e) => setSchedReboot(e.target.checked)} />Scheduled Reboot</label>
            <div className="flex flex-wrap gap-1">
              {DAYS.map((d) => (
                <button
                  key={d}
                  type="button"
                  onClick={() => setSchedDays((prev) => (prev.includes(d) ? prev.filter((x) => x !== d) : [...prev, d]))}
                  className={`rounded-md border px-2 py-0.5 text-[11px] capitalize ${schedDays.includes(d) ? "border-accent bg-accent-soft text-accent-ink" : "border-rule text-muted"}`}
                >
                  {d.slice(0, 3)}
                </button>
              ))}
            </div>
            <div className="flex gap-2">
              <input value={schedTime} onChange={(e) => setSchedTime(e.target.value)} className="og-input font-mono" placeholder="04:00" />
              <button
                type="button"
                disabled={busy != null}
                onClick={() =>
                  void act(
                    "maint",
                    () => saveMaintenance({ scheduledRebootEnabled: schedReboot, scheduledRebootTime: schedTime, scheduledRebootDays: schedDays }),
                    "Maintenance saved",
                    [["sys-maint"]]
                  )
                }
                className="og-btn og-btn-sm shrink-0"
              >
                Save Schedule
              </button>
            </div>
            <div className="flex gap-2 pt-1">
              <select value={tempUnit} onChange={(e) => setTempUnit(e.target.value)} className="og-input">
                <option value="celsius">Celsius (°C)</option>
                <option value="fahrenheit">Fahrenheit (°F)</option>
              </select>
              <button type="button" disabled={busy != null} onClick={() => void act("set", () => saveSystemSettings({ temperatureUnit: tempUnit }), "Preferences saved", [["sys-settings"]])} className="og-btn og-btn-sm shrink-0">Save Units</button>
            </div>
          </div>
          <div className="border-t border-rule pt-3">
            {!confirmReboot ? (
              <button type="button" onClick={() => setConfirmReboot(true)} className="og-btn og-btn-danger og-btn-sm">Reboot Appliance</button>
            ) : (
              <InlineConfirmBox
                phrase="REBOOT-NOW"
                value={rebootPhrase}
                onChange={setRebootPhrase}
                label="Reboot the SDX75 Linux OS now?"
                busy={busy === "reboot"}
                onCancel={() => setConfirmReboot(false)}
                onConfirm={() =>
                  void act(
                    "reboot",
                    async () => {
                      await rebootSystem({ confirm: true });
                      useReconnectStore.getState().begin({
                        title: "Rebooting appliance",
                        detail: "Waiting for SDX75 Linux OS and cellcored to come back online (~75s).",
                      });
                    },
                    "Reboot initiated",
                    []
                  )
                }
              />
            )}
          </div>
        </div>
      )}

      {mode === "openwrt" && (
        <div className="space-y-4">
          <div className="flex flex-wrap gap-1 rounded-xl border border-rule bg-fill/60 p-1">
            {([["sys", "System"], ["ssh", "SSH / Keys"], ["proc", "Processes"]] as const).map(([k, lbl]) => (
              <button key={k} type="button" onClick={() => setOsTab(k)} className={`og-btn og-btn-sm flex-1 ${osTab === k ? "og-btn-primary" : "og-btn-ghost"}`}>{lbl}</button>
            ))}
          </div>

          {osTab === "sys" && (
            <div className="space-y-2.5 text-xs">
              <QueryErrorBanner title="System config unavailable" error={sysQ.error ?? tzQ.error} onRetry={() => { void sysQ.refetch(); void tzQ.refetch(); }} />
              <label className="block space-y-1">
                <span className="text-muted">Hostname</span>
                <input value={hostname} onChange={(e) => setHostname(e.target.value)} placeholder="cellcore-gw" className="og-input font-mono" />
              </label>
              <div className="space-y-1">
                <span className="block text-muted">IANA Timezone ({tzQ.data?.zones?.length ?? 0} zones)</span>
                <TimezoneCombobox value={timezone} zones={tzQ.data?.zones ?? []} onChange={setTimezone} />
              </div>
              <label className="flex items-center gap-2 text-ink">
                <input type="checkbox" checked={ntpEnabled} onChange={(e) => setNtpEnabled(e.target.checked)} />
                Enable NTP Client
              </label>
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
                        ntpServer: Boolean(sysQ.data?.ntp?.server),
                        ntpServers: sysQ.data?.ntp?.servers ?? [],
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

          {osTab === "ssh" && (
            <div className="space-y-3">
              <QueryErrorBanner title="Access config unavailable" error={accQ.error} onRetry={() => void accQ.refetch()} />
              {(accQ.data?.instances ?? []).map((inst) => {
                const pwOn = Boolean(inst.passwordAuth && inst.rootPasswordAuth);
                return (
                  <div key={inst.id} className="flex items-center justify-between rounded-lg border border-rule px-2.5 py-2 text-xs">
                    <span className="font-mono">SSH :{inst.port} ({pwOn ? "pw+key" : "key-only"})</span>
                    <button
                      type="button"
                      disabled={busy != null}
                      onClick={() =>
                        void act(
                          "db",
                          () => saveAdminDropbear({ id: inst.id, port: String(inst.port), passwordAuth: !pwOn, rootPasswordAuth: !pwOn, interface: inst.interface ?? "" }),
                          "SSH config updated",
                          [["ow-acc"]]
                        )
                      }
                      className="og-btn og-btn-sm"
                    >
                      Toggle Password Auth
                    </button>
                  </div>
                );
              })}
              <div className="flex gap-1.5">
                <input value={sshKey} onChange={(e) => setSshKey(e.target.value)} placeholder="ssh-ed25519 AAAA..." className="og-input font-mono" />
                <button type="button" disabled={busy != null || !sshKey.trim()} onClick={() => void act("ssh-add", () => addAdminSshKey({ key: sshKey.trim() }), "SSH key added", [["ow-acc"]]).then(() => setSshKey(""))} className="og-btn og-btn-primary og-btn-sm shrink-0">Add Key</button>
              </div>
              {(accQ.data?.keys ?? []).map((k) => (
                <div key={k.fingerprint || String(k.line)} className="flex items-center justify-between gap-2 rounded-lg border border-rule px-2.5 py-1.5 text-xs">
                  <span className="truncate font-mono">{k.comment || k.fingerprint}</span>
                  <div className="flex shrink-0 items-center gap-1">
                    {k.fingerprint && <CopyButton value={k.fingerprint} label="FP" />}
                    <button type="button" disabled={busy != null} onClick={() => void act(`ssh-del-${k.fingerprint}`, () => deleteAdminSshKey({ fingerprint: k.fingerprint }), "SSH key deleted", [["ow-acc"]])} className="og-btn og-btn-ghost og-btn-sm text-bad-ink" aria-label="Delete SSH key"><Trash2 className="h-3.5 w-3.5" /></button>
                  </div>
                </div>
              ))}
            </div>
          )}

          {osTab === "proc" && (
            <div className="space-y-2 text-xs">
              <QueryErrorBanner title="Processes unavailable" error={procQ.error} onRetry={() => void procQ.refetch()} />
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-ink">
                  Processes (<span className="tabular">{filteredProcs.length}</span> / <span className="tabular">{allProcs.length}</span>)
                </span>
                {Array.isArray(procQ.data?.load) && (
                  <span className="tabular font-mono text-[11px] text-muted">
                    Load: {(procQ.data.load as string[]).join(" ")}
                  </span>
                )}
              </div>
              <div className="relative flex items-center">
                <Search className="pointer-events-none absolute left-2.5 h-3.5 w-3.5 text-muted" aria-hidden />
                <input
                  value={procQuery}
                  onChange={(e) => setProcQuery(e.target.value)}
                  placeholder="Filter by PID, command, user…"
                  className="og-input pl-8 font-mono text-xs"
                />
              </div>
              <div className="max-h-96 space-y-1 overflow-y-auto">
                {filteredProcs.map((p) => {
                  const cmdText = s(p.cmd ?? p.command) || s(p.name);
                  const copyVal = `${s(p.pid)} ${cmdText}`.trim();
                  return (
                    <div key={s(p.pid)} className="flex items-center justify-between gap-2 rounded-lg border border-rule px-2.5 py-1.5">
                      <div className="min-w-0 flex-1">
                        <div className="truncate font-mono text-ink" title={cmdText}>
                          <span className="tabular text-muted">{s(p.pid)}</span> {cmdText}
                        </div>
                        <div className="tabular font-mono text-[10px] text-muted">
                          {s(p.user, "root")} · CPU {s(p.cpu, "0")}% · RSS {s(p.rssKb, "0")} KiB
                        </div>
                      </div>
                      <div className="flex shrink-0 items-center gap-1">
                        <CopyButton value={copyVal} label="PID" />
                        <button
                          type="button"
                          disabled={busy != null || p.guard === "blocked"}
                          onClick={() =>
                            void act(
                              `sig-${s(p.pid)}`,
                              () => signalAdminProcess({ pid: Number(p.pid), signal: "TERM", starttime: Number(p.starttime ?? 0) }),
                              `Sent SIGTERM to ${s(p.pid)}`,
                              [["ow-proc"]]
                            )
                          }
                          className="og-btn og-btn-danger og-btn-sm"
                        >
                          TERM
                        </button>
                      </div>
                    </div>
                  );
                })}
                {filteredProcs.length === 0 && (
                  <div className="rounded-lg border border-rule bg-fill/40 p-3 text-center text-muted">
                    No matching processes.
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      )}
    </InspectorSheet>
  );
}
