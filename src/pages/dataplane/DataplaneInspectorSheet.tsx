import { useEffect, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import {
  applyCellularMbn,
  deleteCellularProfile,
  resetDataUsage,
  saveCellularProfile,
  saveDataUsage,
  saveDataUsageAlerts,
  saveNetworkLan,
} from "@/lib/api";
import { gbToBytes, quotaBytesToGbField } from "@/lib/format";
import { InspectorSheet } from "@/components/ui";
import { InlineConfirmBox } from "@/components/shell/OrbitalPrimitives";
import { useToastStore } from "@/stores/toast-store";

export type DataplaneSheetMode = "profile" | "lan" | "usage";

type Rec = Record<string, unknown>;
const s = (v: unknown, fb = ""): string => (typeof v === "string" ? v : v != null ? String(v) : fb);

export function DataplaneInspectorSheet({
  open,
  mode,
  profile,
  lanData,
  usageData,
  onClose,
}: {
  open: boolean;
  mode: DataplaneSheetMode;
  profile: Rec | null;
  lanData: Rec;
  usageData: Rec;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const push = useToastStore((st) => st.push);
  const [busy, setBusy] = useState(false);
  const [confirmReset, setConfirmReset] = useState(false);
  const [confirmPhrase, setConfirmPhrase] = useState("");

  // Profile fields
  const [cid, setCid] = useState("1");
  const [apn, setApn] = useState("");
  const [pdpType, setPdpType] = useState("IPV4V6");
  const [auth, setAuth] = useState("none");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [mbnName, setMbnName] = useState("");

  // LAN / IPPT / DMZ fields
  const [lanIp, setLanIp] = useState("");
  const [lanMask, setLanMask] = useState("255.255.255.0");
  const [ippt, setIppt] = useState(false);
  const [ipptMac, setIpptMac] = useState("");
  const [dmzIp, setDmzIp] = useState("");
  const [dhcpStart, setDhcpStart] = useState("100");
  const [dhcpLimit, setDhcpLimit] = useState("150");

  // Data usage fields
  const [cycleDay, setCycleDay] = useState("1");
  const [quotaGb, setQuotaGb] = useState("");
  const [warnPct, setWarnPct] = useState("80");
  const [alertsEnabled, setAlertsEnabled] = useState(true);

  useEffect(() => {
    if (!open) return;
    setConfirmReset(false);
    setConfirmPhrase("");
    if (mode === "profile") {
      setCid(s(profile?.cid ?? profile?.index, "1"));
      setApn(s(profile?.apn));
      setPdpType(s(profile?.pdpType ?? profile?.ipType, "IPV4V6"));
      setAuth(s(profile?.auth, "none"));
      setUsername(s(profile?.username));
      setPassword("");
      setMbnName(s(profile?.mbn));
    } else if (mode === "lan") {
      setLanIp(s(lanData.ipaddr ?? lanData.ip, "192.168.225.1"));
      setLanMask(s(lanData.netmask, "255.255.255.0"));
      setIppt(Boolean(lanData.ippt));
      setIpptMac(s(lanData.ipptMac));
      setDmzIp(s(lanData.dmzIp ?? lanData.dmzHost));
      setDhcpStart(s(lanData.dhcpStart, "100"));
      setDhcpLimit(s(lanData.dhcpLimit, "150"));
    } else if (mode === "usage") {
      setCycleDay(s(usageData.billingCycleDay, "1"));
      const q = quotaBytesToGbField(typeof usageData.quotaBytes === "number" ? usageData.quotaBytes : null);
      setQuotaGb(q.gb != null ? String(q.gb) : "");
      setWarnPct(s(usageData.alertThresholdPct ?? usageData.warnPct, "80"));
      setAlertsEnabled(usageData.alertsEnabled !== false);
    }
  }, [open, mode, profile, lanData, usageData]);

  const run = async (fn: () => Promise<unknown>, okMsg: string, keys: string[][], closeAfter = true) => {
    setBusy(true);
    try {
      await fn();
      push(okMsg, "success");
      for (const k of keys) void qc.invalidateQueries({ queryKey: k });
      if (closeAfter) onClose();
    } catch (e) {
      push("Save failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const title =
    mode === "profile"
      ? profile
        ? `Edit APN Profile #${cid}`
        : "Add APN Profile"
      : mode === "lan"
        ? "LAN, IP Passthrough & DMZ"
        : "Data Usage & Quota Alerts";

  return (
    <InspectorSheet open={open} onClose={onClose} title={title} subtitle="Changes apply directly to the CellCore daemon">
      {mode === "profile" && (
        <div className="space-y-3">
          <div className="grid grid-cols-2 gap-2.5">
            <label className="space-y-1 text-xs">
              <span className="text-muted">Context ID (CID)</span>
              <input value={cid} onChange={(e) => setCid(e.target.value)} className="og-input font-mono tabular" />
            </label>
            <label className="space-y-1 text-xs">
              <span className="text-muted">PDP Type</span>
              <select value={pdpType} onChange={(e) => setPdpType(e.target.value)} className="og-input font-mono">
                <option value="IPV4V6">IPV4V6</option>
                <option value="IP">IP (IPv4)</option>
                <option value="IPV6">IPV6</option>
              </select>
            </label>
          </div>
          <label className="block space-y-1 text-xs">
            <span className="text-muted">APN</span>
            <input value={apn} onChange={(e) => setApn(e.target.value)} placeholder="fast.t-mobile.com" className="og-input font-mono" />
          </label>
          <div className="grid grid-cols-3 gap-2">
            <label className="space-y-1 text-xs">
              <span className="text-muted">Auth</span>
              <select value={auth} onChange={(e) => setAuth(e.target.value)} className="og-input">
                <option value="none">None</option>
                <option value="pap">PAP</option>
                <option value="chap">CHAP</option>
              </select>
            </label>
            <label className="space-y-1 text-xs">
              <span className="text-muted">Username</span>
              <input value={username} onChange={(e) => setUsername(e.target.value)} className="og-input" />
            </label>
            <label className="space-y-1 text-xs">
              <span className="text-muted">Password</span>
              <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} className="og-input" />
            </label>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2 pt-2">
            {profile ? (
              <button
                type="button"
                disabled={busy}
                onClick={() =>
                  void run(
                    () => deleteCellularProfile({ id: profile.id ?? cid, cid: Number(cid) || 1 }),
                    "APN profile deleted",
                    [["cellular-profiles"], ["dataplane-profiles"]]
                  )
                }
                className="og-btn og-btn-danger og-btn-sm"
              >
                Delete Profile
              </button>
            ) : (
              <span />
            )}
            <button
              type="button"
              disabled={busy}
              onClick={() =>
                void run(
                  () =>
                    saveCellularProfile({
                      cid: Number(cid) || 1,
                      apn: apn.trim(),
                      pdpType,
                      auth,
                      username: username.trim() || undefined,
                      password: password || undefined,
                    }),
                  "APN profile saved",
                  [["cellular-profiles"], ["dataplane-profiles"]]
                )
              }
              className="og-btn og-btn-primary og-btn-sm"
            >
              {busy ? "Saving…" : "Save APN"}
            </button>
          </div>
          <div className="space-y-2 border-t border-rule pt-3">
            <div className="text-xs font-semibold text-ink">Carrier MBN Override</div>
            <div className="flex gap-2">
              <input
                value={mbnName}
                onChange={(e) => setMbnName(e.target.value)}
                placeholder="ROW_Commercial or TMO_USA"
                className="og-input font-mono"
              />
              <button
                type="button"
                disabled={busy || !mbnName.trim()}
                onClick={() =>
                  void run(() => applyCellularMbn({ mbn: mbnName.trim() }), "MBN profile applied", [["cellular-profiles"]])
                }
                className="og-btn og-btn-sm shrink-0"
              >
                Apply MBN
              </button>
            </div>
          </div>
        </div>
      )}

      {mode === "lan" && (
        <div className="space-y-3">
          <div className="grid grid-cols-2 gap-2.5">
            <label className="space-y-1 text-xs">
              <span className="text-muted">LAN IPv4</span>
              <input value={lanIp} onChange={(e) => setLanIp(e.target.value)} className="og-input font-mono" />
            </label>
            <label className="space-y-1 text-xs">
              <span className="text-muted">Netmask</span>
              <input value={lanMask} onChange={(e) => setLanMask(e.target.value)} className="og-input font-mono" />
            </label>
          </div>
          <div className="grid grid-cols-2 gap-2.5">
            <label className="space-y-1 text-xs">
              <span className="text-muted">DHCP Start</span>
              <input value={dhcpStart} onChange={(e) => setDhcpStart(e.target.value)} className="og-input font-mono tabular" />
            </label>
            <label className="space-y-1 text-xs">
              <span className="text-muted">DHCP Limit</span>
              <input value={dhcpLimit} onChange={(e) => setDhcpLimit(e.target.value)} className="og-input font-mono tabular" />
            </label>
          </div>
          <label className="flex items-center gap-2 text-xs text-ink">
            <input type="checkbox" checked={ippt} onChange={(e) => setIppt(e.target.checked)} />
            Enable Hardware IP Passthrough (IPPT)
          </label>
          {ippt && (
            <label className="block space-y-1 text-xs">
              <span className="text-muted">Passthrough Client MAC</span>
              <input
                value={ipptMac}
                onChange={(e) => setIpptMac(e.target.value)}
                placeholder="aa:bb:cc:dd:ee:ff"
                className="og-input font-mono"
              />
            </label>
          )}
          <label className="block space-y-1 text-xs">
            <span className="text-muted">DMZ Host IP (leave empty to disable)</span>
            <input value={dmzIp} onChange={(e) => setDmzIp(e.target.value)} placeholder="192.168.225.2" className="og-input font-mono" />
          </label>
          <div className="flex justify-end pt-2">
            <button
              type="button"
              disabled={busy}
              onClick={() =>
                void run(
                  () =>
                    saveNetworkLan({
                      ipaddr: lanIp.trim(),
                      netmask: lanMask.trim(),
                      dhcpStart: Number(dhcpStart) || 100,
                      dhcpLimit: Number(dhcpLimit) || 150,
                      ippt,
                      ipptMac: ipptMac.trim() || null,
                      dmzIp: dmzIp.trim() || null,
                    }),
                  "LAN configuration saved",
                  [["network-lan"], ["dataplane-status"]]
                )
              }
              className="og-btn og-btn-primary og-btn-sm"
            >
              {busy ? "Saving…" : "Save LAN / IPPT"}
            </button>
          </div>
        </div>
      )}

      {mode === "usage" && (
        <div className="space-y-3">
          <div className="grid grid-cols-2 gap-2.5">
            <label className="space-y-1 text-xs">
              <span className="text-muted">Billing Cycle Day (1-28)</span>
              <input value={cycleDay} onChange={(e) => setCycleDay(e.target.value)} className="og-input font-mono tabular" />
            </label>
            <label className="space-y-1 text-xs">
              <span className="text-muted">Monthly Quota (GB)</span>
              <input value={quotaGb} onChange={(e) => setQuotaGb(e.target.value)} placeholder="Unlimited" className="og-input font-mono tabular" />
            </label>
          </div>
          <div className="flex justify-end">
            <button
              type="button"
              disabled={busy}
              onClick={() =>
                void run(
                  () =>
                    saveDataUsage({
                      billingCycleDay: Math.max(1, Math.min(28, Number(cycleDay) || 1)),
                      quotaBytes: quotaGb.trim() ? gbToBytes(Number(quotaGb)) : null,
                    }),
                  "Data usage plan saved",
                  [["data-usage"]],
                  false
                )
              }
              className="og-btn og-btn-primary og-btn-sm"
            >
              Save Plan
            </button>
          </div>
          <div className="space-y-2 border-t border-rule pt-3">
            <label className="flex items-center gap-2 text-xs text-ink">
              <input type="checkbox" checked={alertsEnabled} onChange={(e) => setAlertsEnabled(e.target.checked)} />
              Enable Quota Threshold Alerts
            </label>
            <div className="flex items-end gap-2">
              <label className="flex-1 space-y-1 text-xs">
                <span className="text-muted">Warn Threshold (%)</span>
                <input value={warnPct} onChange={(e) => setWarnPct(e.target.value)} className="og-input font-mono tabular" />
              </label>
              <button
                type="button"
                disabled={busy}
                onClick={() =>
                  void run(
                    () => saveDataUsageAlerts({ enabled: alertsEnabled, thresholdPct: Number(warnPct) || 80 }),
                    "Usage alerts updated",
                    [["data-usage"]],
                    false
                  )
                }
                className="og-btn og-btn-sm"
              >
                Save Alerts
              </button>
            </div>
          </div>
          <div className="border-t border-rule pt-3">
            {!confirmReset ? (
              <button type="button" onClick={() => setConfirmReset(true)} className="og-btn og-btn-danger og-btn-sm">
                Reset Usage Counters
              </button>
            ) : (
              <InlineConfirmBox
                phrase="RESET-USAGE"
                value={confirmPhrase}
                onChange={setConfirmPhrase}
                label="Clear accumulated RX/TX usage history?"
                busy={busy}
                onCancel={() => setConfirmReset(false)}
                onConfirm={() =>
                  void run(() => resetDataUsage({ confirm: true }), "Usage counters cleared", [["data-usage"]])
                }
              />
            )}
          </div>
        </div>
      )}
    </InspectorSheet>
  );
}
