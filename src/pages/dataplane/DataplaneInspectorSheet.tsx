import { useEffect, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import {
  applyCellularMbn, deleteCellularProfile, resetDataUsage, saveCellularProfile, saveDataplaneConfig,
  saveDataUsage, saveDataUsageAlerts, saveNetworkLan,
} from "@/lib/api";
import { gbToBytes, quotaBytesToGbField } from "@/lib/format";
import { InspectorSheet } from "@/components/ui";
import { InlineConfirmBox } from "@/components/shell/OrbitalPrimitives";
import { ingestRadioChange } from "@/stores/revert-store";
import { useToastStore } from "@/stores/toast-store";

export type DataplaneSheetMode = "profile" | "lan" | "usage";

type Rec = Record<string, unknown>;
const rec = (v: unknown): Rec => (v && typeof v === "object" ? (v as Rec) : {});
const s = (v: unknown, fb = ""): string => (typeof v === "string" ? v : v != null ? String(v) : fb);

const ETH_SPEED_OPTIONS = [
  ["10000", "10000baseT Full (10G)"],
  ["5000", "5000baseT Full (5G)"],
  ["2500", "2500baseT Full (2.5G)"],
  ["1000", "1000baseT Full (1G)"],
  ["100", "100baseTX Full (100M)"],
] as const;

export function DataplaneInspectorSheet({ open, mode, profile, dpConfig, lanData, usageData, onClose }: {
  open: boolean; mode: DataplaneSheetMode; profile: Rec | null; dpConfig: Rec; lanData: Rec; usageData: Rec; onClose: () => void;
}) {
  const qc = useQueryClient();
  const push = useToastStore((st) => st.push);
  const [busy, setBusy] = useState(false);
  const [confirmReset, setConfirmReset] = useState(false);
  const [confirmPhrase, setConfirmPhrase] = useState("");

  // ICCID / APN ProfileInput fields
  const [profName, setProfName] = useState("");
  const [profIccid, setProfIccid] = useState("");
  const [apn, setApn] = useState("");
  const [pdpType, setPdpType] = useState("IPV4V6");
  const [netType, setNetType] = useState("AUTO");
  const [profTtl, setProfTtl] = useState("0");
  const [mbnName, setMbnName] = useState("");

  // Native / Coexist DataplaneConfig fields
  const [dpMode, setDpMode] = useState<"coexist" | "native">("coexist");
  const [dpIface, setDpIface] = useState("rmnet_data1");
  const [dpProfileIdx, setDpProfileIdx] = useState("1");
  const [dpFamily, setDpFamily] = useState("ipv4v6");
  const [preserveIpa, setPreserveIpa] = useState(true);
  const [ipv6Share, setIpv6Share] = useState(true);
  const [manageDns, setManageDns] = useState(true);
  const [flowOffload, setFlowOffload] = useState(false);
  const [ippt, setIppt] = useState(false);
  const [ipptMac, setIpptMac] = useState("");
  const [ipptDevType, setIpptDevType] = useState("eth0");
  const [ipptVlan, setIpptVlan] = useState("0");
  const [ipptSkipNat, setIpptSkipNat] = useState(true);
  const [dmzIp, setDmzIp] = useState("");

  // NetworkMutateReq (TTL / MTU / DNS / 2.5GbE link speed) fields
  const [mtuEnabled, setMtuEnabled] = useState(false);
  const [mtuVal, setMtuVal] = useState("1500");
  const [ttlEnabled, setTtlEnabled] = useState(false);
  const [ttlVal, setTtlVal] = useState("65");
  const [customDns, setCustomDns] = useState("");
  const [ethLimit, setEthLimit] = useState("auto");

  // Data usage fields
  const [cycleDay, setCycleDay] = useState("1");
  const [quotaGb, setQuotaGb] = useState("");
  const [standbyMb, setStandbyMb] = useState("50");
  const [alertsEnabled, setAlertsEnabled] = useState(true);

  useEffect(() => {
    if (!open) return;
    setConfirmReset(false);
    setConfirmPhrase("");
    if (mode === "profile") {
      setProfName(s(profile?.name, ""));
      setProfIccid(s(profile?.iccid, ""));
      setApn(s(profile?.apn));
      setPdpType(s(profile?.pdp_type ?? profile?.pdpType ?? profile?.ipType, "IPV4V6"));
      setNetType(s(profile?.network_type ?? profile?.networkType, "AUTO"));
      setProfTtl(s(profile?.ttl, "0"));
      setMbnName(s(profile?.mbn_profile ?? profile?.mbnProfile ?? profile?.mbn));
    } else if (mode === "lan") {
      setDpMode(dpConfig.mode === "native" ? "native" : "coexist");
      setDpIface(s(dpConfig.iface, "rmnet_data1"));
      setDpProfileIdx(s(dpConfig.profileIndex, "1"));
      setDpFamily(s(dpConfig.ipFamily, "ipv4v6"));
      setPreserveIpa(dpConfig.preserveIpaOffload !== false);
      setIpv6Share(dpConfig.ipv6PrefixSharing !== false);
      setManageDns(dpConfig.manageDns !== false);
      setFlowOffload(Boolean(dpConfig.flowOffload));
      setIppt(Boolean(dpConfig.ippt));
      setIpptMac(s(dpConfig.ipptMac));
      setIpptDevType(s(dpConfig.ipptDevType, "eth0"));
      setIpptVlan(s(dpConfig.ipptVlan, "0"));
      setIpptSkipNat(dpConfig.ipptSkipNat !== false);
      setDmzIp(s(dpConfig.dmzIp));

      const mtuObj = rec(lanData.mtu);
      const ttlObj = rec(lanData.ttl);
      const ethObj = rec(lanData.ethLink);
      const dnsObj = rec(lanData.dns);
      setMtuEnabled(Boolean(mtuObj.enabled));
      setMtuVal(s(mtuObj.value, "1500"));
      setTtlEnabled(Boolean(ttlObj.enabled));
      setTtlVal(s(ttlObj.ttl, "65"));
      setEthLimit(s(ethObj.currentLimit, "auto") || "auto");
      setCustomDns(Array.isArray(dnsObj.custom) ? dnsObj.custom.map(String).join(", ") : "");
    } else if (mode === "usage") {
      setCycleDay(s(usageData.billingCycleDay, "1"));
      const q = quotaBytesToGbField(typeof usageData.quotaBytes === "number" ? usageData.quotaBytes : null);
      setQuotaGb(q.gb != null ? String(q.gb) : "");
      const alerts = rec(usageData.alerts);
      setAlertsEnabled(alerts.thresholdsEnabled !== false);
      const floorBytes = typeof alerts.standbyFloorBytes === "number" ? alerts.standbyFloorBytes : 0;
      setStandbyMb(floorBytes > 0 ? String(Math.round(floorBytes / (1024 * 1024))) : "0");
    }
  }, [open, mode, profile, dpConfig, lanData, usageData]);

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

  const ethObjLive = rec(lanData.ethLink);
  const rawSupported = Array.isArray(lanData.ethSupportedSpeeds)
    ? lanData.ethSupportedSpeeds
    : Array.isArray(ethObjLive.supportedSpeeds)
      ? ethObjLive.supportedSpeeds
      : [];
  const ethSupported = rawSupported.map(String);
  const ethMax = ethSupported.includes("10000") ? "10G" : ethSupported.includes("5000") ? "5G" : ethSupported.includes("2500") ? "2.5G" : "";
  const title = mode === "profile" ? (profile ? `Edit Profile (${s(profile.name, "APN")})` : "Add SIM / APN Profile") : mode === "lan" ? "Dataplane, IP Passthrough, DMZ & LAN Policy" : "Data Usage & Quota Alerts";

  return (
    <InspectorSheet open={open} onClose={onClose} title={title} subtitle="Changes apply directly to the CellCore daemon" widthClass="md:w-[540px] lg:w-[600px]">
      {mode === "profile" && (
        <div className="space-y-3">
          <div className="grid grid-cols-2 gap-2.5">
            <label className="space-y-1 text-xs"><span className="text-muted">Profile Name</span><input value={profName} onChange={(e) => setProfName(e.target.value)} placeholder="T-Mobile 5G" className="og-input" /></label>
            <label className="space-y-1 text-xs"><span className="text-muted">SIM ICCID (or * wildcard)</span><input value={profIccid} onChange={(e) => setProfIccid(e.target.value)} placeholder="*" className="og-input font-mono" /></label>
          </div>
          <div className="grid grid-cols-2 gap-2.5">
            <label className="space-y-1 text-xs"><span className="text-muted">APN</span><input value={apn} onChange={(e) => setApn(e.target.value)} placeholder="fast.t-mobile.com" className="og-input font-mono" /></label>
            <label className="space-y-1 text-xs">
              <span className="text-muted">PDP Type</span>
              <select value={pdpType} onChange={(e) => setPdpType(e.target.value)} className="og-input font-mono">
                <option value="IPV4V6">IPV4V6</option><option value="IPV4">IPV4</option><option value="IPV6">IPV6</option>
              </select>
            </label>
          </div>
          <div className="grid grid-cols-2 gap-2.5">
            <label className="space-y-1 text-xs">
              <span className="text-muted">Preferred RAT</span>
              <select value={netType} onChange={(e) => setNetType(e.target.value)} className="og-input font-mono">
                <option value="AUTO">AUTO</option>
                <option value="LTE:NR5G">LTE + 5G</option>
                <option value="NR5G">5G Only</option>
                <option value="LTE">LTE Only</option>
              </select>
            </label>
            <label className="space-y-1 text-xs">
              <span className="text-muted">Packet TTL Override (0 = off)</span>
              <input value={profTtl} onChange={(e) => setProfTtl(e.target.value)} className="og-input font-mono tabular" />
            </label>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2 pt-2">
            {profile && profile.index != null ? (
              <button
                type="button"
                disabled={busy}
                onClick={() =>
                  void run(() => deleteCellularProfile(Number(profile.index)), "APN profile deleted", [["cellular-profiles"], ["dataplane-profiles"]])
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
              disabled={busy || !apn.trim()}
              onClick={() =>
                void run(
                  () =>
                    saveCellularProfile({
                      ...(profile?.index != null ? { index: Number(profile.index) } : {}),
                      name: profName.trim() || apn.trim(),
                      iccid: profIccid.trim() || "*",
                      apn: apn.trim(),
                      pdpType,
                      networkType: netType,
                      ttl: profTtl.trim() || "0",
                      mbnProfile: mbnName.trim(),
                    }),
                  "APN profile saved",
                  [["cellular-profiles"], ["dataplane-profiles"]]
                )
              }
              className="og-btn og-btn-primary og-btn-sm"
            >
              {busy ? "Saving…" : "Save APN Profile"}
            </button>
          </div>
          <div className="space-y-2 border-t border-rule pt-3">
            <div className="text-xs font-semibold text-ink">Carrier MBN Override (Keep-or-Revert Trial)</div>
            <div className="flex gap-2">
              <input value={mbnName} onChange={(e) => setMbnName(e.target.value)} placeholder="ROW_Commercial or TMO_USA" className="og-input font-mono" />
              <button
                type="button"
                disabled={busy || !mbnName.trim()}
                onClick={() =>
                  void run(
                    async () => ingestRadioChange(await applyCellularMbn({ action: "select", profileName: mbnName.trim(), commitConfirm: true })),
                    "MBN trial started",
                    [["cellular-profiles"]],
                    false
                  )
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
        <div className="space-y-4">
          <div className="space-y-2.5 rounded-xl border border-rule bg-fill/40 p-3">
            <div className="text-xs font-semibold text-ink">QMI / IPAv5.5 Dataplane, IP Passthrough &amp; DMZ</div>
            <div className="grid grid-cols-2 gap-2">
              <label className="space-y-1 text-xs">
                <span className="text-muted">Dataplane Mode</span>
                <select value={dpMode} onChange={(e) => setDpMode(e.target.value as "coexist" | "native")} className="og-input font-mono">
                  <option value="coexist">coexist (QCMAP + IPA)</option>
                  <option value="native">native (Rust QMI + Netlink)</option>
                </select>
              </label>
              <label className="space-y-1 text-xs">
                <span className="text-muted">RMNET Interface</span>
                <input value={dpIface} onChange={(e) => setDpIface(e.target.value)} className="og-input font-mono" />
              </label>
            </div>
            <div className="grid grid-cols-2 gap-2">
              <label className="space-y-1 text-xs">
                <span className="text-muted">WDS Profile Index (1–24)</span>
                <input value={dpProfileIdx} onChange={(e) => setDpProfileIdx(e.target.value)} className="og-input font-mono tabular" />
              </label>
              <label className="space-y-1 text-xs">
                <span className="text-muted">IP Family</span>
                <select value={dpFamily} onChange={(e) => setDpFamily(e.target.value)} className="og-input font-mono">
                  <option value="ipv4v6">ipv4v6</option>
                  <option value="ipv4">ipv4</option>
                  <option value="ipv6">ipv6</option>
                </select>
              </label>
            </div>
            <div className="grid grid-cols-2 gap-2 text-xs text-ink">
              <label className="flex items-center gap-2"><input type="checkbox" checked={preserveIpa} onChange={(e) => setPreserveIpa(e.target.checked)} />Preserve IPAv5.5 Offload</label>
              <label className="flex items-center gap-2"><input type="checkbox" checked={ipv6Share} onChange={(e) => setIpv6Share(e.target.checked)} />IPv6 /64 SLAAC Sharing</label>
              <label className="flex items-center gap-2"><input type="checkbox" checked={manageDns} onChange={(e) => setManageDns(e.target.checked)} />Sync Bearer DNS</label>
              <label className="flex items-center gap-2"><input type="checkbox" checked={flowOffload} onChange={(e) => setFlowOffload(e.target.checked)} />nft Flowtable (non-IPA)</label>
            </div>
            <label className="flex items-center gap-2 pt-1 text-xs font-medium text-ink">
              <input type="checkbox" checked={ippt} onChange={(e) => setIppt(e.target.checked)} />
              Enable Hardware IP Passthrough (IPPT)
            </label>
            {ippt && (
              <div className="grid grid-cols-3 gap-2">
                <label className="col-span-2 space-y-1 text-xs">
                  <span className="text-muted">Downstream Router MAC</span>
                  <input value={ipptMac} onChange={(e) => setIpptMac(e.target.value)} placeholder="aa:bb:cc:dd:ee:ff" className="og-input font-mono" />
                </label>
                <label className="space-y-1 text-xs">
                  <span className="text-muted">Dev / VLAN</span>
                  <div className="flex gap-1">
                    <select value={ipptDevType} onChange={(e) => setIpptDevType(e.target.value)} className="og-input font-mono px-1.5">
                      <option value="eth0">eth0</option>
                      <option value="eth1">eth1</option>
                      <option value="any">any</option>
                    </select>
                    <input value={ipptVlan} onChange={(e) => setIpptVlan(e.target.value)} placeholder="0" className="og-input w-14 font-mono tabular" />
                  </div>
                </label>
                <label className="col-span-3 flex items-center gap-2 text-xs text-ink-2">
                  <input type="checkbox" checked={ipptSkipNat} onChange={(e) => setIpptSkipNat(e.target.checked)} />
                  Bypass masquerade NAT (keep symmetric v4/v6 TCP MSS clamp)
                </label>
              </div>
            )}
            <label className="block space-y-1 text-xs">
              <span className="text-muted">Native Routed DMZ Host IPv4 (empty disables)</span>
              <input value={dmzIp} onChange={(e) => setDmzIp(e.target.value)} placeholder="192.168.1.2" className="og-input font-mono" />
            </label>
            <div className="flex justify-end">
              <button
                type="button"
                disabled={busy}
                onClick={() =>
                  void run(
                    () =>
                      saveDataplaneConfig({
                        mode: dpMode,
                        iface: dpIface.trim() || "rmnet_data1",
                        profileIndex: Math.max(1, Math.min(24, Number(dpProfileIdx) || 1)),
                        ipFamily: dpFamily,
                        preserveIpaOffload: preserveIpa,
                        ipv6PrefixSharing: ipv6Share,
                        manageDns,
                        flowOffload,
                        ippt,
                        ipptMac: ipptMac.trim(),
                        ipptDevType,
                        ipptVlan: Math.max(0, Math.min(4094, Number(ipptVlan) || 0)),
                        ipptSkipNat,
                        dmzIp: dmzIp.trim(),
                      }),
                    "Dataplane configuration saved",
                    [["dataplane-status"], ["network-lan"]],
                    false
                  )
                }
                className="og-btn og-btn-primary og-btn-sm"
              >
                {busy ? "Applying…" : "Apply Dataplane & IPPT"}
              </button>
            </div>
          </div>

          <div className="space-y-2.5 rounded-xl border border-rule p-3">
            <div className="text-xs font-semibold text-ink">Edge LAN Policy (MTU, TTL/HL, DHCP DNS &amp; Multi-Gig Ethernet)</div>
            <div className="grid grid-cols-2 gap-2">
              <div className="flex items-center gap-1.5">
                <input type="checkbox" checked={mtuEnabled} onChange={(e) => setMtuEnabled(e.target.checked)} aria-label="Enable WAN MTU override" />
                <input value={mtuVal} onChange={(e) => setMtuVal(e.target.value)} placeholder="1500" className="og-input font-mono tabular" />
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void run(() => saveNetworkLan({ action: "mtu", enabled: mtuEnabled, mtu: Number(mtuVal) || 1500 }), "MTU policy saved", [["network-lan"]], false)}
                  className="og-btn og-btn-sm shrink-0"
                >
                  MTU
                </button>
              </div>
              <div className="flex items-center gap-1.5">
                <input type="checkbox" checked={ttlEnabled} onChange={(e) => setTtlEnabled(e.target.checked)} aria-label="Enable TTL/HL override" />
                <input value={ttlVal} onChange={(e) => setTtlVal(e.target.value)} placeholder="65" className="og-input font-mono tabular" />
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => {
                    const v = Math.max(1, Math.min(255, Number(ttlVal) || 65));
                    void run(() => saveNetworkLan({ action: "ttl", enabled: ttlEnabled, ttl: v, hl: v }), "TTL/HL saved", [["network-lan"]], false);
                  }}
                  className="og-btn og-btn-sm shrink-0"
                >
                  TTL
                </button>
              </div>
            </div>
            <div className="flex gap-1.5">
              <input value={customDns} onChange={(e) => setCustomDns(e.target.value)} placeholder="DHCP Option 6 DNS (e.g. 1.1.1.1, 9.9.9.9)" className="og-input font-mono" />
              <button
                type="button"
                disabled={busy}
                onClick={() => {
                  const servers = customDns.split(",").map((x) => x.trim()).filter(Boolean);
                  void run(() => saveNetworkLan({ action: "dns", enabled: servers.length > 0, servers }), "LAN DNS updated", [["network-lan"]], false);
                }}
                className="og-btn og-btn-sm shrink-0"
              >
                Save DNS
              </button>
            </div>
            <div className="flex items-center justify-between gap-2">
              <select aria-label="Ethernet link speed limit" value={ethLimit} onChange={(e) => setEthLimit(e.target.value)} className="og-input font-mono">
                <option value="auto">{ethMax ? `Auto-Negotiate (up to ${ethMax})` : "Multi-Gig Auto-Negotiate"}</option>
                {ETH_SPEED_OPTIONS.map(([val, lbl]) => {
                  const unsupported = ethSupported.length > 0 && !ethSupported.includes(val);
                  return (
                    <option key={val} value={val} disabled={unsupported && ethLimit !== val}>
                      {unsupported ? `${lbl} (unsupported)` : lbl}
                    </option>
                  );
                })}
              </select>
              <button
                type="button"
                disabled={busy}
                onClick={() => void run(() => saveNetworkLan({ action: "eth_limit", limit: ethLimit }), "Ethernet link cap updated", [["network-lan"]], false)}
                className="og-btn og-btn-sm shrink-0"
              >
                Apply Link Speed
              </button>
            </div>
          </div>
        </div>
      )}

      {mode === "usage" && (
        <div className="space-y-3">
          <div className="grid grid-cols-2 gap-2.5">
            <label className="space-y-1 text-xs"><span className="text-muted">Billing Cycle Day (1–28)</span><input value={cycleDay} onChange={(e) => setCycleDay(e.target.value)} className="og-input font-mono tabular" /></label>
            <label className="space-y-1 text-xs"><span className="text-muted">Monthly Quota (GB)</span><input value={quotaGb} onChange={(e) => setQuotaGb(e.target.value)} placeholder="Unlimited" className="og-input font-mono tabular" /></label>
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
                  [["data-usage"], ["data-usage-cycle"]],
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
              Enable 50 / 80 / 95 / 100% Quota Threshold Alerts
            </label>
            <div className="flex items-end gap-2">
              <label className="flex-1 space-y-1 text-xs">
                <span className="text-muted">Standby Leak Alert Floor (MiB/day, 0 = off)</span>
                <input value={standbyMb} onChange={(e) => setStandbyMb(e.target.value)} className="og-input font-mono tabular" />
              </label>
              <button
                type="button"
                disabled={busy}
                onClick={() =>
                  void run(
                    () =>
                      saveDataUsageAlerts({
                        thresholdsEnabled: alertsEnabled,
                        standbyFloorBytes: Math.max(0, Math.round((Number(standbyMb) || 0) * 1024 * 1024)),
                      }),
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
                label="Clear accumulated daily & monthly RX/TX usage history?"
                busy={busy}
                onCancel={() => setConfirmReset(false)}
                onConfirm={() => void run(() => resetDataUsage(), "Usage counters cleared", [["data-usage"], ["data-usage-cycle"]])}
              />
            )}
          </div>
        </div>
      )}
    </InspectorSheet>
  );
}
