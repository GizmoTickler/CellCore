import { useState } from "react";
import { installWarp, removeWarp, saveWarpPolicy, setWarpConnection } from "@/lib/api";
import { Callout } from "@/components/ui";
import { formatAgo, formatBytes, formatDuration } from "@/lib/format";
import { CheckField, DangerAction, Disclosure, Facts, Section, SelectField, TextField, Warnings } from "./parts";
import type { WarpView } from "./types";
import { useEdits, useTunnelAction, WARP_ACCOUNT_KEY, WARP_KEY, warpAnswers } from "./use-tunnels";
import { WarpAccountSection } from "./WarpAccountSection";

const IPV6_MODE: Record<string, string> = { off: "Off", tunnel: "Through WARP", block_leak: "Blocked (no tunnel address)" };
const outside = (v: string, min: number, max: number) => !/^\d+$/.test(v.trim()) || Number(v) < min || Number(v) > max;

export function WarpSheet({ data }: { data: WarpView }) {
  const { busy, run } = useTunnelAction();
  const { interface: iface, policy, account } = data;
  const [deleteAccount, setDeleteAccount] = useState(false);
  const net = useEdits({
    mtu: String(iface.mtu),
    keepalive: String(iface.keepalive),
    endpoint: iface.endpointOverride ?? "",
    autostart: iface.autostart,
    lanDevice: policy.lanDevice,
  });
  const mode = useEdits<{ mode: string }>({ mode: policy.mode });
  const errors = {
    mtu: outside(net.form.mtu, 1280, 1420) ? "Enter 1280 to 1420." : undefined,
    keepalive: outside(net.form.keepalive, 10, 120) ? "Enter 10 to 120 seconds." : undefined,
    lanDevice: /^[A-Za-z0-9_.][A-Za-z0-9_.-]{0,14}$/.test(net.form.lanDevice.trim()) ? undefined : "Enter an interface name such as br-lan.",
  };
  const invalid = Object.values(errors).some(Boolean);

  async function applyInterface() {
    const sent = { ...net.changed };
    const body: Record<string, unknown> = { ...sent };
    if (sent.mtu !== undefined) body.mtu = Number(sent.mtu);
    if (sent.keepalive !== undefined) body.keepalive = Number(sent.keepalive);
    if (sent.endpoint !== undefined) body.endpoint = sent.endpoint.trim();
    if (sent.lanDevice !== undefined) body.lanDevice = sent.lanDevice.trim();
    const res = await run("iface", () => installWarp(body), iface.installed ? "WARP interface updated" : "WARP interface installed", [WARP_KEY]);
    if (res) net.settle(sent);
  }

  async function applyMode() {
    const sent = { ...mode.changed };
    const res = await run(
      "policy",
      () => saveWarpPolicy({ mode: mode.form.mode }),
      (r) => (typeof r.warning === "string" ? r.warning : "WARP routing saved"),
      [WARP_KEY]
    );
    if (res) mode.settle(sent);
  }

  return (
    <div className="space-y-4">
      <Warnings items={data.warnings} />
      {policy.lastError && (
        <Callout tone="bad" title="Last WARP error">
          {policy.lastError}
        </Callout>
      )}
      {!data.tools.kernelModule && <Callout tone="warn">The WireGuard kernel module is not available, so the tunnel cannot start.</Callout>}

      <Section title="Status">
        <Facts
          rows={[
            ["Tunnel", !iface.installed ? "Not installed" : !iface.up ? "Down" : warpAnswers(data) ? "Up" : "Up, but Cloudflare does not answer"],
            ["Last handshake", formatAgo(iface.handshakeAge)],
            ["Connected endpoint", iface.endpoint],
            ["Received", formatBytes(iface.rxBytes)],
            ["Sent", formatBytes(iface.txBytes)],
            ["IPv6", IPV6_MODE[policy.ipv6Mode] ?? policy.ipv6Mode],
            ["Fallbacks to cellular", policy.failbacks],
          ]}
        />
        <button
          type="button"
          disabled={busy != null || !iface.installed}
          onClick={() => void run("conn", () => setWarpConnection({ action: iface.up ? "down" : "up" }), iface.up ? "WARP disconnected" : "WARP connected", [WARP_KEY])}
          className={`og-btn og-btn-sm ${iface.up ? "" : "og-btn-primary"}`}
        >
          {iface.up ? "Disconnect" : "Connect"}
        </button>
      </Section>

      <WarpAccountSection data={data} busy={busy} run={run} />

      <Section title={iface.installed ? "Interface" : "Install the interface"}>
        {!account.kind && <p className="text-xs text-muted">Register a device or join a team first.</p>}
        <CheckField
          label="Connect at boot"
          hint="Applying these settings also connects the tunnel when this is on. A tunnel that is up takes them at once."
          checked={net.form.autostart}
          onChange={(v) => net.set("autostart", v)}
        />
        <Disclosure title="Advanced options" forceOpen={invalid}>
          <div className="grid grid-cols-2 gap-2.5">
            <TextField label="MTU" inputMode="numeric" value={net.form.mtu} onChange={(v) => net.set("mtu", v)} error={errors.mtu} hint="1280 to 1420" />
            <TextField label="Keepalive (seconds)" inputMode="numeric" value={net.form.keepalive} onChange={(v) => net.set("keepalive", v)} error={errors.keepalive} hint="10 to 120" />
          </div>
          <TextField
            label="Endpoint override"
            value={net.form.endpoint}
            onChange={(v) => net.set("endpoint", v)}
            placeholder="engage.cloudflareclient.com:2408"
            hint="host:port. Empty uses the endpoint from the WARP profile."
          />
          <TextField label="LAN interface" value={net.form.lanDevice} onChange={(v) => net.set("lanDevice", v)} error={errors.lanDevice} hint="The bridge whose traffic LAN mode routes, normally br-lan." />
        </Disclosure>
        <div className="flex justify-end">
          <button
            type="button"
            disabled={busy != null || !account.kind || invalid || (iface.installed && !net.dirty)}
            onClick={() => void applyInterface()}
            className="og-btn og-btn-primary og-btn-sm"
          >
            {busy === "iface" ? "Applying…" : iface.installed ? "Apply" : "Install"}
          </button>
        </div>
      </Section>

      <Section title="Routing">
        <SelectField
          label="Traffic sent through WARP"
          value={mode.form.mode}
          onChange={(v) => mode.set("mode", v)}
          options={[["off", "None"], ["modem", "This gateway's own traffic"], ["lan", "Gateway and LAN traffic"]]}
          hint={`If the tunnel fails, traffic returns to the cellular path after ${formatDuration(policy.staleSecs)} without a handshake.`}
        />
        <div className="flex justify-end">
          <button type="button" disabled={busy != null || !mode.dirty} onClick={() => void applyMode()} className="og-btn og-btn-primary og-btn-sm">
            {busy === "policy" ? "Saving…" : "Save routing"}
          </button>
        </div>
        {policy.rules.length > 0 && (
          <Disclosure title={`Active routing rules (${policy.rules.length})`}>
            <ul className="space-y-1 font-mono text-[11px] text-ink-2">
              {policy.rules.map((r, i) => (
                <li key={i} className="break-words">
                  {r.pref}: {r.rule}
                </li>
              ))}
            </ul>
          </Disclosure>
        )}
      </Section>

      {(iface.installed || account.kind) && (
        <DangerAction
          label="Remove WARP"
          confirmLabel="Remove WARP"
          description="Removes the WARP interface and its routing rules. Traffic goes back to the plain cellular path."
          busy={busy === "remove"}
          onConfirm={() => run("remove", () => removeWarp({ deleteAccount }), "WARP removed", [WARP_KEY, WARP_ACCOUNT_KEY])}
        >
          <CheckField
            label="Also delete the account"
            hint="Deletes the registration and its keys. You must register or enroll again to use WARP."
            checked={deleteAccount}
            onChange={setDeleteAccount}
          />
        </DangerAction>
      )}
    </div>
  );
}
