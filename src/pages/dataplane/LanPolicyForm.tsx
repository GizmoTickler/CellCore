import { useMemo, useState } from "react";
import { saveNetworkLan } from "@/lib/api";
import { formatLinkSpeed } from "@/lib/format";
import type { MpdnRuleView, NetworkLanView } from "@/types/cellcore";
import { CheckField, Disclosure, Panel, Rows, SelectField, TextField, withStored } from "./form";
import { intIn, rangeError, splitList, useAction, useDraft } from "./use-form";

const SPEEDS = [["10000", "10 Gb/s"], ["5000", "5 Gb/s"], ["2500", "2.5 Gb/s"], ["1000", "1 Gb/s"], ["100", "100 Mb/s"], ["10", "10 Mb/s"]] as const;
const IPV4 = /^(\d{1,3})(\.\d{1,3}){3}$/;
const MAC = /^[0-9a-f]{2}([:-][0-9a-f]{2}){5}$/i;
const REFRESH = ["network-lan"];

function toView(d: NetworkLanView) {
  const option = d.dns?.uciOption?.startsWith("6,") ? d.dns.uciOption.slice(2) : "";
  return {
    mtuOn: Boolean(d.mtu?.enabled),
    mtu: String(d.mtu?.value || 1500),
    ttlOn: Boolean(d.ttl?.enabled),
    ttl: String(d.ttl?.ttl || 65),
    hl: String(d.ttl?.hl || d.ttl?.ttl || 65),
    dns: d.dns?.custom?.join(", ") ?? splitList(option).join(", "),
    speed: d.ethLink?.currentLimit || "auto",
  };
}

export function LanPolicyForm({ data, native }: { data: NetworkLanView; native: boolean }) {
  const { busy, run } = useAction("Network change failed");
  const source = useMemo(() => toView(data), [data]);
  const { value, changedKeys, set } = useDraft(source);
  const v = value ?? source;
  const changed = (...keys: Array<keyof typeof source>) => keys.some((k) => changedKeys.includes(k));

  const supported = data.ethSupportedSpeeds ?? data.ethLink?.supportedSpeeds ?? [];
  const top = SPEEDS.find(([s]) => supported.includes(s))?.[1];
  const speedOptions = withStored(
    [["auto", top ? `Automatic (up to ${top})` : "Automatic"], ...SPEEDS.map(([s, l]) => [s, supported.length && !supported.includes(s) ? `${l} (not supported)` : l] as const)],
    v.speed
  );
  const servers = splitList(v.dns);
  const dnsError = servers.every((x) => IPV4.test(x)) ? undefined : "IPv4 addresses only, separated by commas";
  const mtuError = v.mtuOn ? rangeError(v.mtu, 1280, 1500) : undefined;
  const ttlError = v.ttlOn ? rangeError(v.ttl, 1, 255) : undefined;
  const hlError = v.ttlOn ? rangeError(v.hl, 1, 255) : undefined;

  const send = (key: string, body: Record<string, unknown>, done: string) => void run(key, () => saveNetworkLan(body), done, REFRESH);

  return (
    <Panel title="Ethernet and packet settings" aside={<span className="text-muted">Link <span className="font-mono text-ink">{formatLinkSpeed(data.ethLink?.actualSpeed)}</span></span>}>
      <div className="flex flex-wrap items-end gap-2">
        <SelectField
          className="flex-1 basis-40"
          label="Ethernet speed limit"
          value={v.speed}
          onChange={(speed) => set({ speed })}
          options={speedOptions}
          disabledValues={supported.length ? SPEEDS.map(([s]) => s).filter((s) => !supported.includes(s)) : []}
        />
        <button type="button" disabled={busy != null || !changed("speed")} onClick={() => send("speed", { action: "eth_limit", limit: v.speed }, "Ethernet speed limit saved")} className="og-btn og-btn-sm mb-0.5">
          Save speed
        </button>
      </div>

      <div className="space-y-2 border-t border-rule pt-2.5">
        <CheckField label="Override the carrier MTU" checked={v.mtuOn} onChange={(mtuOn) => set({ mtuOn })} />
        <div className="flex flex-wrap items-end gap-2">
          {v.mtuOn && <TextField className="flex-1 basis-32" label="MTU (1280 to 1500)" value={v.mtu} onChange={(mtu) => set({ mtu })} error={mtuError} numeric />}
          <button
            type="button"
            disabled={busy != null || !(changed("mtuOn") || (v.mtuOn && changed("mtu"))) || Boolean(mtuError)}
            onClick={() => send("mtu", { action: "mtu", enabled: v.mtuOn, mtu: intIn(v.mtu, 1280, 1500) ?? 1500 }, "MTU saved")}
            className="og-btn og-btn-sm mb-0.5 ml-auto"
          >
            Save MTU
          </button>
        </div>
      </div>

      <div className="space-y-2 border-t border-rule pt-2.5">
        <CheckField label="Rewrite TTL and hop limit on outgoing packets" checked={v.ttlOn} onChange={(ttlOn) => set({ ttlOn })} />
        <div className="flex flex-wrap items-end gap-2">
          {v.ttlOn && (
            <>
              <TextField className="flex-1 basis-24" label="IPv4 TTL" value={v.ttl} onChange={(ttl) => set({ ttl })} error={ttlError} numeric />
              <TextField className="flex-1 basis-24" label="IPv6 hop limit" value={v.hl} onChange={(hl) => set({ hl })} error={hlError} numeric />
            </>
          )}
          <button
            type="button"
            disabled={busy != null || !(changed("ttlOn") || (v.ttlOn && changed("ttl", "hl"))) || Boolean(ttlError ?? hlError)}
            onClick={() => send("ttl", { action: "ttl", enabled: v.ttlOn, ttl: intIn(v.ttl, 1, 255) ?? 65, hl: intIn(v.hl, 1, 255) ?? 65 }, "TTL and hop limit saved")}
            className="og-btn og-btn-sm mb-0.5 ml-auto"
          >
            Save TTL
          </button>
        </div>
      </div>

      <div className="flex flex-wrap items-end gap-2 border-t border-rule pt-2.5">
        <TextField className="flex-1 basis-48" label="DNS servers for LAN clients" value={v.dns} onChange={(dns) => set({ dns })} error={dnsError} placeholder="1.1.1.1, 9.9.9.9" hint="Empty removes the custom servers" />
        <button type="button" disabled={busy != null || servers.join() === splitList(source.dns).join() || Boolean(dnsError)} onClick={() => send("dns", { action: "dns", enabled: servers.length > 0, servers }, "LAN DNS saved")} className="og-btn og-btn-sm mb-0.5">
          Save DNS
        </button>
      </div>

      <Disclosure title="Modem passthrough rules" note={native ? "Not used in native mode" : `${(data.mpdnRules ?? []).filter(ruleInUse).length} in use`}>
        {native ? (
          <p className="text-muted">CellCore runs the data session itself, so the modem's own passthrough rules do not apply. Use IP passthrough or VLAN slices instead.</p>
        ) : (
          <MpdnRules rules={data.mpdnRules ?? []} clients={data.arpClients ?? []} busy={busy} send={send} />
        )}
      </Disclosure>

      <Disclosure title="Devices seen on the LAN" note={`${data.arpClients?.length ?? 0}`}>
        {data.arpClients?.length ? (
          <Rows items={data.arpClients.map((c) => [c.hostname ? `${c.hostname} (${c.ip})` : c.ip, c.mac] as const)} />
        ) : (
          <p className="text-muted">No devices reported.</p>
        )}
      </Disclosure>
    </Panel>
  );
}

const ruleInUse = (r: MpdnRuleView) => r.apnSlot !== 0 || r.mode !== "0";

function MpdnRules({ rules, clients, busy, send }: {
  rules: MpdnRuleView[];
  clients: NonNullable<NetworkLanView["arpClients"]>;
  busy: string | null;
  send: (key: string, body: Record<string, unknown>, done: string) => void;
}) {
  const [slot, setSlot] = useState("0");
  const [mac, setMac] = useState("");
  const macError = mac.trim() && !MAC.test(mac.trim()) ? "Six pairs, like aa:bb:cc:dd:ee:ff" : undefined;
  const current = rules.find((r) => String(r.slot) === slot && ruleInUse(r));
  return (
    <>
      <p className="text-[11px] text-muted">Each rule hands one carrier session to one device. Rule 1 uses the main session; rules 2 to 4 use VLANs 2 to 4.</p>
      <ul className="space-y-1.5">
        {[0, 1, 2, 3].map((n) => {
          const r = rules.find((x) => x.slot === n && ruleInUse(x));
          return (
            <li key={n} className="flex items-center justify-between gap-2 rounded-lg border border-rule px-2.5 py-1.5">
              <span className="min-w-0">
                <span className="text-ink">Rule {n + 1}</span>{" "}
                <span className="break-all font-mono text-muted">{r ? `${r.mac || "in use, the modem does not say by which device"}${r.vlanId ? `, VLAN ${r.vlanId}` : ""}` : "empty"}</span>
              </span>
              {r && (
                <button type="button" disabled={busy != null} aria-label={`Clear rule ${n + 1}`} onClick={() => send(`mpdn-${n}`, { action: "mpdn_rule", slot: n, mode: 0 }, `Rule ${n + 1} cleared`)} className="og-btn og-btn-ghost og-btn-sm text-bad-ink">
                  Clear
                </button>
              )}
            </li>
          );
        })}
      </ul>
      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
        <SelectField label="Rule to set" value={slot} onChange={setSlot} options={[0, 1, 2, 3].map((n) => [String(n), `Rule ${n + 1}`] as const)} />
        <TextField label="Passthrough device MAC address" value={mac} onChange={setMac} error={macError} placeholder="aa:bb:cc:dd:ee:ff" />
      </div>
      {clients.length > 0 && (
        <SelectField label="Or pick a device" value="" onChange={setMac} options={[["", "Choose a device"], ...clients.map((c) => [c.mac, `${c.hostname || c.ip} (${c.mac})`] as const)]} />
      )}
      <div className="flex justify-end">
        <button type="button" disabled={busy != null || !mac.trim() || Boolean(macError)} onClick={() => send("mpdn", { action: "mpdn_rule", slot: Number(slot), mode: 1, mac: mac.trim() }, `Rule ${Number(slot) + 1} saved`)} className="og-btn og-btn-sm">
          {current ? "Replace rule" : "Add rule"}
        </button>
      </div>
    </>
  );
}
