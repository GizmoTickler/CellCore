import { useDraft } from "../../lib/draft";
import { Button, Card, CardHeader, Field, Input, KV, KVGrid, StateWord } from "../../components/ui";
import { Actions, ApplyNote, PresetChip, Presets, type NetMutator, type NetworkLanResponse } from "./shared";

const TTL_PRESETS = [64, 65, 128];
const MTU_PRESETS = [1500, 1460, 1420, 1280];
const DNS_PRESETS: Array<{ label: string; servers: [string, string] }> = [
  { label: "Cloudflare", servers: ["1.1.1.1", "1.0.0.1"] },
  { label: "Google", servers: ["8.8.8.8", "8.8.4.4"] },
  { label: "Quad9", servers: ["9.9.9.9", "149.112.112.112"] },
];

function dnsFromOption(opt: string | undefined): string[] {
  if (!opt) return [];
  return opt
    .split(/[\s,]+/)
    .filter((t) => /^\d{1,3}(\.\d{1,3}){3}$/.test(t));
}

export function PolicyView({ d, net }: { d: NetworkLanResponse | undefined; net: NetMutator }) {
  const { busy, mutate } = net;
  // Drafts: polling (and the first load) never overwrite a field the user is editing.
  const [ttlVal, setTtlVal, ttlD] = useDraft(d?.ttl?.ttl ? String(d.ttl.ttl) : null, "65");
  const [hlVal, setHlVal, hlD] = useDraft(d?.ttl?.hl ? String(d.ttl.hl) : null, "65");
  const [mtuVal, setMtuVal, mtuD] = useDraft(d?.mtu?.value ? String(d.mtu.value) : null, "1500");
  const [dns1, setDns1, dns1D] = useDraft(d?.dns?.custom?.[0] || null, "1.1.1.1");
  const [dns2, setDns2, dns2D] = useDraft(d?.dns?.custom?.[1] || null, "8.8.8.8");
  const apply = async (tag: string, payload: Record<string, unknown>, msg: string, drafts: Array<{ reset: () => void }>) => {
    if (await mutate(tag, payload, msg)) drafts.forEach((x) => x.reset());
  };

  const ttlOn = !!d?.ttl?.enabled;
  const mtuCustom = !!d?.mtu?.enabled;
  const liveDns = dnsFromOption(d?.dns?.uciOption);
  const dnsCustom = !!d?.dns?.uciOption;

  const inRange = (v: string, lo: number, hi: number) => /^\d+$/.test(v.trim()) && Number(v) >= lo && Number(v) <= hi;
  const ttlErr = ttlVal !== "" && !inRange(ttlVal, 1, 255) ? "Enter a value from 1 to 255." : undefined;
  const hlErr = hlVal !== "" && !inRange(hlVal, 1, 255) ? "Enter a value from 1 to 255." : undefined;
  const mtuErr = mtuVal !== "" && !inRange(mtuVal, 1280, 1500) ? "Enter a value from 1280 to 1500." : undefined;

  return (
    <div>
      {/* TTL / hop limit */}
      <Card>
        <CardHeader
          title="Outgoing hop count"
          subtitle="Rewrites the hop count (TTL) on everything leaving over cellular, so traffic from LAN devices looks like it came from the gateway itself."
          meta={d ? <StateWord tone={ttlOn ? "good" : "muted"}>{ttlOn ? "Override on" : "Off"}</StateWord> : undefined}
        />
        <KVGrid cols={2}>
          <KV label="IPv4 TTL now" text={!ttlOn}>
            {ttlOn ? d?.ttl?.ttl ?? "—" : "As sent"}
          </KV>
          <KV label="IPv6 hop limit now" text={!ttlOn}>
            {ttlOn ? d?.ttl?.hl ?? "—" : "As sent"}
          </KV>
        </KVGrid>
        <Field label="IPv4 TTL" hint="1 to 255. Most plans expect 64 or 65." htmlFor="ttl-v4" edited={ttlD.dirty} error={ttlErr}>
          <Input id="ttl-v4" type="number" inputMode="numeric" min={1} max={255} value={ttlVal} onChange={(e) => setTtlVal(e.target.value)} className="font-mono" aria-invalid={!!ttlErr} aria-describedby={ttlErr ? "ttl-v4-error" : undefined} />
          <Presets>
            {TTL_PRESETS.map((v) => (
              <PresetChip
                key={v}
                active={ttlVal === String(v) && hlVal === String(v)}
                onClick={() => {
                  setTtlVal(String(v));
                  setHlVal(String(v));
                }}
              >
                {v}
              </PresetChip>
            ))}
          </Presets>
        </Field>
        <Field label="IPv6 hop limit" hint="The same setting for IPv6 traffic." htmlFor="ttl-v6" edited={hlD.dirty} error={hlErr}>
          <Input id="ttl-v6" type="number" inputMode="numeric" min={1} max={255} value={hlVal} onChange={(e) => setHlVal(e.target.value)} className="font-mono" aria-invalid={!!hlErr} aria-describedby={hlErr ? "ttl-v6-error" : undefined} />
        </Field>
        <Actions>
          <Button
            variant="primary"
            loading={busy === "ttl"}
            disabled={busy === "ttl"}
            onClick={() =>
              apply(
                "ttl",
                { action: "ttl", enabled: true, ttl: Number(ttlVal) || 65, hl: Number(hlVal) || 65 },
                "Applied TTL / Hop Limit override",
                [ttlD, hlD]
              )
            }
          >
            {ttlOn ? "Update override" : "Turn on override"}
          </Button>
          <Button variant="ghost" disabled={busy === "ttl" || !ttlOn} onClick={() => apply("ttl", { action: "ttl", enabled: false, ttl: 0, hl: 0 }, "Disabled TTL override", [ttlD, hlD])}>
            Turn off
          </Button>
        </Actions>
        <ApplyNote effect="Applies at once to the cellular interfaces; open connections are not interrupted." persist="Saved, so it comes back after a restart." />
      </Card>

      {/* MTU */}
      <Card>
        <CardHeader
          title="Largest packet size"
          subtitle="The MTU of the cellular interface. Lower it if some sites stall or a VPN misbehaves."
          meta={d ? <StateWord tone={mtuCustom ? "info" : "muted"}>{mtuCustom ? "Custom" : "Default"}</StateWord> : undefined}
        />
        <KVGrid cols={2}>
          <KV label="Size now">{d?.mtu?.value ?? 1500} bytes</KV>
        </KVGrid>
        <Field label="New size" hint="1280 to 1500 bytes." htmlFor="mtu" edited={mtuD.dirty} error={mtuErr}>
          <div className="flex items-center gap-2">
            <Input id="mtu" type="number" inputMode="numeric" min={1280} max={1500} value={mtuVal} onChange={(e) => setMtuVal(e.target.value)} className="font-mono" aria-invalid={!!mtuErr} aria-describedby={mtuErr ? "mtu-error" : undefined} />
            <span className="text-xs text-muted">bytes</span>
          </div>
          <Presets>
            {MTU_PRESETS.map((v) => (
              <PresetChip key={v} active={mtuVal === String(v)} onClick={() => setMtuVal(String(v))}>
                {v}
              </PresetChip>
            ))}
          </Presets>
        </Field>
        <Actions>
          <Button
            variant="primary"
            loading={busy === "mtu"}
            disabled={busy === "mtu"}
            onClick={() => apply("mtu", { action: "mtu", enabled: true, mtu: Number(mtuVal) || 1420 }, `Set MTU to ${mtuVal}`, [mtuD])}
          >
            Set to {mtuVal || "…"}
          </Button>
          <Button variant="ghost" disabled={busy === "mtu" || !mtuCustom} onClick={() => apply("mtu", { action: "mtu", enabled: false, mtu: 1500 }, "Reset MTU to 1500", [mtuD])}>
            Reset to 1500
          </Button>
        </Actions>
        <ApplyNote effect="Changes every cellular data interface immediately." persist="A custom size is saved and applied again at boot; Reset removes it." />
      </Card>

      {/* LAN DNS */}
      <Card>
        <CardHeader
          title="DNS for LAN devices"
          subtitle="Which name servers the gateway tells devices to use when they join the network."
          meta={d ? <StateWord tone={dnsCustom ? "good" : "muted"}>{dnsCustom ? "Custom servers" : "Carrier servers"}</StateWord> : undefined}
        />
        <KVGrid cols={2}>
          {dnsCustom ? (
            (liveDns.length ? liveDns : [d?.dns?.uciOption ?? ""]).map((s, i) => (
              <KV key={`${s}-${i}`} label={i === 0 ? "Primary now" : i === 1 ? "Secondary now" : `Server ${i + 1} now`}>
                {s}
              </KV>
            ))
          ) : (
            <KV label="Handing out now" text>
              The gateway, forwarding to the carrier
            </KV>
          )}
        </KVGrid>
        <Field label="Primary server" hint="An IPv4 address." htmlFor="dns1" edited={dns1D.dirty}>
          <Input id="dns1" value={dns1} onChange={(e) => setDns1(e.target.value)} placeholder="1.1.1.1" className="font-mono" inputMode="decimal" autoCapitalize="off" spellCheck={false} />
          <Presets>
            {DNS_PRESETS.map((p) => (
              <PresetChip
                key={p.label}
                active={dns1 === p.servers[0] && dns2 === p.servers[1]}
                onClick={() => {
                  setDns1(p.servers[0]);
                  setDns2(p.servers[1]);
                }}
              >
                {p.label}
              </PresetChip>
            ))}
          </Presets>
        </Field>
        <Field label="Secondary server" hint="Used when the primary does not answer." htmlFor="dns2" edited={dns2D.dirty}>
          <Input id="dns2" value={dns2} onChange={(e) => setDns2(e.target.value)} placeholder="8.8.8.8" className="font-mono" inputMode="decimal" autoCapitalize="off" spellCheck={false} />
        </Field>
        <Actions>
          <Button
            variant="primary"
            loading={busy === "dns"}
            disabled={busy === "dns"}
            onClick={() =>
              apply(
                "dns",
                {
                  action: "dns",
                  enabled: true,
                  nic: "lan",
                  servers: [dns1.trim(), dns2.trim()].filter(Boolean),
                },
                "Applied custom LAN DHCP DNS",
                [dns1D, dns2D]
              )
            }
          >
            Use these servers
          </Button>
          <Button variant="ghost" disabled={busy === "dns" || !dnsCustom} onClick={() => apply("dns", { action: "dns", enabled: false, nic: "lan" }, "Restored carrier DNS", [dns1D, dns2D])}>
            Go back to carrier DNS
          </Button>
        </Actions>
        <ApplyNote
          effect="Restarts the gateway's address service for a second or two. Devices switch the next time they renew their lease, or when you reconnect them."
          persist="Kept after a restart."
        />
        {d?.dhcpDnsRaw?.trim() && (
          <details className="mt-4 text-xs text-muted">
            <summary className="qm-touch inline-flex cursor-pointer select-none items-center font-[550] text-ink-2">The modem's own DNS report</summary>
            <pre className="qm-raw mt-2 whitespace-pre-wrap break-all">{d.dhcpDnsRaw.trim()}</pre>
          </details>
        )}
      </Card>
    </div>
  );
}
