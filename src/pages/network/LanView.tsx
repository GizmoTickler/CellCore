import { useMemo, useState } from "react";
import { Button, Card, CardHeader, Cols, CopyButton, DataTable, EmptyState, Field, Input, KV, KVGrid, Modal, SegmentedTabs, Skeleton, StateWord, type Column } from "../../components/ui";
import { FailoverWarning } from "../../components/obs";
import type { MpdnRule } from "../../types/cellcore";
import { Actions, ApplyNote, BigFigure, PresetChip, netmaskBits, netmaskDotted, netmaskSummary, type NetMutator, type NetworkLanResponse } from "./shared";

const USBNET_MAP: Record<string, string> = {
  "0": "RMNET / QMI (0)",
  "1": "ECM (1)",
  "2": "MBIM (2)",
  "3": "RNDIS (3)",
  "5": "NCM (5)",
};

const ETH_LIMITS: Array<{ id: string; label: string; hint: string }> = [
  { id: "auto", label: "Auto", hint: "The fastest speed both ends support." },
  { id: "1000", label: "1 Gb/s", hint: "Capped at gigabit." },
  { id: "100", label: "100 Mb/s", hint: "For long or marginal cables." },
  { id: "10", label: "10 Mb/s", hint: "For legacy devices only." },
];

function ipToInt(ip: string | undefined): number | null {
  if (!ip) return null;
  const p = ip.split(".").map(Number);
  if (p.length !== 4 || p.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3];
}

/** "2500Mb/s" → ["2.5", "Gb/s"]; non-positive speeds mean no cable / no link. */
function parseSpeed(raw: string | undefined): { value: string; unit: string; up: boolean } {
  const n = Number((raw ?? "").replace(/[^0-9.-]/g, ""));
  if (!raw || !Number.isFinite(n) || n <= 0) return { value: "No link", unit: "", up: false };
  if (n >= 1000) return { value: String(Math.round((n / 1000) * 10) / 10), unit: "Gb/s", up: true };
  return { value: String(n), unit: "Mb/s", up: true };
}

function modeLabel(r: { mode: string; mac: string }): string {
  return r.mode === "1"
    ? "Ethernet passthrough"
    : r.mode === "2"
      ? "USB (RNDIS) passthrough"
      : r.mac
        ? `Mode ${r.mode}`
        : "Inactive";
}

export function LanView({ d, loading, net }: { d: NetworkLanResponse | undefined; loading: boolean; net: NetMutator }) {
  const { busy, mutate } = net;
  const [mpdnSlot, setMpdnSlot] = useState("0");
  const [mpdnMode, setMpdnMode] = useState("1");
  const [mpdnMac, setMpdnMac] = useState("");
  const [pendingEth, setPendingEth] = useState<(typeof ETH_LIMITS)[number] | null>(null);

  const usbnetCodeMatch = (d?.usbnetRaw ?? "").match(/,\s*(\d)/);
  const usbnetLabel = (usbnetCodeMatch && USBNET_MAP[usbnetCodeMatch[1]]) || "RMNET / IPA";

  const rules = d?.mpdnRules ?? [];
  const clients = d?.arpClients ?? [];
  const activeRules = rules.filter((r) => r.mode !== "0");
  const nameForMac = (mac: string) => {
    const c = clients.find((x) => x.mac.toLowerCase() === mac.toLowerCase());
    return c ? (c.hostname !== "*" ? c.hostname : c.ip) : null;
  };

  const speed = parseSpeed(d?.ethLink?.actualSpeed);
  const limit = d?.ethLink?.currentLimit ?? "auto";

  // Where the DHCP pool and the gateway sit inside the subnet, for the range strip.
  const pool = useMemo(() => {
    const lan = d?.lanIp;
    const bits = netmaskBits(lan?.netmask);
    const gw = ipToInt(lan?.gatewayIp);
    const s = ipToInt(lan?.poolStart);
    const e = ipToInt(lan?.poolEnd);
    if (bits == null || gw == null || s == null || e == null || bits < 8) return null;
    const size = 2 ** (32 - bits);
    const base = Math.floor(gw / size) * size;
    const pct = (v: number) => Math.max(0, Math.min(100, ((v - base) / (size - 1)) * 100));
    return { from: pct(s), to: pct(e), gw: pct(gw), count: e - s + 1 };
  }, [d?.lanIp]);

  const passOn = mpdnMode === "1";
  const limitOpt = ETH_LIMITS.find((o) => o.id === limit);

  const ruleColumns: Array<Column<MpdnRule>> = [
    { id: "slot", header: "Slot", num: true, width: "56px", cell: (r) => r.slot },
    { id: "mode", header: "State", cell: (r) => <StateWord tone={r.mode !== "0" ? "good" : "muted"}>{modeLabel(r)}</StateWord> },
    { id: "apn", header: "APN", num: true, priority: 2, cell: (r) => `#${r.apnSlot}` },
    {
      id: "device",
      header: "Device",
      align: "right",
      priority: 2,
      cell: (r) => {
        const name = r.mac ? nameForMac(r.mac) : null;
        return r.mac ? (
          <span className="inline-flex min-w-0 items-center justify-end gap-2">
            {name && <span className="truncate font-[550]">{name}</span>}
            <span className="qm-fig qm-fig-cell text-ink-2">{r.mac}</span>
            <CopyButton value={r.mac} />
          </span>
        ) : (
          <span className="text-muted">—</span>
        );
      },
    },
  ];

  return (
    <div>
      <Cols first>
        {/* What network the devices behind the gateway are on. */}
        <section>
          <CardHeader title="Local network" meta={`USB mode · ${usbnetLabel}`} />
          {d?.lanIp ? (
            <>
              <div className="text-xs text-muted">Gateway address</div>
              <div className="mt-1.5 flex items-center gap-2">
                <BigFigure value={d.lanIp.gatewayIp || "—"} />
                {d.lanIp.gatewayIp && <CopyButton value={d.lanIp.gatewayIp} label="Copy" />}
              </div>

              {pool && (
                <div className="mt-5" role="img" aria-label={`DHCP hands out ${pool.count.toLocaleString()} addresses, from ${d.lanIp.poolStart} to ${d.lanIp.poolEnd}`}>
                  <div className="relative h-1.5 rounded-[2px] bg-fill">
                    <div className="absolute inset-y-0 rounded-[2px] bg-accent" style={{ left: `${pool.from}%`, width: `${Math.max(1.5, pool.to - pool.from)}%` }} />
                    <div className="absolute -inset-y-1 w-0.5 bg-ink" style={{ left: `clamp(0px, calc(${pool.gw}% - 1px), calc(100% - 2px))` }} />
                  </div>
                  <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted">
                    <span className="inline-flex items-center gap-1.5">
                      <i aria-hidden className="h-3 w-0.5 bg-ink" /> Gateway
                    </span>
                    <span className="inline-flex items-center gap-1.5">
                      <i aria-hidden className="h-1.5 w-3 rounded-[2px] bg-accent" /> Handed out automatically
                    </span>
                    <span className="inline-flex items-center gap-1.5">
                      <i aria-hidden className="h-1.5 w-3 rounded-[2px] bg-fill" /> Free for fixed addresses
                    </span>
                  </div>
                </div>
              )}

              <KVGrid className="mt-4" flush>
                <KV label="Automatic addresses (DHCP)">{d.lanIp.poolStart && d.lanIp.poolEnd ? `${d.lanIp.poolStart} – ${d.lanIp.poolEnd}` : "Off"}</KV>
                <KV label="Addresses handed out">{pool ? pool.count.toLocaleString() : "—"}</KV>
                <KV label="Network size">{netmaskSummary(d.lanIp.netmask)}</KV>
                <KV label="Netmask">{netmaskDotted(d.lanIp.netmask) || "—"}</KV>
              </KVGrid>
            </>
          ) : loading ? (
            <div className="space-y-3">
              <Skeleton className="h-9 w-56" />
              <Skeleton className="h-2 w-full" />
              <Skeleton className="h-32 w-full" />
            </div>
          ) : (
            <EmptyState title="No LAN settings reported" hint="The modem did not answer with its LAN bridge settings. Refresh to ask again." />
          )}
        </section>

        {/* Ethernet PHY: the current link first, then the cap. */}
        <section>
          <CardHeader title="Ethernet port" meta={limit === "auto" ? "No cap" : `Capped at ${limitOpt?.label ?? `${limit} Mb/s`}`} />
          <div className="flex items-end justify-between gap-3">
            <div>
              <div className="text-xs text-muted">Negotiated speed</div>
              {loading && !d ? <Skeleton className="mt-1.5 h-9 w-32" /> : <BigFigure className="mt-1.5" value={speed.up ? speed.value : "—"} unit={speed.unit} />}
            </div>
            {d && <StateWord tone={speed.up ? "good" : "muted"} hollow={!speed.up}>{speed.up ? "Link up" : "No link"}</StateWord>}
          </div>

          <div className="mt-5 border-t border-rule pt-4">
            <div id="eth-cap-label" className="font-[550]">
              Speed cap
            </div>
            <p className="mb-3 mt-0.5 text-xs text-muted">The fastest speed the port offers the device on the other end of the cable.</p>
            <SegmentedTabs
              ariaLabel="Ethernet speed cap"
              stretch
              options={ETH_LIMITS.map((o) => ({ id: o.id, label: o.label }))}
              value={limit}
              onChange={(id) => {
                const opt = ETH_LIMITS.find((o) => o.id === id);
                if (opt && id !== limit && busy !== "eth") setPendingEth(opt);
              }}
            />
            {limitOpt && <p className="mt-2 text-xs text-ink-2">{limitOpt.hint}</p>}
          </div>
          <ApplyNote effect="Changing the cap renegotiates the port, so wired devices drop for a few seconds." persist="The setting is kept after a restart." />
        </section>
      </Cols>

      {/* IP passthrough: rules in force first, then the editor. */}
      <Card>
        <CardHeader
          title="IP passthrough"
          subtitle="Hands the carrier's public address straight to one device, such as your own router, instead of sharing it through the gateway."
          meta={
            d ? (
              <StateWord tone={activeRules.length > 0 ? "good" : "muted"}>{activeRules.length > 0 ? `On · ${activeRules.length} rule${activeRules.length > 1 ? "s" : ""}` : "Off"}</StateWord>
            ) : undefined
          }
        />

        {loading && !d ? (
          <Skeleton className="h-24 w-full" />
        ) : (
          <DataTable
            caption="Passthrough rules stored in the modem"
            columns={ruleColumns}
            rows={rules}
            rowKey={(r) => `${r.slot}-${r.apnSlot}`}
            empty={<EmptyState title="No passthrough rules" hint="The modem returned no rule slots. Every device shares the gateway's address." />}
          />
        )}

        <h3 className="qm-eyebrow mt-6 border-b border-rule-strong pb-2">Change a rule</h3>
        <Field label="Device" hint="Pick a device seen on the LAN, or type its hardware (MAC) address." htmlFor="mpdn-mac">
          {clients.length > 0 && (
            <div className="mb-2 flex flex-wrap gap-2">
              {clients.map((c) => (
                <PresetChip key={`${c.ip}-${c.mac}`} active={mpdnMac.toLowerCase() === c.mac.toLowerCase()} onClick={() => setMpdnMac(c.mac)}>
                  {c.hostname !== "*" ? c.hostname : c.ip}
                  <span className="qm-fig ml-2 text-muted max-sm:hidden">{c.mac}</span>
                </PresetChip>
              ))}
            </div>
          )}
          <Input id="mpdn-mac" value={mpdnMac} onChange={(e) => setMpdnMac(e.target.value)} placeholder="aa:bb:cc:dd:ee:ff" className="font-mono" autoCapitalize="off" spellCheck={false} />
        </Field>
        <Field label="Rule slot" hint="The modem stores two rules.">
          <SegmentedTabs
            ariaLabel="Rule slot"
            options={[
              { id: "0", label: "Slot 0" },
              { id: "1", label: "Slot 1" },
            ]}
            value={mpdnSlot}
            onChange={setMpdnSlot}
          />
        </Field>
        <Field label="Passthrough" hint="Off returns the device to a normal LAN address.">
          <SegmentedTabs
            ariaLabel="Passthrough"
            options={[
              { id: "1", label: "On, over Ethernet" },
              { id: "0", label: "Off" },
            ]}
            value={mpdnMode}
            onChange={setMpdnMode}
          />
        </Field>
        <Actions>
          <Button
            variant="primary"
            loading={busy === "mpdn"}
            disabled={busy === "mpdn"}
            onClick={() =>
              mutate(
                "mpdn",
                {
                  action: "mpdn_rule",
                  slot: Number(mpdnSlot),
                  mode: Number(mpdnMode),
                  mac: mpdnMac.trim() || undefined,
                },
                `Updated MPDN rule slot ${mpdnSlot}`
              )
            }
          >
            {passOn ? `Pass the public address through on slot ${mpdnSlot}` : `Turn off passthrough on slot ${mpdnSlot}`}
          </Button>
        </Actions>
        <ApplyNote
          effect="The chosen device gets the carrier address the next time it renews its lease; other devices keep using the LAN."
          persist="The rule is stored in the modem and survives restarts until you turn it off."
        />
      </Card>

      {/* Renegotiating the port drops every wired device: confirm first (DESIGN.md). */}
      <Modal open={pendingEth != null} onClose={() => setPendingEth(null)} title="Change the Ethernet speed?">
        <div className="space-y-4">
          <FailoverWarning action="Renegotiating the Ethernet port" />
          <p>
            The Ethernet port renegotiates at {pendingEth?.label === "Auto" ? "the fastest common speed" : pendingEth?.label ?? ""}. The wired link, and everything behind it including the router using
            this modem, drops for a few seconds and then reconnects.
          </p>
          <div className="flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">
            <Button variant="secondary" onClick={() => setPendingEth(null)}>
              Cancel
            </Button>
            <Button
              variant="primary"
              disabled={busy === "eth"}
              onClick={() => {
                const opt = pendingEth;
                setPendingEth(null);
                if (opt) void mutate("eth", { action: "eth_limit", limit: opt.id }, `Ethernet limit set to ${opt.id}`);
              }}
            >
              Change speed
            </Button>
          </div>
        </div>
      </Modal>
    </div>
  );
}
