import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Pin, Plus, RotateCcw } from "lucide-react";
import {
  deleteLanReservation, getDataplaneLan, promoteLanLease, resetIpptLearnedMac, saveDataplaneLan, upsertLanReservation,
  type DhcpReservation, type LanNetworkConfig, type LanResponse,
} from "@/lib/api";
import { formatDateTime, NO_DATA } from "@/lib/format";
import { QueryErrorBanner } from "@/components/ui";
import { StatusPill } from "@/components/shell/OrbitalPrimitives";
import { EntryFormActions, EntryRow } from "./EntryRow";
import { CheckField, Disclosure, Panel, Rows, TextField } from "./form";
import { answerNotes, intIn, rangeError, splitList, useAction, useDraft } from "./use-form";

const REFRESH = ["dataplane-lan", "network-lan", "dataplane-status"];
const MAC = /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/i;

function toView(c: LanNetworkConfig) {
  return {
    lanIface: c.lanIface, lanIp: c.lanIp, lanPrefix: String(c.lanPrefix), dns: c.dnsServers.join(", "),
    dhcpOn: c.dhcp.enabled, startIp: c.dhcp.startIp, endIp: c.dhcp.endIp, lease: String(c.dhcp.leaseSecs), dhcpDns: c.dhcp.dnsServers.join(", "), domain: c.dhcp.domain,
    ipptOn: c.ippt.enabled, ipptMac: c.ippt.mac, ipptLease: String(c.ippt.leaseSecs),
  };
}

const DNS_SOURCE = { configured: "from these settings", carrier: "from the carrier", none: "" } as const;

function DhcpServerStatus({ server, on }: { server: LanResponse["server"]; on: boolean }) {
  if (!on) {
    return server.dnsmasqKeptBecause.length === 0 ? null : (
      <div className="rounded-lg border border-rule bg-raised/60 px-2.5 py-1.5 text-muted">
        <p>dnsmasq keeps serving the LAN because it has settings CellCore cannot take over:</p>
        <ul className="mt-1 list-disc space-y-0.5 pl-4">
          {server.dnsmasqKeptBecause.map((w) => <li key={w} className="break-words">{w}</li>)}
        </ul>
      </div>
    );
  }
  const dns = server.dnsServers.length ? `${server.dnsServers.join(", ")} ${DNS_SOURCE[server.dnsSource]}`.trim() : "None known yet";
  return (
    <Rows
      items={[
        ["Address server", server.serving ? "Running" : "Not running"],
        ["DNS servers given to devices", dns],
        ["Addresses skipped because they were in use", String(server.conflicts)],
      ]}
    />
  );
}

export function LanDhcpPanel() {
  const { busy, run } = useAction("LAN change failed");
  const lanQ = useQuery({ queryKey: ["dataplane-lan"], queryFn: getDataplaneLan, refetchInterval: 30_000 });
  const cfg = lanQ.data?.config;
  const source = useMemo(() => (cfg ? toView(cfg) : null), [cfg]);
  const { value: v, dirty, set, reset } = useDraft(source);
  const [res, setRes] = useState<DhcpReservation | null>(null);

  if (!cfg || !v) {
    return lanQ.error ? (
      <QueryErrorBanner title="LAN settings unavailable" error={lanQ.error} onRetry={() => void lanQ.refetch()} />
    ) : (
      <p className="text-xs text-muted">Loading LAN settings…</p>
    );
  }

  const errors = {
    prefix: rangeError(v.lanPrefix, 8, 30),
    lease: v.dhcpOn ? rangeError(v.lease, 60, 4_294_967_295) : undefined,
    ipptLease: v.ipptOn ? rangeError(v.ipptLease, 60, 120) : undefined,
    ipptMac: v.ipptMac.trim() && !/^auto$/i.test(v.ipptMac.trim()) && !MAC.test(v.ipptMac.trim()) ? "auto, or six pairs like aa:bb:cc:dd:ee:ff" : undefined,
  };
  const invalid = Object.values(errors).some(Boolean);
  const moved = v.lanIp.trim() !== cfg.lanIp || v.lanIface.trim() !== cfg.lanIface || v.lanPrefix.trim() !== String(cfg.lanPrefix);

  const save = () => {
    const body: LanNetworkConfig = {
      ...cfg,
      lanIface: v.lanIface.trim(),
      lanIp: v.lanIp.trim(),
      lanPrefix: intIn(v.lanPrefix, 8, 30) ?? cfg.lanPrefix,
      dnsServers: splitList(v.dns),
      dhcp: { ...cfg.dhcp, enabled: v.dhcpOn, startIp: v.startIp.trim(), endIp: v.endIp.trim(), leaseSecs: intIn(v.lease, 60, 4_294_967_295) ?? cfg.dhcp.leaseSecs, dnsServers: splitList(v.dhcpDns), domain: v.domain.trim() },
      ippt: { ...cfg.ippt, enabled: v.ipptOn, mac: v.ipptMac.trim() || "auto", leaseSecs: intIn(v.ipptLease, 60, 120) ?? cfg.ippt.leaseSecs },
    };
    void run(
      "save",
      () => saveDataplaneLan(body),
      (r) => {
        const notes = answerNotes(r, "notes");
        const problem = notes.some((n) => /warning|failed/i.test(n));
        return { title: "LAN settings saved", detail: notes.join(". ") || undefined, tone: problem ? "info" : "success" };
      },
      REFRESH,
      reset
    );
  };

  const ippt = lanQ.data?.ipptStatus;
  const server = lanQ.data?.server;
  const leases = lanQ.data?.leases ?? [];
  const reservations = cfg.dhcp.reservations;

  return (
    <div className="space-y-3 text-xs">
      <QueryErrorBanner title="LAN settings could not be refreshed" error={lanQ.error} onRetry={() => void lanQ.refetch()} />

      <Panel title="Gateway address">
        <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3">
          <TextField label="LAN IPv4 address" value={v.lanIp} onChange={(lanIp) => set({ lanIp })} />
          <TextField label="Prefix length" value={v.lanPrefix} onChange={(lanPrefix) => set({ lanPrefix })} error={errors.prefix} hint="24 is 255.255.255.0" numeric />
          <TextField label="LAN interface" value={v.lanIface} onChange={(lanIface) => set({ lanIface })} hint="IPv6 and passthrough always use br-lan" />
          <TextField className="col-span-2 sm:col-span-3" label="DNS servers for the gateway's LAN" value={v.dns} onChange={(dns) => set({ dns })} placeholder="1.1.1.1, 9.9.9.9" hint="IPv4 and IPv6. Handed out after the DHCP servers below. With neither, devices use the carrier's." />
        </div>
        {moved && <p className="rounded-lg border border-warn/40 bg-warn-soft px-2.5 py-1.5 text-warn-ink">The new address is added beside the old one, and this console answers at both. Devices use the new one after they renew their lease.</p>}
      </Panel>

      <Panel title="DHCP">
        <CheckField
          label="CellCore hands out addresses on the LAN"
          hint={server?.dnsmasqInstalled ? "Replaces dnsmasq. Switch it off to use dnsmasq again, which also answers DNS and local names." : undefined}
          checked={v.dhcpOn}
          onChange={(dhcpOn) => set({ dhcpOn })}
        />
        {!cfg.dhcp.enabled && !cfg.ippt.enabled && (
          <p className="text-muted">
            {server?.dnsmasqInstalled ? "dnsmasq serves the LAN now, so" : "While this is off,"} the DNS servers, leases and reservations on this page have no effect.
          </p>
        )}
        {server && <DhcpServerStatus server={server} on={cfg.dhcp.enabled || cfg.ippt.enabled} />}
        {v.dhcpOn && (
          <div className="grid grid-cols-2 gap-2.5">
            <TextField label="First address" value={v.startIp} onChange={(startIp) => set({ startIp })} />
            <TextField label="Last address" value={v.endIp} onChange={(endIp) => set({ endIp })} />
            <TextField label="Lease time (seconds)" value={v.lease} onChange={(lease) => set({ lease })} error={errors.lease} numeric />
            <TextField label="Domain" value={v.domain} onChange={(domain) => set({ domain })} />
            <TextField className="col-span-2" label="DNS servers for DHCP clients" value={v.dhcpDns} onChange={(dhcpDns) => set({ dhcpDns })} placeholder="1.1.1.1, 2606:4700:4700::1111" />
          </div>
        )}
      </Panel>

      <Disclosure title="IP passthrough" note={ippt ? (ippt.enabled ? "On" : "Off") : NO_DATA} open={cfg.ippt.enabled}>
        <CheckField label="Give the carrier address to one device" checked={v.ipptOn} onChange={(ipptOn) => set({ ipptOn })} />
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
          <TextField label="Passthrough device MAC" value={v.ipptMac} onChange={(ipptMac) => set({ ipptMac })} error={errors.ipptMac} hint="auto learns the first device that asks" />
          <TextField label="Passthrough lease (seconds)" value={v.ipptLease} onChange={(ipptLease) => set({ ipptLease })} error={errors.ipptLease} numeric />
        </div>
        <p className="text-xs text-muted">The gateway then has no IPv4 internet access of its own. Its own checks, speed tests and VPN connections use IPv6.</p>
        <Rows items={[["Carrier IPv4 address", ippt?.wanIpv4Held ? `${ippt.wanIpv4} (kept while the link is down)` : ippt?.wanIpv4], ["Learned device", ippt?.learnedMac]]} />
        <div className="flex justify-end">
          <button type="button" disabled={busy != null || !ippt?.learnedMac} onClick={() => void run("reset-mac", resetIpptLearnedMac, "Learned device cleared", REFRESH)} className="og-btn og-btn-sm">
            <RotateCcw className="h-3.5 w-3.5" aria-hidden /> Forget learned device
          </button>
        </div>
      </Disclosure>

      <div className="flex justify-end gap-1.5">
        {dirty && <button type="button" disabled={busy != null} onClick={reset} className="og-btn og-btn-ghost og-btn-sm">Discard</button>}
        <button type="button" disabled={busy != null || !dirty || invalid} onClick={save} className="og-btn og-btn-primary og-btn-sm">{busy === "save" ? "Saving…" : "Save LAN settings"}</button>
      </div>

      <Panel title={`Active leases (${leases.length})`}>
        {leases.length === 0 ? (
          <p className="text-muted">No active leases.</p>
        ) : (
          <ul className="space-y-1.5">
            {leases.map((l) => {
              const pinned = reservations.some((r) => r.mac.toLowerCase() === l.mac.toLowerCase());
              return (
                <li key={l.mac} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-rule bg-raised/60 px-2.5 py-1.5">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="break-all text-ink">{l.hostname || "Unnamed device"}</span>
                      {l.ippt && <StatusPill tone="accent">Passthrough</StatusPill>}
                      {pinned && <StatusPill>Reserved</StatusPill>}
                    </div>
                    <div className="font-mono text-[11px] text-muted">{l.ip} · {l.mac}</div>
                    <div className="text-[11px] text-muted">Until {formatDateTime(l.expiresAt)}</div>
                  </div>
                  {!l.ippt && !pinned && (
                    <button type="button" disabled={busy != null} aria-label={`Reserve ${l.ip} for ${l.hostname || l.mac}`} onClick={() => void run(`pin-${l.mac}`, () => promoteLanLease({ mac: l.mac, hostname: l.hostname || undefined }), `${l.ip} reserved`, REFRESH)} className="og-btn og-btn-sm">
                      <Pin className="h-3 w-3" aria-hidden /> Reserve
                    </button>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </Panel>

      <Panel
        title={`Reserved addresses (${reservations.length})`}
        aside={!res && <button type="button" onClick={() => setRes({ id: "", mac: "", ip: "", hostname: "" })} className="og-btn og-btn-sm"><Plus className="h-3.5 w-3.5" aria-hidden />Add reservation</button>}
      >
        {res && (
          <div className="space-y-2.5 rounded-xl border border-accent/40 bg-raised/60 p-2.5">
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
              <TextField label="MAC address" value={res.mac} onChange={(mac) => setRes({ ...res, mac })} error={res.mac.trim() && !MAC.test(res.mac.trim()) ? "Six pairs, like aa:bb:cc:dd:ee:ff" : undefined} placeholder="aa:bb:cc:dd:ee:ff" />
              <TextField label="Reserved IPv4 address" value={res.ip} onChange={(ip) => setRes({ ...res, ip })} placeholder="192.168.1.50" />
              <TextField label="Host name" value={res.hostname} onChange={(hostname) => setRes({ ...res, hostname })} />
            </div>
            <EntryFormActions
              busy={busy != null}
              disabled={!MAC.test(res.mac.trim()) || !res.ip.trim()}
              saveLabel={res.id ? "Save reservation" : "Add reservation"}
              onCancel={() => setRes(null)}
              onSave={() => void run("res", () => upsertLanReservation({ id: res.id || `res-${res.mac.trim().toLowerCase().replace(/:/g, "")}`, mac: res.mac.trim(), ip: res.ip.trim(), hostname: res.hostname.trim() }), "Reservation saved", REFRESH, () => setRes(null))}
            />
          </div>
        )}
        {reservations.length === 0 ? (
          <p className="text-muted">None yet.</p>
        ) : (
          <ul className="space-y-1.5">
            {reservations.map((r) => (
              <EntryRow
                key={r.id}
                name={r.hostname || r.ip}
                detail={`${r.ip} · ${r.mac}`}
                busy={busy != null}
                onEdit={() => setRes(r)}
                onDelete={() => void run("del-res", () => deleteLanReservation(r.id), "Reservation deleted", REFRESH, () => setRes((cur) => (cur?.id === r.id ? null : cur)))}
              />
            ))}
          </ul>
        )}
      </Panel>
    </div>
  );
}
