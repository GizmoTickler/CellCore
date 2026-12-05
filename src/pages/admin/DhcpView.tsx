import { useMemo, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Plus } from "lucide-react";
import { formatDuration } from "../../lib/utils";
import { useDraft } from "../../lib/draft";
import { Badge, Button, Card, CardHeader, DataTable, EmptyState, Field, Input, Modal, SaveBar, Skeleton, Switch, type Column } from "../../components/ui";
import { useToastStore } from "../../stores/toast-store";
import { DialogFooter, LoadError, StackField, adminSend, errText, useAdmin, useGuarded } from "./shared";

interface Host {
  id: string;
  name: string;
  macs: string[];
  ip: string;
  leasetime: string;
  dns: boolean;
}
interface Lease {
  expires: number;
  mac: string;
  ip: string;
  hostname: string | null;
}
interface DomainHost {
  id: string;
  name: string;
  ip: string;
}
interface DhcpResp {
  hosts: Host[];
  domains?: DomainHost[];
  leases: Lease[];
  now: number;
  dnsmasq: { id: string; options: Record<string, string | string[]> }[];
  editableFlags: string[];
  pools: { id: string; interface: string; ignore: boolean; start: string | null; limit: string | null; leasetime: string | null }[];
  lanSubnet: string | null;
}

const FLAG: Record<string, [string, string]> = {
  domainneeded: ["Keep plain names local", "A name without a dot, such as nas, is never sent to the internet's DNS servers."],
  boguspriv: ["Keep private address lookups local", "Reverse lookups for private addresses are not sent upstream."],
  rebind_protection: ["Rebind protection", "Drops answers from the internet that point at private addresses, a known attack on home networks."],
  rebind_localhost: ["Allow answers that point at this device", "An exception to rebind protection for 127.0.0.0/8, which some block lists use."],
  localise_queries: ["Answer by network", "When a name has several addresses, answer with the one on the asking device's network."],
  expandhosts: ["Add the local domain to names", "nas also answers as nas.lan."],
  authoritative: ["Only DHCP server on this network", "Lets devices get an address faster. Turn off if another DHCP server shares the network."],
  logqueries: ["Log every DNS query", "For troubleshooting. It fills the system log quickly."],
};

interface HostForm {
  id?: string;
  name: string;
  mac: string;
  ip: string;
  leasetime: string;
  dns: boolean;
}

function DnsmasqCard({ inst, flags, onSaved }: { inst: DhcpResp["dnsmasq"][number]; flags: string[]; onSaved: () => unknown }) {
  const toast = useToastStore((s) => s.push);
  const str = (k: string) => {
    const v = inst.options[k];
    return Array.isArray(v) ? v.join(" ") : (v ?? "");
  };
  // Drafts: the 30 s poll never overwrites options being edited.
  const [domain, setDomain, domainD] = useDraft(str("domain"), "");
  const [local, setLocal, localD] = useDraft(str("local"), "");
  const serverVals = useMemo(
    () => Object.fromEntries(flags.map((f) => [f, str(f) === "1"])) as Record<string, boolean>,
    [inst, flags] // eslint-disable-line react-hooks/exhaustive-deps -- str() only reads inst
  );
  const [vals, setVals, valsD] = useDraft(serverVals, {} as Record<string, boolean>);
  const [saving, setSaving] = useState(false);
  const dirty = domain !== str("domain") || local !== str("local") || flags.some((f) => !!vals[f] !== serverVals[f]);
  const resetAll = () => {
    domainD.reset();
    localD.reset();
    valsD.reset();
  };

  async function save() {
    setSaving(true);
    try {
      await adminSend("POST", "/dhcp/dnsmasq", { id: inst.id, domain, local, flags: vals });
      toast("DNS settings saved", "success", "They apply now.");
      await onSaved();
      resetAll();
    } catch (e) {
      toast("Couldn't save the DNS settings", "error", errText(e));
    } finally {
      setSaving(false);
    }
  }

  const readOnly = Object.entries(inst.options).filter(([k]) => !flags.includes(k) && k !== "domain" && k !== "local");
  return (
    <Card>
      <CardHeader title="Local DNS" subtitle="How the gateway answers name lookups from devices on the local network. The server is dnsmasq." />
      <div className="border-t border-rule">
        <Field label="Local domain" htmlFor={`dm-${inst.id}`} hint="The suffix given to devices on this network, for example lan." edited={domain !== str("domain")}>
          <Input id={`dm-${inst.id}`} className="font-mono" value={domain} onChange={(e) => setDomain(e.target.value)} autoCapitalize="off" spellCheck={false} />
        </Field>
        <Field label="Names answered locally only" htmlFor={`ls-${inst.id}`} hint="Lookups under this suffix never leave the gateway. Written between slashes, for example /lan/." edited={local !== str("local")}>
          <Input id={`ls-${inst.id}`} className="font-mono" value={local} onChange={(e) => setLocal(e.target.value)} autoCapitalize="off" spellCheck={false} />
        </Field>
        {flags.map((f) => (
          <Field key={f} label={FLAG[f]?.[0] ?? f} hint={FLAG[f]?.[1]} edited={!!vals[f] !== serverVals[f]}>
            <Switch checked={!!vals[f]} onChange={(b) => setVals((v) => ({ ...v, [f]: b }))} ariaLabel={FLAG[f]?.[0] ?? f} />
          </Field>
        ))}
      </div>
      {readOnly.length > 0 && (
        <details className="mt-3">
          <summary className="qm-hit cursor-pointer text-xs font-[550] text-ink-2">
            Other settings, shown only <span className="qm-fig ml-1 text-muted">{readOnly.length}</span>
          </summary>
          <dl className="mt-2 grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1 text-xs">
            {readOnly.map(([k, v]) => (
              <div key={k} className="contents">
                <dt className="text-muted">{k}</dt>
                <dd className="qm-fig break-all text-ink-2">{Array.isArray(v) ? v.join(" ") : v}</dd>
              </div>
            ))}
          </dl>
        </details>
      )}
      <SaveBar open={dirty} message="DNS settings changed" saving={saving} onSave={save} onDiscard={resetAll} />
    </Card>
  );
}

export function DhcpView() {
  const q = useAdmin<DhcpResp>("/dhcp", { refetchInterval: 30000 });
  const qc = useQueryClient();
  const toast = useToastStore((s) => s.push);
  const guard = useGuarded();
  const [form, setForm] = useState<HostForm | null>(null);
  const [saving, setSaving] = useState(false);
  const [domainForm, setDomainForm] = useState<{ id?: string; name: string; ip: string } | null>(null);
  const [savingDomain, setSavingDomain] = useState(false);
  const refresh = () => qc.invalidateQueries({ queryKey: ["admin", "/dhcp"] });

  if (q.isLoading) return <Skeleton className="mt-6 h-96" />;
  if (q.error || !q.data) return <LoadError title="Couldn't load the addresses and names" error={q.error} onRetry={() => q.refetch()} />;
  const d = q.data;
  const reserved = new Set(d.hosts.flatMap((h) => h.macs));

  async function saveDomain() {
    if (!domainForm) return;
    setSavingDomain(true);
    try {
      await adminSend("POST", "/dhcp/domain", domainForm);
      toast(domainForm.id ? "Name updated" : "Name added", "success", "It answers now.");
      setDomainForm(null);
      refresh();
    } catch (e) {
      toast("Couldn't save the name", "error", errText(e));
    } finally {
      setSavingDomain(false);
    }
  }

  const delDomain = (item: DomainHost) =>
    guard.run({
      title: `Remove the name ${item.name}?`,
      body: (
        <p>
          Lookups for <b>{item.name}</b> will no longer answer with <span className="qm-fig">{item.ip}</span>.
        </p>
      ),
      confirmLabel: "Remove the name",
      action: () => adminSend("DELETE", "/dhcp/domain", { id: item.id }),
      success: "Name removed",
      onDone: () => {
        setDomainForm(null);
        void refresh();
      },
    });

  async function saveHost() {
    if (!form) return;
    setSaving(true);
    try {
      await adminSend("POST", "/dhcp/host", form);
      toast(form.id ? "Fixed address updated" : "Fixed address added", "success", "The device gets it the next time it renews its address.");
      setForm(null);
      refresh();
    } catch (e) {
      toast("Couldn't save the fixed address", "error", errText(e));
    } finally {
      setSaving(false);
    }
  }

  const del = (h: Host) =>
    guard.run({
      title: `Remove the fixed address of ${h.name}?`,
      body: (
        <p>
          <span className="qm-fig">{h.ip}</span> goes back to the pool. The device keeps the address until its current lease runs out.
        </p>
      ),
      confirmLabel: "Remove",
      action: () => adminSend("DELETE", "/dhcp/host", { id: h.id }),
      success: "Fixed address removed",
      onDone: () => {
        setForm(null);
        void refresh();
      },
    });

  const pool = d.pools.find((p) => p.interface === "lan");

  const leaseCols: Array<Column<Lease>> = [
    { id: "host", header: "Device", cell: (l) => <span className="font-[550] text-ink">{l.hostname ?? "No name"}</span> },
    { id: "ip", header: "Address", num: true, cell: (l) => l.ip },
    { id: "mac", header: "MAC", num: true, priority: 2, cell: (l) => l.mac },
    { id: "exp", header: "Lease ends", num: true, priority: 2, cell: (l) => (l.expires === 0 ? "Never" : `in ${formatDuration(Math.max(0, l.expires - d.now))}`) },
  ];
  const hostCols: Array<Column<Host>> = [
    {
      id: "name",
      header: "Device",
      cell: (h) => (
        <span className="inline-flex items-center gap-2">
          <span className="font-[550] text-ink">{h.name}</span>
          {h.dns && <Badge>In DNS</Badge>}
        </span>
      ),
    },
    { id: "ip", header: "Address", num: true, cell: (h) => h.ip },
    { id: "mac", header: "MAC", num: true, priority: 2, wrap: true, cell: (h) => h.macs.join(" ") },
    { id: "lt", header: "Lease", num: true, priority: 3, cell: (h) => h.leasetime || "Default" },
  ];
  const domainCols: Array<Column<DomainHost>> = [
    { id: "name", header: "Name", cell: (dm) => <span className="qm-fig font-[550] text-ink">{dm.name}</span> },
    { id: "ip", header: "Answers with", num: true, cell: (dm) => dm.ip },
  ];

  return (
    <>
      <p className="mt-4 max-w-prose text-xs text-muted">
        DHCP hands each device on the local network an address.
        {d.lanSubnet && (
          <>
            {" "}
            The network is <span className="qm-fig text-ink-2">{d.lanSubnet}</span>
            {pool && !pool.ignore && pool.start ? (
              <>
                , addresses are handed out from <span className="qm-fig text-ink-2">.{pool.start}</span> for <span className="qm-fig text-ink-2">{pool.limit}</span> devices and
                kept for <span className="qm-fig text-ink-2">{pool.leasetime ?? "12h"}</span>
              </>
            ) : null}
            .
          </>
        )}{" "}
        The range itself is set under{" "}
        <a className="qm-link" href="#/network/lan">
          Network, LAN
        </a>
        .
      </p>

      <Card>
        <CardHeader
          title="Fixed addresses"
          subtitle="A device listed here always gets the same address (a static lease)."
          meta={`${d.hosts.length}`}
          action={
            <Button size="sm" onClick={() => setForm({ name: "", mac: "", ip: "", leasetime: "", dns: true })}>
              <Plus className="h-3.5 w-3.5" aria-hidden /> Add
            </Button>
          }
        />
        <DataTable
          caption="Fixed addresses"
          columns={hostCols}
          rows={d.hosts}
          rowKey={(h) => h.id}
          empty={<EmptyState title="No fixed addresses" hint="Add one here, or use Make fixed on a connected device below." />}
          rowActions={(h) => (
            <Button variant="ghost" size="sm" aria-label={`Edit ${h.name}`} onClick={() => setForm({ id: h.id, name: h.name, mac: h.macs.join(" "), ip: h.ip, leasetime: h.leasetime, dns: h.dns })}>
              Edit
            </Button>
          )}
        />
      </Card>

      <Card>
        <CardHeader title="Connected devices" subtitle="Devices that hold an address from this gateway right now." meta={`${d.leases.length}`} />
        <DataTable
          caption="Active DHCP leases"
          columns={leaseCols}
          rows={d.leases}
          rowKey={(l) => l.mac + l.ip}
          empty={<EmptyState title="No device holds an address" hint="Devices appear here once they connect and ask for one." />}
          rowActions={(l) =>
            reserved.has(l.mac) ? (
              <Badge variant="success">Fixed</Badge>
            ) : (
              <Button variant="ghost" size="sm" aria-label={`Make the address of ${l.hostname ?? l.mac} fixed`} onClick={() => setForm({ name: (l.hostname ?? "").replace(/[^A-Za-z0-9-]/g, "-"), mac: l.mac, ip: l.ip, leasetime: "", dns: true })}>
                Make fixed
              </Button>
            )
          }
        />
      </Card>

      <Card>
        <CardHeader
          title="Local names"
          subtitle="Extra names the gateway answers for on the local network, each pointing at an address you choose."
          meta={`${(d.domains ?? []).length}`}
          action={
            <Button size="sm" onClick={() => setDomainForm({ name: "", ip: "" })}>
              <Plus className="h-3.5 w-3.5" aria-hidden /> Add
            </Button>
          }
        />
        <DataTable
          caption="Local names"
          columns={domainCols}
          rows={d.domains ?? []}
          rowKey={(dm) => dm.id}
          empty={<EmptyState title="No local names" hint="Add one to reach a device by a name such as nas.lan." />}
          rowActions={(dm) => (
            <Button variant="ghost" size="sm" aria-label={`Edit the name ${dm.name}`} onClick={() => setDomainForm({ id: dm.id, name: dm.name, ip: dm.ip })}>
              Edit
            </Button>
          )}
        />
      </Card>

      {d.dnsmasq.map((inst) => (
        <DnsmasqCard key={inst.id} inst={inst} flags={d.editableFlags} onSaved={refresh} />
      ))}

      <Modal open={!!domainForm} onClose={() => !savingDomain && setDomainForm(null)} title={domainForm?.id ? "Edit the local name" : "Add a local name"}>
        {domainForm && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void saveDomain();
            }}
          >
            <div className="space-y-4">
              <StackField label="Name" htmlFor="dom-name" hint="For example nas.lan">
                <Input id="dom-name" className="w-full font-mono" value={domainForm.name} onChange={(e) => setDomainForm({ ...domainForm, name: e.target.value })} required autoFocus autoCapitalize="off" spellCheck={false} />
              </StackField>
              <StackField label="Address" htmlFor="dom-ip" hint="An IPv4 or IPv6 address">
                <Input id="dom-ip" className="w-full font-mono" value={domainForm.ip} onChange={(e) => setDomainForm({ ...domainForm, ip: e.target.value })} required autoCapitalize="off" spellCheck={false} />
              </StackField>
            </div>
            <DialogFooter className={domainForm.id ? "lg:justify-between" : undefined}>
              {domainForm.id && (
                <Button variant="danger" disabled={savingDomain} onClick={() => delDomain(domainForm as DomainHost)}>
                  Remove
                </Button>
              )}
              <div className="flex flex-col-reverse gap-2 lg:flex-row [&>.qm-btn]:max-lg:w-full">
                <Button onClick={() => setDomainForm(null)} disabled={savingDomain}>
                  Cancel
                </Button>
                <Button type="submit" variant="primary" loading={savingDomain}>
                  Save
                </Button>
              </div>
            </DialogFooter>
          </form>
        )}
      </Modal>

      <Modal open={!!form} onClose={() => !saving && setForm(null)} title={form?.id ? "Edit the fixed address" : "Add a fixed address"}>
        {form && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void saveHost();
            }}
          >
            <div className="space-y-4">
              <StackField label="Device name" htmlFor="dh-name" hint="Letters, digits and hyphens.">
                <Input id="dh-name" className="w-full" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} required autoFocus autoCapitalize="off" spellCheck={false} />
              </StackField>
              <StackField label="MAC address" htmlFor="dh-mac" hint="The device's hardware address, such as aa:bb:cc:dd:ee:ff. Up to 4, separated by spaces.">
                <Input id="dh-mac" className="w-full font-mono" value={form.mac} onChange={(e) => setForm({ ...form, mac: e.target.value })} required autoCapitalize="off" spellCheck={false} />
              </StackField>
              <div className="grid grid-cols-2 gap-3">
                <StackField label="Address" htmlFor="dh-ip" hint={d.lanSubnet ? `Inside ${d.lanSubnet}` : "IPv4"}>
                  <Input id="dh-ip" className="w-full font-mono" inputMode="decimal" value={form.ip} onChange={(e) => setForm({ ...form, ip: e.target.value })} required />
                </StackField>
                <StackField label="Keep for" htmlFor="dh-lt" hint="Blank uses the network's default.">
                  <Input id="dh-lt" className="w-full font-mono" value={form.leasetime} onChange={(e) => setForm({ ...form, leasetime: e.target.value })} placeholder="12h" autoCapitalize="off" />
                </StackField>
              </div>
              <Switch label="Answer for this name" description="Other devices can reach it by the device name." checked={form.dns} onChange={(b) => setForm({ ...form, dns: b })} />
            </div>
            <DialogFooter className={form.id ? "lg:justify-between" : undefined}>
              {form.id && (
                <Button variant="danger" disabled={saving} onClick={() => del({ id: form.id!, name: form.name, macs: [], ip: form.ip, leasetime: form.leasetime, dns: form.dns })}>
                  Remove
                </Button>
              )}
              <div className="flex flex-col-reverse gap-2 lg:flex-row [&>.qm-btn]:max-lg:w-full">
                <Button onClick={() => setForm(null)} disabled={saving}>
                  Cancel
                </Button>
                <Button type="submit" variant="primary" loading={saving}>
                  Save
                </Button>
              </div>
            </DialogFooter>
          </form>
        )}
      </Modal>
      {guard.modal}
    </>
  );
}
