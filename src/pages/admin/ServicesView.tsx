import { useEffect, useMemo, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { MoreHorizontal } from "lucide-react";
import { Badge, Card, CardHeader, DataTable, EmptyState, Input, Menu, SaveBar, SegmentedTabs, Skeleton, StateWord, Switch, Tabs, type BadgeVariant, type Column } from "../../components/ui";
import { LoadError, TextArea, adminSend, useAdmin, useGuarded } from "./shared";

type Protection = "none" | "critical" | "locked" | "blocked";
interface Svc {
  name: string;
  enabled: boolean;
  running: boolean;
  start: number | null;
  protection: Protection;
}

const PROT: Record<Protection, { label: string; variant: BadgeVariant; why: string } | null> = {
  none: null,
  critical: { label: "Critical", variant: "warning", why: "Carries SSH, DNS, DHCP, the firewall, routing or the web server. Stopping it can cut you off." },
  locked: { label: "Platform", variant: "neutral", why: "Keeps the modem and its data path alive. It cannot be stopped or turned off here." },
  blocked: { label: "CellCore", variant: "info", why: "This console. It cannot be controlled from itself." },
};

const ACTION: Record<string, { verb: string; title: string; effect: string }> = {
  start: { verb: "Start", title: "Start", effect: "starts now" },
  stop: { verb: "Stop", title: "Stop", effect: "stops now" },
  restart: { verb: "Restart", title: "Restart", effect: "stops and starts again" },
  enable: { verb: "Turn on", title: "Start at boot", effect: "will start each time the gateway starts" },
  disable: { verb: "Turn off", title: "Do not start at boot", effect: "will no longer start when the gateway starts. It keeps running until then" },
};

function LocalStartupTab({ guard }: { guard: ReturnType<typeof useGuarded> }) {
  const q = useAdmin<{ path: string; exists: boolean; content: string; maxBytes: number }>("/services/rc-local");
  const qc = useQueryClient();
  const [text, setText] = useState("");
  const [dirty, setDirty] = useState(false);

  useEffect(() => {
    if (q.data && !dirty) setText(q.data.content);
  }, [q.data, dirty]);

  if (q.isLoading) return <Skeleton className="mt-6 h-80" />;
  if (q.error || !q.data) return <LoadError title="Couldn't load the start-up script" error={q.error} onRetry={() => q.refetch()} />;
  const bytes = new TextEncoder().encode(text).length;
  const tooBig = bytes > q.data.maxBytes;

  const save = () =>
    guard.run({
      title: "Save the start-up script?",
      body: (
        <p>
          The commands in <b className="qm-fig">{q.data?.path}</b> run as root at the end of every start-up. Keep <b className="qm-fig">exit 0</b> as the last line.
        </p>
      ),
      confirmLabel: "Save",
      tone: "danger",
      action: (confirm) => adminSend("PUT", "/services/rc-local", { content: text, confirm }),
      success: "Start-up script saved",
      onDone: () => {
        setDirty(false);
        void qc.invalidateQueries({ queryKey: ["admin", "/services/rc-local"] });
      },
    });

  return (
    <Card role="tabpanel">
      <CardHeader
        title="Start-up script"
        subtitle="Your own commands, run as root once the gateway has finished starting. A command that does not return holds up start-up, so end long-running ones with &."
        meta={q.data.path}
      />
      <TextArea
        rows={14}
        className="font-mono text-xs leading-relaxed"
        value={text}
        spellCheck={false}
        autoCapitalize="off"
        placeholder={"# Commands to run once the gateway has started.\n\nexit 0"}
        onChange={(e) => {
          setText(e.target.value);
          setDirty(true);
        }}
        aria-label="Start-up script"
        aria-invalid={tooBig || undefined}
      />
      <p className={tooBig ? "mt-1.5 text-xs text-bad-ink" : "mt-1.5 text-xs text-muted"}>
        <span className="qm-fig">{bytes}</span> of <span className="qm-fig">{q.data.maxBytes}</span> bytes{tooBig ? ". Too long to save." : ""}
      </p>
      <SaveBar
        open={dirty}
        message="The start-up script has unsaved changes"
        saving={guard.busy}
        disabled={tooBig}
        onSave={save}
        onDiscard={() => {
          setText(q.data?.content ?? "");
          setDirty(false);
        }}
      />
    </Card>
  );
}

export function ServicesView() {
  const q = useAdmin<{ services: Svc[] }>("/services");
  const qc = useQueryClient();
  const guard = useGuarded();
  const [section, setSection] = useState<"scripts" | "rc-local">("scripts");
  const [term, setTerm] = useState("");
  const [filter, setFilter] = useState<"all" | "running" | "enabled" | "stopped">("all");

  const list = useMemo(() => {
    const t = term.trim().toLowerCase();
    return (q.data?.services ?? []).filter(
      (s) =>
        (!t || s.name.toLowerCase().includes(t)) &&
        (filter === "all" || (filter === "running" && s.running) || (filter === "enabled" && s.enabled) || (filter === "stopped" && s.enabled && !s.running))
    );
  }, [q.data, term, filter]);

  const tabBar = (
    <Tabs
      ariaLabel="Services"
      value={section}
      onChange={setSection}
      options={[
        { id: "scripts", label: "Services", badge: q.data?.services.length },
        { id: "rc-local", label: "Start-up script" },
      ]}
    />
  );

  if (section === "rc-local") {
    return (
      <>
        {tabBar}
        <LocalStartupTab guard={guard} />
        {guard.modal}
      </>
    );
  }

  if (q.isLoading) {
    return (
      <>
        {tabBar}
        <Skeleton className="mt-6 h-96" />
      </>
    );
  }
  if (q.error || !q.data) {
    return (
      <>
        {tabBar}
        <LoadError title="Couldn't load the services" error={q.error} onRetry={() => q.refetch()} />
      </>
    );
  }
  const all = q.data.services;

  const act = (s: Svc, action: string) =>
    guard.run({
      title: `${ACTION[action].title}: ${s.name}?`,
      body: (
        <>
          <p>
            <b className="qm-fig">{s.name}</b> {ACTION[action].effect}.
          </p>
          {s.protection === "critical" && <p>This service carries SSH, DNS, DHCP, the firewall, routing or the web server. Stopping it can cut you off from the gateway.</p>}
          {s.protection === "locked" && <p>This service is part of the modem's data path. Restarting it drops the cellular link for a while.</p>}
        </>
      ),
      confirmLabel: ACTION[action].verb,
      tone: action === "start" || action === "enable" ? "primary" : "danger",
      action: (confirm) => adminSend("POST", "/services/action", { name: s.name, action, confirm }),
      success: `${s.name}: done`,
      onDone: () => void qc.invalidateQueries({ queryKey: ["admin", "/services"] }),
    });

  const cannot = (s: Svc, action: string) => s.protection === "blocked" || (s.protection === "locked" && (action === "stop" || action === "disable"));

  const columns: Array<Column<Svc>> = [
    {
      id: "name",
      header: "Service",
      cell: (s) => (
        <span className="inline-flex flex-wrap items-center gap-2">
          <span className="qm-fig text-ink">{s.name}</span>
          {PROT[s.protection] && (
            <span title={PROT[s.protection]!.why}>
              <Badge variant={PROT[s.protection]!.variant}>{PROT[s.protection]!.label}</Badge>
            </span>
          )}
        </span>
      ),
    },
    {
      id: "state",
      header: "State",
      // Folds under the name on a phone: four columns of a long init-script name, a state word,
      // the switch and the row menu do not fit 390 px (the switch was cut off).
      priority: 2,
      cell: (s) => <StateWord tone={s.running ? "good" : s.enabled ? "warn" : "muted"}>{s.running ? "Running" : "Stopped"}</StateWord>,
    },
    { id: "order", header: "Start order", num: true, align: "right", priority: 3, cell: (s) => s.start ?? "—" },
    {
      id: "boot",
      header: "At boot",
      align: "right",
      width: "72px",
      cell: (s) => <Switch checked={s.enabled} disabled={cannot(s, s.enabled ? "disable" : "enable")} ariaLabel={`Start ${s.name} when the gateway starts`} onChange={(v) => act(s, v ? "enable" : "disable")} />,
    },
  ];

  return (
    <>
      {tabBar}
      <Card role="tabpanel">
        <p className="mb-3 max-w-prose text-xs text-muted">
          The background programs of the gateway. <b className="font-[550] text-ink-2">Platform</b> services keep the modem connected and cannot be stopped here.{" "}
          <b className="font-[550] text-ink-2">Critical</b> ones ask you to type their name before a stop or a restart.
        </p>
        <div className="mb-3 flex flex-wrap items-center gap-3">
          <Input type="search" className="min-w-0 flex-1 basis-56 sm:!max-w-xs" placeholder="Filter by name" value={term} onChange={(e) => setTerm(e.target.value)} aria-label="Filter services" />
          <SegmentedTabs
            ariaLabel="Show"
            stretch
            value={filter}
            onChange={setFilter}
            options={[
              { id: "all", label: "All", badge: all.length },
              { id: "running", label: "Running", badge: all.filter((s) => s.running).length },
              { id: "enabled", label: "At boot", badge: all.filter((s) => s.enabled).length },
              { id: "stopped", label: "Down", badge: all.filter((s) => s.enabled && !s.running).length },
            ]}
          />
        </div>
        <DataTable
          caption="Services"
          columns={columns}
          rows={list}
          rowKey={(s) => s.name}
          empty={<EmptyState title="No service matches" hint={filter === "stopped" ? "Nothing that should be running is stopped." : "Clear the filter to see every service."} />}
          rowActions={(s) =>
            s.protection === "blocked" ? null : (
              <span className="inline-flex justify-end">
                <Menu
                  label={`Actions for ${s.name}`}
                  trigger={<MoreHorizontal className="h-4 w-4" aria-hidden />}
                  items={[
                    ...(s.running ? (cannot(s, "stop") ? [] : [{ label: "Stop", onSelect: () => act(s, "stop"), danger: true }]) : [{ label: "Start", onSelect: () => act(s, "start") }]),
                    { label: "Restart", onSelect: () => act(s, "restart") },
                  ]}
                />
              </span>
            )
          }
        />
      </Card>
      {guard.modal}
    </>
  );
}
