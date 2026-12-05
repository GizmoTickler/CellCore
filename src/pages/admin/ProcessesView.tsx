import { useMemo, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { formatBinaryBytes } from "../../lib/utils";
import { Badge, Button, Card, DataTable, EmptyState, Fact, Facts, Input, Meter, Select, Skeleton, Switch, type Column } from "../../components/ui";
import { LoadError, Mono, StackField, adminSend, useAdmin, useGuarded } from "./shared";

interface Proc {
  pid: number;
  ppid: number;
  name: string;
  cmd: string;
  user: string | null;
  state: string;
  threads: number;
  cpu: number;
  rssKb: number;
  mem: number;
  starttime: number;
  kernel: boolean;
  guard: "none" | "critical" | "blocked";
}
interface ProcResp {
  processes: Proc[];
  cpus: number;
  memTotalKb: number;
  memAvailableKb: number;
  load: string[];
}

const SIGNALS: [string, string][] = [
  ["TERM", "Ask it to stop (TERM)"],
  ["HUP", "Reload its settings (HUP)"],
  ["INT", "Interrupt (INT)"],
  ["KILL", "Stop it at once, without cleanup (KILL)"],
  ["USR1", "User signal 1 (USR1)"],
  ["USR2", "User signal 2 (USR2)"],
  ["STOP", "Pause (STOP)"],
  ["CONT", "Resume (CONT)"],
];

type SortId = "pid" | "name" | "user" | "cpu" | "mem";

export function ProcessesView() {
  const [live, setLive] = useState(true);
  const q = useAdmin<ProcResp>("/processes", { refetchInterval: live ? 5000 : false });
  const qc = useQueryClient();
  const guard = useGuarded();
  const [term, setTerm] = useState("");
  const [showKernel, setShowKernel] = useState(false);
  const [sort, setSort] = useState<{ id: SortId; dir: "asc" | "desc" }>({ id: "cpu", dir: "desc" });
  // The guarded modal captures its body once, so the chosen signal lives in a ref.
  const sigRef = useRef("TERM");

  const rows = useMemo(() => {
    const t = term.trim().toLowerCase();
    const list = (q.data?.processes ?? []).filter((p) => (showKernel || !p.kernel) && (!t || p.cmd.toLowerCase().includes(t) || p.name.toLowerCase().includes(t) || String(p.pid) === t));
    const key: Record<SortId, (p: Proc) => number | string> = { pid: (p) => p.pid, name: (p) => p.name.toLowerCase(), user: (p) => p.user ?? "", cpu: (p) => p.cpu, mem: (p) => p.rssKb };
    const k = key[sort.id];
    const sign = sort.dir === "asc" ? 1 : -1;
    return [...list].sort((a, b) => {
      const x = k(a);
      const y = k(b);
      return (x < y ? -1 : x > y ? 1 : a.pid - b.pid) * sign;
    });
  }, [q.data, term, showKernel, sort]);

  if (q.isLoading) return <Skeleton className="mt-6 h-96" />;
  if (q.error || !q.data) return <LoadError title="Couldn't load the process list" error={q.error} onRetry={() => q.refetch()} />;
  const d = q.data;
  const usedPct = 100 - (d.memAvailableKb / Math.max(1, d.memTotalKb)) * 100;
  const cpuSum = Math.min(100, d.processes.reduce((a, p) => a + p.cpu, 0));

  const signal = (p: Proc) => {
    sigRef.current = "TERM";
    guard.run({
      title: `Send a signal to ${p.name}?`,
      body: <SignalBody p={p} onSig={(v) => (sigRef.current = v)} />,
      confirmLabel: "Send the signal",
      action: (confirm) => adminSend("POST", "/processes/signal", { pid: p.pid, starttime: p.starttime, signal: sigRef.current, confirm }),
      success: `Signal sent to ${p.name}`,
      onDone: () => void qc.invalidateQueries({ queryKey: ["admin", "/processes"] }),
    });
  };

  const columns: Array<Column<Proc>> = [
    { id: "pid", header: "PID", num: true, sortable: true, width: "64px", priority: 2, cell: (p) => p.pid },
    {
      id: "name",
      header: "Process",
      sortable: true,
      cell: (p) => (
        <span className="flex min-w-0 max-w-[min(42vw,460px)] items-center gap-2">
          <span className="truncate font-[550] text-ink sm:shrink-0" title={p.name}>{p.name}</span>
          {p.guard === "critical" && <Badge variant="warning">Critical</Badge>}
          {p.state === "Z" && <Badge variant="danger">Defunct</Badge>}
          <span className="qm-fig truncate text-xs text-muted max-sm:hidden" title={p.cmd}>
            {p.cmd !== p.name ? p.cmd : ""}
          </span>
        </span>
      ),
    },
    { id: "user", header: "User", sortable: true, priority: 3, cell: (p) => p.user ?? "—" },
    {
      id: "cpu",
      header: "CPU",
      num: true,
      align: "right",
      sortable: true,
      cell: (p) => (
        <span className="inline-flex items-center justify-end gap-2">
          <Meter pct={Math.min(100, p.cpu)} thin className="hidden w-10 sm:block" tone={p.cpu > 50 ? "warn" : "accent"} />
          {p.cpu.toFixed(1)} %
        </span>
      ),
    },
    { id: "mem", header: "Memory", num: true, align: "right", sortable: true, width: "96px", priority: 2, cell: (p) => formatBinaryBytes(p.rssKb * 1024, 1) },
  ];

  return (
    <>
      <Card>
        <Facts cols={2} className="lg:!grid-cols-4 lg:[&>div]:!border-b-0 lg:[&>div]:!pb-0">
          <Fact label="Load, 1, 5, 15 min" sub={`${d.cpus} cores`}>
            <span className="qm-fig">{d.load.join("  ") || "—"}</span>
          </Fact>
          <Fact label="CPU in use" sub="all cores">
            <span className={cpuSum > 80 ? "qm-fig text-warn-ink" : "qm-fig"}>{cpuSum.toFixed(0)} %</span>
          </Fact>
          <Fact label="Memory in use" sub={`${formatBinaryBytes(d.memAvailableKb * 1024, 0)} free`}>
            <span className={usedPct > 85 ? "qm-fig text-warn-ink" : "qm-fig"}>{usedPct.toFixed(0)} %</span>
          </Fact>
          <Fact label="Processes" sub={`and ${d.processes.filter((p) => p.kernel).length} kernel threads`}>
            <span className="qm-fig">{d.processes.filter((p) => !p.kernel).length}</span>
          </Fact>
        </Facts>
      </Card>
      <Card>
        <div className="mb-3 flex flex-wrap items-center gap-x-5 gap-y-2">
          <Input type="search" className="min-w-0 flex-1 basis-56 sm:!max-w-xs" placeholder="Filter by name, command or PID" value={term} onChange={(e) => setTerm(e.target.value)} aria-label="Filter processes" />
          <Switch label="Kernel threads" checked={showKernel} onChange={setShowKernel} />
          <Switch label="Refresh every 5 s" checked={live} onChange={setLive} />
        </div>
        <DataTable
          dense
          caption="Running processes"
          columns={columns}
          rows={rows.slice(0, 300)}
          rowKey={(p) => `${p.pid}-${p.starttime}`}
          sort={sort}
          onSort={(id) => setSort((s) => (s.id === id ? { id: s.id, dir: s.dir === "asc" ? "desc" : "asc" } : { id: id as SortId, dir: id === "cpu" || id === "mem" ? "desc" : "asc" }))}
          empty={<EmptyState title="No process matches" hint="Clear the filter, or turn on kernel threads." />}
          rowActions={(p) => (
            <Button variant="ghost" size="sm" disabled={p.guard === "blocked"} aria-label={`Send a signal to ${p.name}, PID ${p.pid}`} title={p.guard === "blocked" ? "This process cannot be signalled from here." : undefined} onClick={() => signal(p)}>
              Signal
            </Button>
          )}
          footer={rows.length > 300 ? `Showing 300 of ${rows.length}. Filter to see the rest.` : undefined}
        />
      </Card>
      {guard.modal}
    </>
  );
}

function SignalBody({ p, onSig }: { p: Proc; onSig: (s: string) => void }) {
  const [v, setV] = useState("TERM");
  return (
    <>
      <p>
        PID <span className="qm-fig">{p.pid}</span>: <Mono>{p.cmd}</Mono>
      </p>
      <StackField label="Signal" htmlFor="adm-proc-sig">
        <Select
          id="adm-proc-sig"
          className="w-full"
          value={v}
          onChange={(e) => {
            setV(e.target.value);
            onSig(e.target.value);
          }}
        >
          {SIGNALS.map(([s, label]) => (
            <option key={s} value={s}>
              {label}
            </option>
          ))}
        </Select>
      </StackField>
      {p.guard === "critical" && <p>This process belongs to the modem, routing, DNS, SSH or this console. Signalling it can drop the cellular link or your session.</p>}
    </>
  );
}
