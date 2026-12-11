import { useEffect, useMemo, useState } from "react";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { RefreshCw } from "lucide-react";
import { apiFetch } from "../../lib/api";
import { Button, Callout, Card, CardHeader, DataTable, EmptyState, Input, Select, Skeleton, StateWord, type Column } from "../../components/ui";
import { LoadError } from "../admin/shared";
import { formatDateTime } from "../../lib/format";
import { cn } from "../../lib/utils";

interface AuditEntry {
  id: number;
  ts: number;
  kind: "http" | "event";
  method: string;
  route: string;
  status: number;
  peer: string;
  auth: "session" | "token" | "ipc" | "system";
  tokenName?: string;
  summary: string;
}

interface TokenReads {
  tokenName: string;
  count: number;
  errors: number;
  lastTs: number;
  lastRoute: string;
  lastPeer: string;
}

interface AuthFailure {
  peer: string;
  count: number;
  firstTs: number;
  lastTs: number;
  lastRoute: string;
}

const CALLER: Record<AuditEntry["auth"], string> = { session: "Browser", token: "Token", ipc: "Local command", system: "Gateway" };

function result(e: AuditEntry) {
  if (e.kind === "event") return <StateWord tone="muted">Event</StateWord>;
  if (e.status >= 500) return <StateWord tone="bad">Failed · {e.status}</StateWord>;
  if (e.status >= 400) return <StateWord tone="warn">Refused · {e.status}</StateWord>;
  return <StateWord tone="good">Done · {e.status}</StateWord>;
}

function fmtTime(ts: number): string {
  return formatDateTime(ts);
}

export function AuditLogCard() {
  const [auth, setAuth] = useState("");
  const [status, setStatus] = useState("");
  const [text, setText] = useState("");
  const [search, setSearch] = useState("");
  useEffect(() => {
    const t = window.setTimeout(() => setSearch(text.trim()), 300);
    return () => window.clearTimeout(t);
  }, [text]);

  const params = useMemo(() => {
    const p = new URLSearchParams({ limit: "200" });
    if (auth) p.set("auth", auth);
    if (status) p.set("status", status);
    if (search) p.set("q", search);
    return p.toString();
  }, [auth, status, search]);

  const q = useQuery({
    queryKey: ["security", "audit", params],
    queryFn: () => apiFetch<{ entries: AuditEntry[]; retained: number; authFailures: AuthFailure[]; authFailuresOther: number; tokenReads: TokenReads[] }>(`/api/v1/audit?${params}`),
    refetchInterval: 30_000,
    // A new filter keeps the previous rows on screen (dimmed) until its answer arrives.
    placeholderData: keepPreviousData,
  });
  const entries = q.data?.entries ?? [];
  const failures = q.data?.authFailures ?? [];
  const otherFailures = q.data?.authFailuresOther ?? 0;
  const tokenReads = q.data?.tokenReads ?? [];
  const filtered = Boolean(auth || status || search);

  const columns: Array<Column<AuditEntry>> = [
    { id: "time", header: "Time", num: true, width: "132px", cell: (e) => fmtTime(e.ts) },
    {
      id: "action",
      header: "Action",
      wrap: true,
      cell: (e) => (
        <span className="qm-fig text-xs">
          {e.kind === "http" && <span className="font-[550] text-ink">{e.method} </span>}
          <span className="break-all text-ink-2">{e.route}</span>
        </span>
      ),
    },
    { id: "result", header: "Result", cell: result },
    {
      id: "caller",
      header: "Who",
      priority: 2,
      cell: (e) => (
        <>
          {e.tokenName ? `Token ${e.tokenName}` : CALLER[e.auth]}
          <span className="qm-fig ml-2 text-xs text-muted">{e.peer}</span>
        </>
      ),
      foldText: (e) => `${e.tokenName ? `token ${e.tokenName}` : CALLER[e.auth]} ${e.peer}`,
    },
    {
      id: "details",
      header: "Details",
      priority: 3,
      wrap: true,
      cell: (e) => <span className="qm-fig block max-w-[26rem] break-words text-xs text-muted">{e.summary || "—"}</span>,
      foldText: (e) => e.summary || "—",
    },
  ];

  return (
    <Card>
      <CardHeader
        title="Audit log"
        subtitle="Every change made through this console or the API, and every recovery action the gateway took by itself. Passwords, tokens, keys and SIM numbers are removed before an entry is stored."
        meta={q.data ? `${q.data.retained} kept` : undefined}
        action={
          <Button size="sm" variant="ghost" onClick={() => void q.refetch()} disabled={q.isFetching}>
            <RefreshCw className={q.isFetching ? "h-3.5 w-3.5 animate-spin" : "h-3.5 w-3.5"} aria-hidden /> Refresh
          </Button>
        }
      />
      <div className="mb-3 grid gap-2 sm:grid-cols-[11rem_10rem_minmax(0,1fr)]">
        <Select value={auth} onChange={(e) => setAuth(e.target.value)} aria-label="Filter by who made the change">
          <option value="">Anyone</option>
          <option value="session">Browser</option>
          <option value="token">API token</option>
          <option value="ipc">Local command</option>
          <option value="system">The gateway itself</option>
        </Select>
        <Select value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Filter by result">
          <option value="">Any result</option>
          <option value="ok">Done</option>
          <option value="error">Refused or failed</option>
        </Select>
        <Input className="w-full sm:!max-w-none" type="search" value={text} onChange={(e) => setText(e.target.value)} placeholder="Search actions and details" aria-label="Search the audit log" />
      </div>
      {(failures.length > 0 || otherFailures > 0) && (
        <Callout tone="warn" title="Someone presented an API token that was rejected" className="mb-3">
          <ul>
            {failures.slice(0, 5).map((f) => (
              <li key={f.peer}>
                <span className="qm-fig">{f.peer}</span>: {f.count} attempt{f.count === 1 ? "" : "s"}, last {fmtTime(f.lastTs)}
              </li>
            ))}
            {failures.length > 5 && <li>and {failures.length - 5} more addresses</li>}
            {otherFailures > 0 && <li>{otherFailures} more from other addresses</li>}
          </ul>
        </Callout>
      )}
      {tokenReads.length > 0 && (
        <div className="mb-3 text-xs text-ink-2">
          <h3 className="mb-1 font-[550] text-ink-2">Reads by API tokens</h3>
          <ul className="border-t border-rule">
            {tokenReads.slice(0, 6).map((r) => (
              <li key={r.tokenName} className="flex flex-wrap gap-x-3 border-b border-rule py-1.5">
                <span className="font-[550] text-ink">{r.tokenName}</span>
                <span>
                  <span className="qm-fig">{r.count}</span> read{r.count === 1 ? "" : "s"}
                  {r.errors ? `, ${r.errors} refused` : ""}
                </span>
                <span className="text-muted">
                  last <span className="qm-fig break-all">{r.lastRoute}</span> from <span className="qm-fig">{r.lastPeer}</span>, {fmtTime(r.lastTs)}
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}
      {q.isLoading ? (
        <Skeleton className="h-96" />
      ) : q.error ? (
        <LoadError title="Couldn't load the audit log" error={q.error} onRetry={() => void q.refetch()} />
      ) : (
        <div className={cn("max-h-[32rem] overflow-y-auto transition-opacity", q.isPlaceholderData && "opacity-60")} aria-busy={q.isPlaceholderData || undefined}>
          <DataTable
            dense
            caption="Audit log"
            columns={columns}
            rows={entries}
            rowKey={(e) => e.id}
            empty={
              <EmptyState
                title={filtered ? "Nothing matches this filter" : "Nothing recorded yet"}
                hint={filtered ? "Clear the search or pick a different filter." : "Changes appear here as soon as someone makes one."}
              />
            }
          />
        </div>
      )}
    </Card>
  );
}
