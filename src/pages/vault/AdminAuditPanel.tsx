import { useEffect, useState } from "react";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { getAssurance, getAssuranceIncidents, getAssuranceRouter, getAuditLog, getDiagnosticsSnapshot, getMetricsText } from "@/lib/api";
import { formatDateTime, formatWhen, NO_DATA } from "@/lib/format";
import { CopyButton, QueryErrorBanner } from "@/components/ui";
import { StatusPill } from "@/components/shell/OrbitalPrimitives";
import type { AuditEntry, AuditResponse } from "@/types/system";
import { Disclosure, SelectField, TextField, useAction } from "./form";

const EMPTY = { q: "", method: "", auth: "", status: "", route: "", token: "", since: "", until: "" };
type Filters = typeof EMPTY;

const RANGE = [["", "Any time"], ["3600", "Last hour"], ["86400", "Last 24 hours"], ["604800", "Last 7 days"], ["custom", "Choose dates"]] as const;
const METHODS = [["", "Any"], ["POST", "POST"], ["PUT", "PUT"], ["DELETE", "DELETE"], ["-", "Events only"]] as const;
const AUTH = [["", "Anyone"], ["session", "Signed-in user"], ["token", "API token"], ["ipc", "Command line"], ["system", "System"], ["security", "Security service"], ["cellular", "Cellular service"], ["dataplane", "Data connection"], ["ssh", "SSH server"]] as const;
const STATUS = [["", "Any"], ["ok", "Succeeded"], ["error", "Failed"], ["403", "403 refused"], ["428", "428 confirmation asked"]] as const;

function useDebounced<T>(value: T, ms: number): T {
  const [out, setOut] = useState(value);
  useEffect(() => {
    const id = window.setTimeout(() => setOut(value), ms);
    return () => window.clearTimeout(id);
  }, [value, ms]);
  return out;
}

function toQuery(f: Filters, range: string, limit: string): string {
  const p = new URLSearchParams({ limit });
  for (const k of ["q", "method", "auth", "status", "route", "token"] as const) if (f[k].trim()) p.set(k, f[k].trim());
  const secs = (v: string) => Math.floor(new Date(v).getTime() / 1000);
  if (range === "custom") {
    if (f.since) p.set("since", String(secs(f.since)));
    if (f.until) p.set("until", String(secs(f.until)));
  } else if (range) p.set("since", String(Math.floor(Date.now() / 1000) - Number(range)));
  return `?${p}`;
}

const line = (e: AuditEntry) => `${new Date(e.ts * 1000).toISOString()} ${e.status || "event"} ${e.method} ${e.route} [${e.peer} ${e.auth}${e.tokenName ? `:${e.tokenName}` : ""}] ${e.summary}`;

export function AdminAuditPanel({ open }: { open: boolean }) {
  const [f, setF] = useState<Filters>(EMPTY);
  const [range, setRange] = useState("");
  const [limit, setLimit] = useState("200");
  const set = (k: keyof Filters) => (v: string) => setF((p) => ({ ...p, [k]: v }));
  const applied = useDebounced(f, 300);

  const q = useQuery({
    queryKey: ["audit-log", applied, range, limit],
    queryFn: () => getAuditLog<AuditResponse>(toQuery(applied, range, limit)),
    enabled: open,
    placeholderData: keepPreviousData,
  });
  const entries = q.data?.entries ?? [];
  const filtered = range !== "" || Object.values(f).some(Boolean);
  const failures = q.data?.authFailures ?? [];
  const others = q.data?.authFailuresOther ?? 0;
  const reads = q.data?.tokenReads ?? [];

  return (
    <div className="space-y-4 text-xs">
      <div className="space-y-3">
        <TextField label="Search the summary and route" value={f.q} onChange={set("q")} type="search" mono={false} />
        <div className="grid grid-cols-2 gap-3">
          <SelectField label="When" value={range} onChange={setRange} options={RANGE} />
          <SelectField label="Result" value={f.status} onChange={set("status")} options={STATUS} />
        </div>
        {range === "custom" && (
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <TextField label="From" type="datetime-local" value={f.since} onChange={set("since")} />
            <TextField label="Until" type="datetime-local" value={f.until} onChange={set("until")} />
          </div>
        )}
        <Disclosure title="More filters">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <SelectField label="Method" value={f.method} onChange={set("method")} options={METHODS} />
            <SelectField label="Made by" value={f.auth} onChange={set("auth")} options={AUTH} />
            <TextField label="Route contains" value={f.route} onChange={set("route")} />
            <TextField label="Token name contains" value={f.token} onChange={set("token")} />
            <SelectField label="Show at most" value={limit} onChange={setLimit} options={[["200", "200 entries"], ["1000", "All entries"]]} />
          </div>
        </Disclosure>
      </div>

      <QueryErrorBanner title="Audit log unavailable" error={q.error} onRetry={() => void q.refetch()} />
      <div className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="font-semibold text-ink">
            <span className="tabular">{q.data ? entries.length : NO_DATA}</span> shown, <span className="tabular">{q.data?.retained ?? NO_DATA}</span> kept
          </span>
          <span className="flex items-center gap-2">
            {filtered && <button type="button" onClick={() => { setF(EMPTY); setRange(""); }} className="og-btn og-btn-sm">Clear filters</button>}
            {entries.length > 0 && <CopyButton value={entries.map(line).join("\n")} label="All" />}
          </span>
        </div>
        <ul tabIndex={0} aria-label="Audit entries" className="max-h-[26rem] space-y-1 overflow-y-auto">
          {entries.map((e) => (
            <li key={e.id} className="space-y-0.5 rounded-lg border border-rule px-2.5 py-1.5">
              <div className="flex items-start justify-between gap-2">
                <span className="min-w-0 break-all font-mono text-ink">{e.kind === "event" ? e.route : `${e.method} ${e.route}`}</span>
                <span className="flex shrink-0 items-center gap-1">
                  <StatusPill tone={e.kind === "event" ? "neutral" : e.status >= 400 ? "bad" : "good"}>{e.kind === "event" ? "Event" : e.status}</StatusPill>
                  <CopyButton value={line(e)} />
                </span>
              </div>
              <div className="text-[11px] text-muted">
                <time dateTime={new Date(e.ts * 1000).toISOString()}>{formatDateTime(e.ts)}</time> · {e.auth}
                {e.tokenName ? ` "${e.tokenName}"` : ""} · <span className="font-mono">{e.peer}</span>
              </div>
              {e.summary && <div className="break-words text-[11px] text-ink-2">{e.summary}</div>}
            </li>
          ))}
        </ul>
        {q.data && entries.length === 0 && <p className="rounded-lg border border-rule bg-fill/40 p-3 text-center text-muted">{filtered ? "No entry matches these filters." : "Nothing recorded yet."}</p>}
      </div>

      {q.data && (
        <>
          <Disclosure title="Failed sign-ins" note={failures.length || others ? `${failures.reduce((a, x) => a + x.count, 0) + others}` : "None"}>
            {failures.map((x) => (
              <div key={x.peer} className="space-y-0.5">
                <div className="flex justify-between gap-2"><span className="break-all font-mono text-ink">{x.peer}</span><span className="tabular shrink-0">{x.count} times</span></div>
                <div className="break-all text-[11px] text-muted">Since {formatDateTime(x.firstTs)}, last {formatWhen(x.lastTs)} on {x.lastRoute}</div>
              </div>
            ))}
            {others > 0 && <p className="text-ink-2">{others} more from addresses that are not tracked one by one.</p>}
            {!failures.length && !others && <p className="text-muted">No recent failed attempts.</p>}
          </Disclosure>
          <Disclosure title="Reads by API tokens" note={reads.length ? `${reads.length} token${reads.length === 1 ? "" : "s"}` : "None"}>
            {reads.map((x) => (
              <div key={x.tokenName} className="space-y-0.5">
                <div className="flex justify-between gap-2">
                  <span className="break-all font-semibold text-ink">{x.tokenName}</span>
                  <span className="tabular shrink-0">{x.count} read{x.count === 1 ? "" : "s"}, {x.errors} failed</span>
                </div>
                <div className="break-all text-[11px] text-muted">Since {formatDateTime(x.firstTs)}, last {formatWhen(x.lastTs)} from {x.lastPeer} on {x.lastRoute}</div>
              </div>
            ))}
            {!reads.length && <p className="text-muted">No token has read anything since CellCore started.</p>}
          </Disclosure>
        </>
      )}

      <TextTool label="Metrics (Prometheus)" button="Load metrics" load={getMetricsText} />
      <TextTool label="WAN transport evidence" button="Load evidence" load={async () => JSON.stringify(await getAssurance(), null, 2)} />
      <TextTool label="WAN incident history" button="Load incidents" load={async () => JSON.stringify(await getAssuranceIncidents(), null, 2)} />
      <TextTool label="Upstream router assurance" button="Load router state" load={async () => JSON.stringify(await getAssuranceRouter(), null, 2)} />
      <TextTool label="Diagnostics snapshot" button="Take a snapshot" load={async () => JSON.stringify(await getDiagnosticsSnapshot(), null, 2)} />
    </div>
  );
}

/** A long text the operator loads on demand, filters by line and copies. */
function TextTool({ label, button, load }: { label: string; button: string; load: () => Promise<string> }) {
  const { act, busy } = useAction();
  const [text, setText] = useState("");
  const [find, setFind] = useState("");
  const needle = find.trim().toLowerCase();
  const shown = needle ? text.split("\n").filter((l) => l.toLowerCase().includes(needle)).join("\n") : text;
  return (
    <Disclosure title={label}>
      <button type="button" disabled={busy != null} onClick={() => void act("load", async () => setText(await load()), { fail: `${label} unavailable` })} className="og-btn og-btn-sm">
        {busy ? "Loading…" : text ? "Load again" : button}
      </button>
      {text && (
        <>
          <TextField label="Show lines containing" value={find} onChange={setFind} />
          <div className="flex justify-end"><CopyButton value={shown} label="Text" /></div>
          <pre tabIndex={0} aria-label={label} className="max-h-64 overflow-auto rounded-lg border border-rule bg-raised p-2 font-mono text-[11px] text-ink-2">{shown || "No line matches."}</pre>
        </>
      )}
    </Disclosure>
  );
}
