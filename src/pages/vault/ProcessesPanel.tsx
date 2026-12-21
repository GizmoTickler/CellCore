import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { getAdminProcesses, signalAdminProcess } from "@/lib/api";
import { formatBinaryBytes, formatPercent, NO_DATA } from "@/lib/format";
import { CopyButton, QueryErrorBanner } from "@/components/ui";
import { StatusPill } from "@/components/shell/OrbitalPrimitives";
import type { AdminProcessesResponse } from "@/types/system";
import { INLINE, Info, SelectField, ServerConfirm, TextField, useAction } from "./form";

const SIGNALS = [
  ["TERM", "TERM, ask it to stop"],
  ["KILL", "KILL, stop it at once"],
  ["HUP", "HUP, reload (many services)"],
  ["INT", "INT, interrupt"],
  ["USR1", "USR1, defined by the program"],
  ["USR2", "USR2, defined by the program"],
  ["STOP", "STOP, pause it"],
  ["CONT", "CONT, resume it"],
] as const;

export function ProcessesPanel() {
  const q = useQuery({ queryKey: ["ow-proc"], queryFn: () => getAdminProcesses<AdminProcessesResponse>(), refetchInterval: 10_000 });
  const action = useAction();
  const { act, busy } = action;
  const [text, setText] = useState("");
  const [signal, setSignal] = useState("TERM");

  const all = useMemo(() => q.data?.processes ?? [], [q.data]);
  const rows = useMemo(() => {
    const f = text.trim().toLowerCase();
    return f ? all.filter((p) => `${p.pid} ${p.name} ${p.cmd} ${p.user ?? ""}`.toLowerCase().includes(f)) : all;
  }, [all, text]);
  const kib = (v: number | undefined) => (v == null ? NO_DATA : formatBinaryBytes(v * 1024));
  const used = q.data ? q.data.memTotalKb - q.data.memAvailableKb : undefined;

  return (
    <div className="space-y-3 text-xs">
      <QueryErrorBanner title="Processes unavailable" error={q.error} onRetry={() => void q.refetch()} />
      <div className="rounded-xl border border-rule bg-fill/50 p-3">
        <Info
          rows={[
            ["Memory used", q.data && used != null ? `${kib(used)} (${formatPercent((used / q.data.memTotalKb) * 100)})` : null],
            ["Memory available", kib(q.data?.memAvailableKb)],
            ["Memory total", kib(q.data?.memTotalKb)],
            ["Load (1, 5, 15 min)", q.data?.load.join(" ")],
            ["Processor cores", q.data?.cpus],
            ["Processes", q.data ? all.length : null],
          ]}
        />
      </div>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <TextField label="Find a process" value={text} onChange={setText} placeholder="Number, command or user" />
        <SelectField label="Signal to send" value={signal} onChange={(v) => { setSignal(v); action.cancelAsk(); }} options={SIGNALS} />
      </div>
      <ul className="space-y-1">
        {rows.map((p) => {
          const id = `sig-${p.pid}`;
          return (
            <li key={`${p.pid}-${p.starttime}`} className="space-y-2 rounded-lg border border-rule px-2.5 py-1.5">
              <div className="flex items-center justify-between gap-2">
                <div className="min-w-0 flex-1">
                  <div className="truncate font-mono text-ink" title={p.cmd || p.name}>{p.cmd || p.name}</div>
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-muted">
                    <span className="tabular font-mono">{p.pid}</span>
                    <span>{p.user ?? NO_DATA}</span>
                    <span className="tabular">CPU {formatPercent(p.cpu, 1)}</span>
                    <span className="tabular">{kib(p.rssKb)}</span>
                    {p.guard === "critical" && <StatusPill tone="warn">Critical</StatusPill>}
                    {p.guard === "blocked" && <StatusPill>{p.kernel ? "Kernel" : "Protected"}</StatusPill>}
                  </div>
                </div>
                <CopyButton value={`${p.pid} ${p.cmd || p.name}`} />
                {p.guard !== "blocked" && (
                  <button
                    type="button"
                    disabled={busy != null}
                    aria-label={`Send ${signal} to ${p.name} (${p.pid})`}
                    onClick={() =>
                      void act(id, (confirm) => signalAdminProcess({ pid: p.pid, signal, starttime: p.starttime, ...(confirm ? { confirm } : {}) }, INLINE), {
                        ok: `${signal} sent to ${p.name}`,
                        fail: `${signal} was not sent`,
                        keys: [["ow-proc"]],
                      })
                    }
                    className="og-btn og-btn-danger og-btn-sm shrink-0"
                  >
                    {signal}
                  </button>
                )}
              </div>
              <ServerConfirm action={action} forKey={id} confirmLabel={`Send ${signal}`} />
            </li>
          );
        })}
      </ul>
      {q.data && rows.length === 0 && <p className="rounded-lg border border-rule bg-fill/40 p-3 text-center text-muted">No process matches.</p>}
    </div>
  );
}
