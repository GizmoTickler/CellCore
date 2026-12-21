import { useEffect, useState } from "react";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Download } from "lucide-react";
import { CopyButton, QueryErrorBanner } from "@/components/ui";
import { getSystemLogs } from "@/lib/api";
import { cn } from "@/lib/utils";
import type { DockPanelProps } from "./ConsoleDock";

type Source = "cellcore" | "system";

function lineTone(line: string): string {
  if (/\b(error|err|crit|panic|fatal|emerg|alert)\b/i.test(line)) return "text-bad-ink";
  if (/\bwarn(ing)?\b/i.test(line)) return "text-warn-ink";
  return "text-ink-2";
}

export function LogsPanel({ active }: DockPanelProps) {
  const [source, setSource] = useState<Source>("cellcore");
  const [lines, setLines] = useState("100");
  const [typed, setTyped] = useState("");
  const [search, setSearch] = useState("");
  const [follow, setFollow] = useState(false);

  useEffect(() => {
    const t = window.setTimeout(() => setSearch(typed.trim()), 300);
    return () => window.clearTimeout(t);
  }, [typed]);

  const logsQ = useQuery({
    queryKey: ["dock-logs", source, lines, search],
    queryFn: () => {
      const p = new URLSearchParams({ source, lines });
      if (search) p.set("search", search);
      return getSystemLogs<{ logs: string[]; source: string; hiddenVendorLines?: number }>(`?${p}`);
    },
    enabled: active,
    refetchInterval: active && follow ? 3_000 : false,
    placeholderData: keepPreviousData,
  });

  const logs = logsQ.data?.logs ?? [];
  const text = logs.join("\n");

  function download() {
    const url = URL.createObjectURL(new Blob([`${text}\n`], { type: "text/plain" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = `cellcore-${source}-log.txt`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-2.5">
      <div className="flex flex-wrap items-center gap-2">
        <div className="og-seg" role="radiogroup" aria-label="Log source">
          {(["cellcore", "system"] as const).map((s) => (
            <button key={s} type="button" role="radio" aria-checked={source === s} onClick={() => setSource(s)}>
              {s === "cellcore" ? "CellCore" : "System"}
            </button>
          ))}
        </div>
        <input
          type="search"
          value={typed}
          onChange={(e) => setTyped(e.target.value)}
          placeholder="Search logs"
          aria-label="Search logs"
          className="og-input min-w-0 flex-1 basis-40"
        />
        <select aria-label="Number of lines" value={lines} onChange={(e) => setLines(e.target.value)} className="og-input !w-auto">
          <option value="100">100 lines</option>
          <option value="250">250 lines</option>
          <option value="500">500 lines</option>
        </select>
        <button type="button" aria-pressed={follow} onClick={() => setFollow((v) => !v)} className={cn("og-btn og-btn-sm", follow && "og-btn-primary")}>
          {follow ? "Following" : "Follow"}
        </button>
        <button type="button" onClick={() => void logsQ.refetch()} disabled={logsQ.isFetching && !follow} className="og-btn og-btn-sm">
          Refresh
        </button>
        <CopyButton value={text} label="log" />
        <button type="button" onClick={download} disabled={logs.length === 0} aria-label="Download log" title="Download log" className="og-btn og-btn-ghost og-btn-sm !px-2">
          <Download className="h-3.5 w-3.5" aria-hidden />
        </button>
      </div>

      <QueryErrorBanner error={logsQ.error} onRetry={() => void logsQ.refetch()} />

      {logsQ.data &&
        (logs.length === 0 ? (
          <p className="text-muted">{search ? `No lines match “${search}”.` : "The log is empty."}</p>
        ) : (
          <>
            <p className="text-muted">
              Newest first
              {logsQ.data.hiddenVendorLines ? ` · ${logsQ.data.hiddenVendorLines} repetitive modem vendor lines hidden; search “QMS” or “LOWI” to see them` : ""}
            </p>
            <ol className="rounded-lg border border-rule bg-paper p-2 font-mono text-[11px] leading-relaxed" aria-label={`${source} log lines, newest first`}>
              {[...logs].reverse().map((l, i) => (
                <li key={`${logs.length - i}-${l}`} className={cn("whitespace-pre-wrap break-words", lineTone(l))}>
                  {l}
                </li>
              ))}
            </ol>
          </>
        ))}
    </div>
  );
}
