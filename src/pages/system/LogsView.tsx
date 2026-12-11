import React, { useEffect, useMemo, useRef, useState } from "react";
import { ArrowDownToLine, RefreshCw, Search, X } from "lucide-react";
import { cn } from "../../lib/utils";
import { Button, CopyButton, EmptyState, Input, LoadError, Select, Skeleton, Switch, Tabs } from "../../components/ui";
import type { SystemController } from "./useSystemController";

type Level = "error" | "warn" | "info" | "debug" | "other";

interface LogLine {
  n: number;
  raw: string;
  ts: string | null;
  level: Level;
  levelText: string | null;
  source: string | null;
  msg: string;
}

const LEVEL_MAP: Record<string, Level> = {
  emerg: "error",
  alert: "error",
  crit: "error",
  critical: "error",
  err: "error",
  error: "error",
  fatal: "error",
  panic: "error",
  warn: "warn",
  warning: "warn",
  notice: "info",
  info: "info",
  debug: "debug",
  trace: "debug",
};

// OpenWrt logread: "Wed Nov 18 10:00:00 2026 daemon.info cellcored[123]: message"
const LOGREAD_RE = /^(\w{3} \w{3} +\d{1,2} \d{2}:\d{2}:\d{2} \d{4}) ([a-z0-9]+)\.([a-z]+) ([^:]+?):\s?(.*)$/i;
// ISO-ish or bracketed timestamp prefix
const TS_RE = /^\[?(\d{4}-\d{2}-\d{2}[T ][\d:.]+(?:Z|[+-]\d{2}:?\d{2})?)\]?\s*/;
const LEVEL_RE = /(?:^|[\s[(|"])(?:level=)?"?(emerg|alert|crit|critical|err|error|fatal|panic|warn|warning|notice|info|debug|trace)"?(?=[\s\]):|,"]|$)/i;

function parseLine(raw: string, n: number): LogLine {
  const m = LOGREAD_RE.exec(raw);
  if (m) {
    const lv = LEVEL_MAP[m[3].toLowerCase()] ?? "other";
    return { n, raw, ts: m[1], level: lv, levelText: m[3].toLowerCase(), source: m[4], msg: m[5] };
  }
  let rest = raw;
  let ts: string | null = null;
  const t = TS_RE.exec(rest);
  if (t) {
    ts = t[1];
    rest = rest.slice(t[0].length);
  }
  const l = LEVEL_RE.exec(rest);
  const levelText = l ? l[1].toLowerCase() : null;
  return { n, raw, ts, level: levelText ? (LEVEL_MAP[levelText] ?? "other") : "other", levelText, source: null, msg: rest };
}

/** "Wed Nov 18 08:18:18 2026" or ISO, shortened to "08:18:18". The full stamp is the title. */
function shortTs(ts: string): string {
  const m = /(\d{2}:\d{2}:\d{2})/.exec(ts);
  return m ? m[1] : ts;
}

const LEVEL_NAME: Record<Level, string> = { error: "Errors", warn: "Warnings", info: "Info", debug: "Debug", other: "Other" };
/** Three-letter level tag; the colour repeats what the letters say. */
const LEVEL_TAG: Record<Level, { code: string; ink: string }> = {
  error: { code: "ERR", ink: "text-bad-ink" },
  warn: { code: "WRN", ink: "text-warn-ink" },
  info: { code: "INF", ink: "text-muted" },
  debug: { code: "DBG", ink: "text-muted" },
  other: { code: "···", ink: "text-muted" },
};

function Highlight({ text, term }: { text: string; term: string }) {
  if (!term) return <>{text}</>;
  const lower = text.toLowerCase();
  const needle = term.toLowerCase();
  const out: React.ReactNode[] = [];
  let i = 0;
  let k = 0;
  while (i < text.length) {
    const j = lower.indexOf(needle, i);
    if (j < 0) {
      out.push(text.slice(i));
      break;
    }
    if (j > i) out.push(text.slice(i, j));
    out.push(
      <mark key={k++} className="rounded-mark bg-accent-soft text-ink">
        {text.slice(j, j + needle.length)}
      </mark>
    );
    i = j + needle.length;
  }
  return <>{out}</>;
}

export function LogsView({ ctl }: { ctl: SystemController }) {
  const [level, setLevel] = useState<"all" | Level>("all");
  const scroller = useRef<HTMLDivElement>(null);
  const stickToBottomRef = useRef(true);
  const q = ctl.logsQuery;
  const raw = q.data?.logs;

  const lines = useMemo(() => (raw ?? []).map((l, i) => parseLine(l, i + 1)), [raw]);
  const counts = useMemo(() => {
    const c: Record<Level, number> = { error: 0, warn: 0, info: 0, debug: 0, other: 0 };
    for (const l of lines) c[l.level]++;
    return c;
  }, [lines]);
  const shown = level === "all" ? lines : lines.filter((l) => l.level === level);

  // Follow new lines only while the reader is within ~40 px of the bottom.
  useEffect(() => {
    const el = scroller.current;
    if (!el) return;
    if (!ctl.logAutoRefresh || stickToBottomRef.current) {
      el.scrollTop = el.scrollHeight;
    }
  }, [raw, level, ctl.logAutoRefresh]);

  const onLogScroll = () => {
    const el = scroller.current;
    if (!el) return;
    stickToBottomRef.current = el.scrollHeight - el.scrollTop - el.clientHeight <= 40;
  };

  return (
    <section aria-label="Logs">
      <Tabs
        ariaLabel="Log source"
        value={ctl.logSource}
        onChange={ctl.setLogSource}
        options={[
          { id: "system", label: "System" },
          { id: "quecmanager", label: "CellCore service" },
        ]}
      />

      <div className="flex flex-wrap items-center gap-2 py-3">
        <div className="relative min-w-[180px] flex-1 basis-full sm:basis-0">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted" aria-hidden />
          <Input value={ctl.logSearch} onChange={(e) => ctl.setLogSearch(e.target.value)} placeholder="Filter by text" aria-label="Filter log lines by text" className="pl-8 pr-9 font-mono" spellCheck={false} />
          {ctl.logSearch && (
            <button type="button" onClick={() => ctl.setLogSearch("")} aria-label="Clear the filter" className="qm-iconbtn qm-hit absolute right-1 top-1/2 !h-7 !w-7 -translate-y-1/2">
              <X className="h-3.5 w-3.5" aria-hidden />
            </button>
          )}
        </div>
        <Select value={level} onChange={(e) => setLevel(e.target.value as "all" | Level)} className="!w-auto min-w-[9.5rem] flex-1 sm:flex-none" aria-label="Level">
          <option value="all">All levels ({lines.length})</option>
          {(["error", "warn", "info", "debug"] as const).map((lv) => (
            <option key={lv} value={lv}>
              {LEVEL_NAME[lv]} ({counts[lv]})
            </option>
          ))}
        </Select>
        <Select value={ctl.logLines} onChange={(e) => ctl.setLogLines(e.target.value)} className="!w-auto min-w-[7.5rem] flex-1 sm:flex-none" aria-label="Lines to fetch">
          <option value="50">Last 50</option>
          <option value="100">Last 100</option>
          <option value="250">Last 250</option>
        </Select>
        <Button iconOnly onClick={() => q.refetch()} aria-label="Refresh the log" title="Refresh">
          <RefreshCw className={cn("h-4 w-4", q.isFetching && "animate-spin")} aria-hidden />
        </Button>
        <label className="qm-touch ml-auto inline-flex items-center gap-2 text-xs text-ink-2">
          Follow
          <Switch checked={ctl.logAutoRefresh} onChange={ctl.setLogAutoRefresh} ariaLabel="Follow: refresh every 5 seconds" />
        </label>
      </div>

      {q.isError && raw === undefined ? (
        <LoadError title="Couldn't load the log" error={q.error} onRetry={() => void q.refetch()} />
      ) : (
        <div
          ref={scroller}
          onScroll={onLogScroll}
          className={cn("qm-raw max-h-[62vh] min-h-[240px] overflow-auto !px-0 !py-1.5 transition-opacity", q.isPlaceholderData && "opacity-60")}
          aria-busy={q.isPlaceholderData || undefined}
          role="log"
          aria-live="off"
          aria-label={ctl.logSource === "system" ? "System log" : "CellCore service log"}
          tabIndex={0}
        >
          {q.isLoading ? (
            <div className="space-y-2 px-3 py-2">
              {Array.from({ length: 8 }).map((_, i) => (
                <Skeleton key={i} className="h-3.5 bg-rule" />
              ))}
            </div>
          ) : shown.length === 0 ? (
            <EmptyState
              className="px-3 font-sans"
              title={lines.length === 0 ? (ctl.logSearch ? "No lines match the filter" : "The log is empty") : `No ${LEVEL_NAME[level as Level].toLowerCase()} in these lines`}
              hint={lines.length === 0 && ctl.logSearch ? "Clear the filter or fetch more lines." : undefined}
            />
          ) : (
            <ol>
              {shown.map((l) => (
                <li key={l.n} className="grid grid-cols-[2.25rem_minmax(0,1fr)] gap-x-2 px-3 py-px sm:grid-cols-[2.5rem_minmax(0,1fr)]">
                  <span className="select-none text-right text-muted" aria-hidden>
                    {l.n}
                  </span>
                  <div className="min-w-0">
                    {l.ts && (
                      <time className="mr-2 text-muted" title={l.ts}>
                        {shortTs(l.ts)}
                      </time>
                    )}
                    {l.levelText && (
                      <span className={cn("mr-2 font-semibold", LEVEL_TAG[l.level].ink)} title={l.levelText}>
                        {LEVEL_TAG[l.level].code}
                      </span>
                    )}
                    {l.source && <span className="mr-2 text-ink">{l.source}</span>}
                    <span className={l.level === "error" ? "text-bad-ink" : l.level === "warn" ? "text-ink" : undefined}>
                      <Highlight text={l.msg} term={ctl.logSearch} />
                    </span>
                  </div>
                </li>
              ))}
            </ol>
          )}
        </div>
      )}

      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 pt-2 text-xs text-muted">
        <span>
          <span className="qm-fig">
            {shown.length} of {lines.length}
          </span>{" "}
          lines · {ctl.logSource === "system" ? "the OpenWrt system log" : "the CellCore service's own log"} · device and SIM numbers are removed
        </span>
        <span className="flex items-center gap-1">
          <CopyButton value={shown.map((l) => l.raw).join("\n")} label="Copy" />
          <button
            type="button"
            onClick={() => {
              stickToBottomRef.current = true;
              scroller.current?.scrollTo({ top: scroller.current.scrollHeight });
            }}
            className="qm-hit inline-flex items-center gap-1 rounded-tag px-1 py-0.5 text-2xs font-medium text-muted hover:bg-fill hover:text-ink"
          >
            <ArrowDownToLine className="h-3.5 w-3.5" aria-hidden /> Newest
          </button>
        </span>
      </div>
    </section>
  );
}
