import { useEffect, useMemo, useState } from "react";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { QueryErrorBanner } from "@/components/ui";
import { getEvents } from "@/lib/api";
import { formatDateTime, formatWhen } from "@/lib/format";
import { useObsStore } from "@/stores/obs-store";
import type { EventSeverity, EventsResponse } from "@/types/obs";
import { StatusPill, type PillTone } from "../OrbitalPrimitives";
import type { DockPanelProps } from "./ConsoleDock";

const TONE: Record<EventSeverity, PillTone> = { info: "neutral", warning: "warn", critical: "bad" };
const SINCE = [
  { id: "", label: "Any time" },
  { id: "3600", label: "Last hour" },
  { id: "86400", label: "Last 24 h" },
  { id: "604800", label: "Last 7 days" },
];

const words = (type: string) => type.replaceAll("_", " ");

export function EventsPanel({ active }: DockPanelProps) {
  const [type, setType] = useState("");
  const [severity, setSeverity] = useState("");
  const [since, setSince] = useState("");
  const [limit, setLimit] = useState("100");
  const eventSeq = useObsStore((s) => s.eventSeq);

  const eventsQ = useQuery({
    queryKey: ["dock-events", type, since, limit],
    queryFn: () => {
      const p = new URLSearchParams({ limit });
      if (type) p.set("type", type);
      if (since) p.set("since", String(Math.floor(Date.now() / 1000) - Number(since)));
      return getEvents<EventsResponse>(`?${p}`);
    },
    enabled: active,
    placeholderData: keepPreviousData,
  });
  const { refetch } = eventsQ;

  // Pushed events only announce themselves here; the daemon's ring stays the source of truth.
  useEffect(() => {
    if (active && eventSeq > 0) void refetch();
  }, [active, eventSeq, refetch]);

  const data = eventsQ.data;
  const rows = useMemo(() => (data?.events ?? []).filter((e) => !severity || e.severity === severity), [data, severity]);
  const counts = data?.countsSinceStart ?? {};

  return (
    <div className="space-y-2.5">
      <div className="flex flex-wrap items-center gap-2">
        <select aria-label="Event type" value={type} onChange={(e) => setType(e.target.value)} className="og-input !w-auto max-w-full">
          <option value="">All event types</option>
          {(data?.types ?? []).map((t) => (
            <option key={t} value={t}>
              {words(t)}
              {counts[t] ? ` (${counts[t]})` : ""}
            </option>
          ))}
        </select>
        <select aria-label="Severity" value={severity} onChange={(e) => setSeverity(e.target.value)} className="og-input !w-auto">
          <option value="">All severities</option>
          <option value="info">Info</option>
          <option value="warning">Warning</option>
          <option value="critical">Critical</option>
        </select>
        <select aria-label="Time range" value={since} onChange={(e) => setSince(e.target.value)} className="og-input !w-auto">
          {SINCE.map((s) => (
            <option key={s.id} value={s.id}>
              {s.label}
            </option>
          ))}
        </select>
        <select aria-label="Number of events" value={limit} onChange={(e) => setLimit(e.target.value)} className="og-input !w-auto">
          <option value="100">Latest 100</option>
          <option value="300">Latest 300</option>
          <option value="1000">All (1000)</option>
        </select>
        <button type="button" onClick={() => void refetch()} disabled={eventsQ.isFetching} className="og-btn og-btn-sm">
          Refresh
        </button>
        {data && (
          <span className="tabular ml-auto text-muted">
            {rows.length} shown · {data.stored} stored
          </span>
        )}
      </div>

      <QueryErrorBanner error={eventsQ.error} onRetry={() => void refetch()} />

      {data && rows.length === 0 && <p className="text-muted">No events match these filters.</p>}
      <ul className="space-y-1" aria-label="Events">
        {rows.map((ev) => {
          const detail = ev.detail && Object.keys(ev.detail).length > 0 ? ev.detail : null;
          const line = (
            <>
              <StatusPill tone={TONE[ev.severity] ?? "neutral"}>{words(ev.type)}</StatusPill>
              <span className="min-w-0 flex-1 basis-40 text-ink">{ev.title}</span>
              <time title={formatDateTime(ev.ts)} className="tabular shrink-0 text-muted">
                {formatWhen(ev.ts)}
              </time>
            </>
          );
          return (
            <li key={ev.id} className="rounded-lg border border-rule bg-paper">
              {detail ? (
                <details>
                  <summary className="flex cursor-pointer flex-wrap items-center gap-2 px-2.5 py-1.5">{line}</summary>
                  <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 border-t border-rule px-2.5 py-1.5 font-mono text-[11px]">
                    {Object.entries(detail).map(([k, v]) => (
                      <div key={k} className="contents">
                        <dt className="text-muted">{k}</dt>
                        <dd className="min-w-0 break-words text-ink-2">{typeof v === "object" ? JSON.stringify(v) : String(v)}</dd>
                      </div>
                    ))}
                  </dl>
                </details>
              ) : (
                <div className="flex flex-wrap items-center gap-2 px-2.5 py-1.5">{line}</div>
              )}
            </li>
          );
        })}
      </ul>
    </div>
  );
}
