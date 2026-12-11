import { memo, useEffect, useMemo, useRef, useState } from "react";
import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, ChevronDown } from "lucide-react";
import { apiFetch } from "../../lib/api";
import { cn, formatBitrate, formatBytes, formatClock, formatDuration } from "../../lib/utils";
import { useObsStore } from "../../stores/obs-store";
import { useLiveness } from "../../stores/ws-store";
import type { EventType, EventsResponse, ObsEvent } from "../../types/obs";
import { Button, Card, CardHeader, Cols, EmptyState, KV, KVGrid, LoadError, SegmentedTabs, Skeleton, StateWord } from "../../components/ui";
import { EVENT_GROUPS, EVENT_META, eventLabel, severityLabel, type EventGroup } from "../../components/obs";
import { PresetChip } from "../network/shared";
import { Verdict } from "../network/VpnParts";
import type { HeaderFn } from "./shared";
import { formatDate, formatDateTime } from "../../lib/format";

type Range = "24h" | "7d" | "all";
type SevFilter = "all" | "attention";

const RANGE_SECS: Record<Range, number | null> = { "24h": 86_400, "7d": 7 * 86_400, all: null };

function typesFor(groups: EventGroup[]): EventType[] {
  return (Object.keys(EVENT_META) as EventType[]).filter((t) => groups.includes(EVENT_META[t].group));
}

function dayKey(ts: number): string {
  const d = new Date(ts * 1000);
  return `${d.getFullYear()}-${d.getMonth()}-${d.getDate()}`;
}

function dayLabel(ts: number): string {
  const d = new Date(ts * 1000);
  const today = new Date();
  const yest = new Date(Date.now() - 86_400_000);
  if (d.toDateString() === today.toDateString()) return "Today";
  if (d.toDateString() === yest.toDateString()) return "Yesterday";
  return formatDate(d);
}

function detailEntries(detail: ObsEvent["detail"]): Array<[string, string]> {
  if (!detail || typeof detail !== "object") return [];
  return Object.entries(detail)
    .filter(([, v]) => v !== null && v !== undefined && v !== "")
    .map(([k, v]) => {
      const label = k.replace(/([A-Z])/g, " $1").toLowerCase();
      if (typeof v === "number" && /bytes/i.test(k)) return [label, formatBytes(v, 1)];
      if (typeof v === "number" && /secs$/i.test(k)) return [label, formatDuration(v)];
      if (typeof v === "number" && /(At|ts)$/.test(k) && v > 1e9) return [label, formatDateTime(v)];
      if (typeof v === "boolean") return [label, v ? "yes" : "no"];
      if (Array.isArray(v) && v.every((x) => typeof x !== "object")) return [label, v.join(", ")];
      if (typeof v === "object") return [label, JSON.stringify(v)];
      return [label, String(v)];
    });
}

/** Events per hour (24 h) or per day (otherwise). Bars are neutral; a bucket holding a warning or a critical event is toned, and the legend names the tones. */
function Density({ events, range }: { events: ObsEvent[]; range: Range }) {
  const slots = range === "24h" ? 24 : 14;
  const width = range === "24h" ? 3600 : 86_400;
  const buckets = useMemo(() => {
    const now = Date.now() / 1000;
    const b = Array.from({ length: slots }, () => ({ n: 0, worst: 0 }));
    for (const e of events) {
      const idx = slots - 1 - Math.floor((now - e.ts) / width);
      if (idx < 0 || idx >= slots) continue;
      b[idx].n += 1;
      b[idx].worst = Math.max(b[idx].worst, e.severity === "critical" ? 2 : e.severity === "warning" ? 1 : 0);
    }
    return b;
  }, [events, slots, width]);
  const max = Math.max(1, ...buckets.map((x) => x.n));
  const unit = range === "24h" ? "hour" : "day";
  return (
    <div>
      <div className="flex h-16 items-end gap-0.5 border-b border-rule-strong" role="img" aria-label={`Events per ${unit}, oldest on the left. Busiest ${unit}: ${max}.`}>
        {buckets.map((b, i) => (
          <div
            key={i}
            title={`${b.n} event${b.n === 1 ? "" : "s"}`}
            className={cn("flex-1 rounded-t-[2px]", b.n === 0 ? "bg-transparent" : b.worst === 2 ? "bg-bad" : b.worst === 1 ? "bg-warn" : "bg-rule-strong")}
            style={{ height: `${b.n === 0 ? 0 : 12 + (b.n / max) * 88}%` }}
          />
        ))}
      </div>
      <div className="mt-1.5 flex flex-wrap items-center justify-between gap-x-4 gap-y-1 text-xs text-muted">
        <span className="qm-fig">{range === "24h" ? "24 h ago" : "14 d ago"}</span>
        <span className="flex items-center gap-3">
          <span className="inline-flex items-center gap-1.5">
            <i className="h-2 w-2 rounded-mark bg-warn" aria-hidden /> Has a warning
          </span>
          <span className="inline-flex items-center gap-1.5">
            <i className="h-2 w-2 rounded-mark bg-bad" aria-hidden /> Has a critical event
          </span>
        </span>
        <span className="qm-fig">now</span>
      </div>
    </div>
  );
}

/**
 * One line of the timeline: time, icon, what happened, and the severity as a word. Opens to show
 * the recorded detail. Memoized: live events are prepended to the cached list without replacing
 * the existing event objects, so only the new lines render.
 */
const TimelineItem = memo(function TimelineItem({ e }: { e: ObsEvent }) {
  const [open, setOpen] = useState(false);
  const Icon = EVENT_META[e.type]?.icon ?? Activity;
  const rows = detailEntries(e.detail);
  const body = (
    <>
      <time className="qm-fig qm-fig-cell w-[72px] shrink-0 text-muted max-sm:w-11" dateTime={new Date(e.ts * 1000).toISOString()}>
        {formatClock(e.ts)}
      </time>
      <Icon className="h-3.5 w-3.5 shrink-0 translate-y-0.5 text-muted" aria-hidden />
      <span className="min-w-0 flex-1">
        <span className="break-words font-[550] text-ink">{e.title}</span>
        <span className="block text-xs text-muted sm:ml-2 sm:inline">{eventLabel(e.type)}</span>
      </span>
      {e.severity !== "info" && <StateWord tone={e.severity === "critical" ? "bad" : "warn"}>{severityLabel(e.severity)}</StateWord>}
      {rows.length > 0 ? <ChevronDown className={cn("h-4 w-4 shrink-0 translate-y-0.5 text-muted", open && "rotate-180")} aria-hidden /> : <span className="w-4 shrink-0" aria-hidden />}
    </>
  );
  return (
    <li className="border-b border-rule last:border-0">
      {rows.length > 0 ? (
        <button type="button" onClick={() => setOpen((v) => !v)} aria-expanded={open} className="flex min-h-11 w-full items-baseline gap-3 py-2.5 text-left hover:bg-fill lg:min-h-0">
          {body}
        </button>
      ) : (
        <div className="flex items-baseline gap-3 py-2.5">{body}</div>
      )}
      {open && rows.length > 0 && (
        <dl className="qm-raw mb-3 grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-0.5 sm:ml-[84px]">
          {rows.map(([k, v]) => (
            <div key={k} className="contents">
              <dt className="text-muted">{k}</dt>
              <dd className="min-w-0 break-all text-ink">{v}</dd>
            </div>
          ))}
        </dl>
      )}
    </li>
  );
});

export function EventsView({ header }: { header: HeaderFn }) {
  const qc = useQueryClient();
  const [range, setRange] = useState<Range>("24h");
  const [sev, setSev] = useState<SevFilter>("all");
  const [groups, setGroups] = useState<EventGroup[]>([]);
  const eventSeq = useObsStore((s) => s.eventSeq);
  const failover = useObsStore((s) => s.failover);
  const liveness = useLiveness();

  const typeParam = groups.length ? typesFor(groups).join(",") : "";
  const sinceSecs = RANGE_SECS[range];
  const q = useQuery({
    queryKey: ["obs-events", range, typeParam],
    queryFn: () => {
      const p = new URLSearchParams({ limit: "1000" });
      if (sinceSecs) p.set("since", String(Math.floor(Date.now() / 1000) - sinceSecs));
      if (typeParam) p.set("type", typeParam);
      return apiFetch<EventsResponse>(`/api/v1/events?${p.toString()}`);
    },
    refetchInterval: 60_000,
    // Another range or kind filter keeps the previous timeline on screen (dimmed) meanwhile.
    placeholderData: keepPreviousData,
  });

  // Prepend matching incoming WS events directly into the query cache (deduped by id, capped at 1000)
  // instead of invalidating and re-fetching GET /api/v1/events?limit=1000 on every event.
  const prevSeqRef = useRef(eventSeq);
  useEffect(() => {
    const delta = eventSeq - prevSeqRef.current;
    prevSeqRef.current = eventSeq;
    if (delta <= 0) return;

    const recent = useObsStore.getState().recent;
    const incoming = recent.slice(0, Math.min(delta, recent.length));
    if (incoming.length === 0) return;

    const allowedTypes = groups.length ? new Set(typesFor(groups)) : null;
    const minTs = sinceSecs != null ? Math.floor(Date.now() / 1000) - sinceSecs : null;
    const matching = incoming.filter((e) => {
      if (allowedTypes && !allowedTypes.has(e.type)) return false;
      if (minTs != null && e.ts < minTs) return false;
      return true;
    });
    if (matching.length === 0) return;

    qc.setQueryData<EventsResponse>(["obs-events", range, typeParam], (old) => {
      if (!old) return old;
      const existingIds = new Set(old.events.map((x) => x.id));
      const fresh = matching.filter((e) => !existingIds.has(e.id));
      if (fresh.length === 0) return old;
      return {
        ...old,
        events: [...fresh, ...old.events].slice(0, 1000),
        stored: Math.min(1000, (old.stored ?? old.events.length) + fresh.length),
      };
    });
  }, [eventSeq, groups, range, sinceSecs, typeParam, qc]);

  const events = useMemo(() => {
    const all = q.data?.events ?? [];
    return sev === "attention" ? all.filter((e) => e.severity !== "info") : all;
  }, [q.data, sev]);

  const byDay = useMemo(() => {
    const out: Array<{ key: string; label: string; items: ObsEvent[] }> = [];
    for (const e of events) {
      const k = dayKey(e.ts);
      const last = out[out.length - 1];
      if (last && last.key === k) last.items.push(e);
      else out.push({ key: k, label: dayLabel(e.ts), items: [e] });
    }
    return out;
  }, [events]);

  const attention = (q.data?.events ?? []).filter((e) => e.severity !== "info").length;
  const total = q.data?.events.length ?? 0;
  const rangeText = range === "24h" ? "in the last 24 hours" : range === "7d" ? "in the last 7 days" : "stored";

  function toggleGroup(g: EventGroup) {
    setGroups((cur) => (cur.includes(g) ? cur.filter((x) => x !== g) : [...cur, g]));
  }

  const headline = q.isLoading ? "Loading events" : total === 0 ? `No events ${rangeText}` : `${total} event${total === 1 ? "" : "s"} ${rangeText}`;

  return (
    <>
      {header(
        <>
          <StateWord tone={liveness.live ? "good" : "warn"}>{liveness.live ? "Live" : liveness.label.split(" ·")[0]}</StateWord>
          <Button variant="secondary" size="sm" className="max-lg:!flex-none" onClick={() => void q.refetch()} loading={q.isFetching}>
            Refresh
          </Button>
        </>
      )}

      <Cols first>
        <section>
          <CardHeader title="Activity" />
          <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-3">
            <Verdict tone={q.isLoading ? "muted" : attention > 0 ? "warn" : "good"} title={headline}>
              {q.isLoading ? "" : attention > 0 ? `${attention} ${attention === 1 ? "is a warning or critical" : "are warnings or critical"}.` : "Nothing above information level."}
            </Verdict>
            <SegmentedTabs
              ariaLabel="Time range"
              options={[
                { id: "24h", label: "24 h" },
                { id: "7d", label: "7 days" },
                { id: "all", label: "All" },
              ]}
              value={range}
              onChange={setRange}
            />
          </div>
          <div className="mt-4">
            <Density events={q.data?.events ?? []} range={range} />
          </div>
        </section>

        <section>
          <CardHeader title="Backup link" meta="Is this gateway carrying the traffic" />
          <Verdict tone={failover?.active ? "warn" : "good"} title={failover?.active ? "Carrying your traffic" : "On standby"}>
            {failover?.active
              ? failover.source === "hint"
                ? "The upstream router reports that it switched to this link."
                : "Traffic has stayed above the idle level, which means the main line is down."
              : "The main line is up. This link is idle and ready."}
          </Verdict>
          <KVGrid className="mt-4" flush>
            {failover?.active && failover.episode && (
              <KV label="This time">
                {formatDuration(Date.now() / 1000 - failover.episode.startedAt)} · {formatBytes(failover.episode.bytes, 1)}
              </KV>
            )}
            <KV label="Traffic now">{formatBitrate(failover?.avgBps ?? 0)}</KV>
            <KV label="Idle level">{formatBitrate(failover?.baselineBps ?? 0)}</KV>
            {failover?.lastEpisode && (
              <KV label="Last time">
                {formatDuration(failover.lastEpisode.durationSecs)} · {formatBytes(failover.lastEpisode.bytes, 1)}
              </KV>
            )}
            <KV label="Times recorded">{failover?.episodesTotal ?? 0}</KV>
          </KVGrid>
        </section>
      </Cols>

      <Card>
        <div className="qm-sec-h flex-wrap">
          <h2 className="qm-eyebrow">Timeline</h2>
          <span className="text-xs text-muted">{events.length > 0 ? `${events.length} shown, newest first` : ""}</span>
          <span className="qm-meta">
            <SegmentedTabs
              ariaLabel="Severity"
              options={[
                { id: "all", label: "All" },
                { id: "attention", label: "Warnings and critical" },
              ]}
              value={sev}
              onChange={setSev}
            />
          </span>
        </div>
        <div className="mb-3 flex flex-wrap items-center gap-2" role="group" aria-label="Filter by kind">
          {EVENT_GROUPS.map((g) => (
            <PresetChip key={g.id} active={groups.includes(g.id)} onClick={() => toggleGroup(g.id)}>
              {g.label}
            </PresetChip>
          ))}
          {groups.length > 0 && (
            <Button variant="link" size="sm" onClick={() => setGroups([])}>
              Show every kind
            </Button>
          )}
        </div>

        {q.isLoading ? (
          <div className="space-y-2" aria-busy="true">
            <Skeleton className="h-9" />
            <Skeleton className="h-9" />
            <Skeleton className="h-9" />
          </div>
        ) : q.isError ? (
          <LoadError title="Could not load events" error={q.error} onRetry={() => void q.refetch()} />
        ) : byDay.length === 0 ? (
          <EmptyState
            title={total === 0 && groups.length === 0 ? "Nothing has happened in this range" : "No events match these filters"}
            hint={total === 0 && groups.length === 0 ? "Band changes, reconnects, failovers and usage alerts are listed here as they happen." : "Choose a longer range or show every kind."}
            action={
              groups.length > 0 || sev !== "all" ? (
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => {
                    setGroups([]);
                    setSev("all");
                  }}
                >
                  Clear filters
                </Button>
              ) : undefined
            }
          />
        ) : (
          byDay.map((day) => (
            <section key={day.key} className={cn("qm-cv-auto mt-4 transition-opacity first:mt-0", q.isPlaceholderData && "opacity-60")} aria-busy={q.isPlaceholderData || undefined}>
              <h3 className="flex items-baseline gap-2 border-b border-rule-strong pb-1.5 text-xs font-[550] text-ink-2">
                {day.label}
                <span className="qm-fig font-normal text-muted">{day.items.length}</span>
              </h3>
              <ol>
                {day.items.map((e) => (
                  <TimelineItem key={e.id} e={e} />
                ))}
              </ol>
            </section>
          ))
        )}
        <p className="mt-4 text-xs text-muted">
          The gateway keeps the newest 1,000 events (<span className="qm-fig">{q.data?.stored ?? 0}</span> stored now). They are saved to storage every hour and at shutdown.
        </p>
      </Card>
    </>
  );
}
