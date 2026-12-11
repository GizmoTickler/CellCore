import { useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowDown, ArrowUp } from "lucide-react";
import { apiFetch } from "../../lib/api";
import { useDraft } from "../../lib/draft";
import { cn, formatBytes } from "../../lib/utils";
import { gbToBytes, quotaBytesToGbField } from "../../lib/format.ts";
import { useWsStore } from "../../stores/ws-store";
import { useToastStore } from "../../stores/toast-store";
import type { DataUsageState } from "../../types/cellcore";
import type { UsageCycle } from "../../types/obs";
import { Button, Card, CardHeader, Cols, DataTable, EmptyState, Field, Input, KV, KVGrid, Meter, Modal, QueryErrors, SegmentedTabs, Skeleton, StateWord, Switch, TypedConfirm, type Column } from "../../components/ui";
import { Actions, ApplyNote, BigFigure, splitUnit } from "./shared";

type Range = "14" | "30";

const MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];

function parseYmd(s: string): Date | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s);
  return m ? new Date(Date.UTC(+m[1], +m[2] - 1, +m[3])) : null;
}
function ymd(d: Date): string {
  return d.toISOString().slice(0, 10);
}
function monthName(key: string): string {
  const m = /^(\d{4})-(\d{2})$/.exec(key);
  return m ? `${MONTHS[+m[2] - 1]} ${m[1]}` : key;
}
function shortDay(key: string): string {
  const d = parseYmd(key);
  return d ? `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()].slice(0, 3)}` : key;
}

const MIB = 1024 * 1024;

/** Plan meter with the alert thresholds as cuts and the projected end-of-cycle position as a needle. */
function CycleMeter({ cycle }: { cycle: UsageCycle }) {
  const used = cycle.usedPct ?? 0;
  const proj = cycle.projectedPct;
  const tone = used >= 95 ? "bad" : used >= 80 ? "warn" : "accent";
  return (
    <div>
      <div className="relative">
        <Meter pct={used} tone={tone} label={`${used}% of the plan used`} />
        {cycle.thresholds
          .filter((t) => t > 0 && t < 100)
          .map((t) => (
            <span key={t} aria-hidden className="absolute inset-y-0 w-0.5 bg-paper" style={{ left: `${t}%` }} />
          ))}
        {proj != null && proj > used && (
          <span aria-hidden title={`Projected ${proj}%`} className="absolute -inset-y-1 w-0.5 bg-ink" style={{ left: `calc(${Math.min(100, proj)}% - 1px)` }} />
        )}
      </div>
      <div className="mt-2 flex justify-between gap-3 text-xs text-muted">
        <span>
          <span className="qm-fig text-ink-2">{formatBytes(Math.max(0, (cycle.quotaBytes ?? 0) - cycle.totalBytes))}</span> left of{" "}
          <span className="qm-fig text-ink-2">{formatBytes(cycle.quotaBytes ?? 0)}</span>
        </span>
        {proj != null && proj > used && (
          <span className="inline-flex items-center gap-1.5">
            <i aria-hidden className="h-3 w-0.5 bg-ink" /> Projected
          </span>
        )}
      </div>
    </div>
  );
}

function Split({ rx, tx }: { rx: number; tx: number }) {
  return (
    <span className="inline-flex flex-wrap items-center gap-x-3 text-xs text-ink-2">
      <span className="inline-flex items-center gap-1">
        <ArrowDown className="h-3 w-3 text-muted" aria-label="Download" />
        <span className="qm-fig">{formatBytes(rx)}</span>
      </span>
      <span className="inline-flex items-center gap-1">
        <ArrowUp className="h-3 w-3 text-muted" aria-label="Upload" />
        <span className="qm-fig">{formatBytes(tx)}</span>
      </span>
    </span>
  );
}

type MonthRow = { month: string; rxBytes: number; txBytes: number };
const MONTH_COLUMNS: Array<Column<MonthRow>> = [
  { id: "month", header: "Month", cell: (m) => <span className="font-[550]">{monthName(m.month)}</span> },
  { id: "rx", header: "Download", num: true, align: "right", priority: 2, cell: (m) => formatBytes(m.rxBytes) },
  { id: "tx", header: "Upload", num: true, align: "right", priority: 2, cell: (m) => formatBytes(m.txBytes) },
  { id: "total", header: "Total", num: true, align: "right", cell: (m) => formatBytes(m.rxBytes + m.txBytes) },
];

export function UsageView({ usage: queryUsage, loading }: { usage: DataUsageState | null; loading: boolean }) {
  const qc = useQueryClient();
  const push = useToastStore((s) => s.push);
  const wsDataUsage = useWsStore((s) => s.dataUsage);
  const wsUsageSummary = useWsStore((s) => s.usageSummary);
  const setDataUsage = useWsStore((s) => s.setDataUsage);
  const [busy, setBusy] = useState<string | null>(null);
  const [range, setRange] = useState<Range>("14");
  const [picked, setPicked] = useState<string | null>(null);
  const [confirmReset, setConfirmReset] = useState(false);
  const [resetTyped, setResetTyped] = useState(false);

  // Merge fresh REST daily/monthly/policy data with live 1 Hz WebSocket summary counters.
  const usage = useMemo<DataUsageState | null>(() => {
    const base = queryUsage ?? wsDataUsage;
    if (!base) return null;
    const liveSummary = wsUsageSummary ?? base.usageSummary;
    if (liveSummary && liveSummary !== base.usageSummary) {
      return { ...base, usageSummary: liveSummary };
    }
    return base;
  }, [queryUsage, wsDataUsage, wsUsageSummary]);

  // Billing-cycle accounting is computed by the daemon (local dates, short months, projection).
  const cycleQuery = useQuery({
    queryKey: ["usage-cycle"],
    queryFn: () => apiFetch<UsageCycle>("/api/v1/network/data-usage/cycle"),
    refetchInterval: 30_000,
  });
  const cycle = cycleQuery.data ?? null;

  // Drafts: the 30 s polls and live WebSocket usage never overwrite a field being edited.
  const [floorMiBInput, setFloorMiBInput, floorD] = useDraft(
    cycle ? String(Math.round(cycle.alerts.standbyFloorBytes / MIB)) : null,
    ""
  );
  const [cycleDayInput, setCycleDayInput, cycleDayD] = useDraft(usage ? String(usage.billingCycleDay || 1) : null, "1");
  // Plans are sold in decimal GB. A cap saved by an older version as whole GiB is shown as the
  // number the owner typed and stored as real GB on the next save.
  const quotaField = quotaBytesToGbField(usage?.quotaBytes);
  const [quotaGiBInput, setQuotaGiBInput, quotaD] = useDraft(quotaField.gb != null ? String(quotaField.gb) : null, "");

  const stats = useMemo(() => {
    const daily = usage?.daily ?? [];
    const monthly = usage?.monthly ?? [];
    const latestDay = daily[daily.length - 1];
    const latestMonth = monthly[monthly.length - 1];
    const todayRx = usage?.usageSummary?.todayRx ?? latestDay?.rxBytes ?? 0;
    const todayTx = usage?.usageSummary?.todayTx ?? latestDay?.txBytes ?? 0;
    const monthRx = usage?.usageSummary?.monthRx ?? latestMonth?.rxBytes ?? 0;
    const monthTx = usage?.usageSummary?.monthTx ?? latestMonth?.txBytes ?? 0;
    const monthTotal = monthRx + monthTx;

    // Fixed-width window of days ending at the gateway's "today", gaps rendered as empty slots.
    const byDate = new Map(daily.map((e) => [e.date, e]));
    const end = (latestDay && parseYmd(latestDay.date)) || parseYmd(ymd(new Date()))!;
    const n = Number(range);
    const days = Array.from({ length: n }, (_, i) => {
      const dt = new Date(end.getTime() - (n - 1 - i) * 86400000);
      const key = ymd(dt);
      const e = byDate.get(key);
      return { date: key, dom: dt.getUTCDate(), rx: e?.rxBytes ?? 0, tx: e?.txBytes ?? 0, has: !!e };
    });
    const withData = days.filter((x) => x.has);
    const max = Math.max(1, ...days.map((x) => x.rx + x.tx));
    const avg = withData.length ? withData.reduce((s, x) => s + x.rx + x.tx, 0) / withData.length : 0;

    return {
      todayRx,
      todayTx,
      todayTotal: todayRx + todayTx,
      monthRx,
      monthTx,
      monthTotal,
      monthLabel: latestMonth?.month ?? "Current Month",
      monthly: [...monthly].reverse(),
      days,
      max,
      avg,
    };
  }, [usage, range]);

  const sel = stats.days.find((x) => x.date === picked) ?? [...stats.days].reverse().find((x) => x.has) ?? stats.days[stats.days.length - 1];
  // Hero follows the billing cycle when the daemon reports it; calendar month otherwise.
  const heroTotal = cycle ? cycle.totalBytes : stats.monthTotal;
  const heroRx = cycle ? cycle.rxBytes : stats.monthRx;
  const heroTx = cycle ? cycle.txBytes : stats.monthTx;
  const [heroNum, heroUnit] = splitUnit(formatBytes(heroTotal));
  const usedPct = cycle?.usedPct ?? null;
  const labelEvery = range === "30" ? 5 : 2;
  const hasDays = stats.days.some((x) => x.has);
  const peakDay = hasDays ? stats.days.reduce((a, x) => (x.rx + x.tx > a.rx + a.tx ? x : a)) : null;
  const cycleStartIdx = cycle ? stats.days.findIndex((x) => x.date === cycle.cycleStart) : -1;
  const planTone = usedPct == null ? "muted" : usedPct >= 95 ? "bad" : usedPct >= 80 ? "warn" : "good";
  const planWord = usedPct == null ? "No cap set" : usedPct >= 100 ? "Plan used up" : usedPct >= 95 ? "Nearly used up" : usedPct >= 80 ? "Running high" : "Within plan";
  const paceTone = cycle?.projectedPct == null ? "muted" : cycle.projectedPct >= 100 ? "bad" : cycle.projectedPct >= 80 ? "warn" : "good";
  const cycleDayNum = Number(cycleDayInput) || 1;

  async function saveDataUsagePolicy() {
    setBusy("usage-save");
    try {
      const day = Math.min(31, Math.max(1, Number(cycleDayInput) || 1));
      const gib = quotaGiBInput.trim() ? Number(quotaGiBInput) : 0;
      const quotaBytes = Number.isFinite(gib) && gib > 0 ? gbToBytes(gib) : null;
      const res = await apiFetch<{ dataUsage?: DataUsageState }>("/api/v1/network/data-usage", {
        method: "POST",
        body: JSON.stringify({ billingCycleDay: day, quotaBytes }),
      });
      if (res.dataUsage) setDataUsage(res.dataUsage);
      const mib = floorMiBInput.trim() ? Number(floorMiBInput) : 0;
      await apiFetch("/api/v1/network/data-usage/alerts", {
        method: "POST",
        body: JSON.stringify({ standbyFloorBytes: Number.isFinite(mib) && mib > 0 ? Math.round(mib * MIB) : 0 }),
      });
      await Promise.all([qc.invalidateQueries({ queryKey: ["network-data-usage"] }), qc.invalidateQueries({ queryKey: ["usage-cycle"] })]);
      floorD.reset();
      cycleDayD.reset();
      quotaD.reset();
      push("Billing cycle & quota settings saved", "success");
    } catch (e) {
      push("Couldn't save usage settings", "error", e instanceof Error ? e.message : "Failed saving usage settings");
    } finally {
      setBusy(null);
    }
  }

  async function setThresholdAlerts(on: boolean) {
    setBusy("usage-alerts");
    try {
      await apiFetch("/api/v1/network/data-usage/alerts", { method: "POST", body: JSON.stringify({ thresholdsEnabled: on }) });
      await qc.invalidateQueries({ queryKey: ["usage-cycle"] });
    } catch (e) {
      push("Couldn't change quota alerts", "error", e instanceof Error ? e.message : undefined);
    } finally {
      setBusy(null);
    }
  }

  async function resetDataUsage() {
    setBusy("usage-reset");
    try {
      const res = await apiFetch<{ dataUsage?: DataUsageState }>("/api/v1/network/data-usage", {
        method: "DELETE",
      });
      if (res.dataUsage) setDataUsage(res.dataUsage);
      await Promise.all([qc.invalidateQueries({ queryKey: ["network-data-usage"] }), qc.invalidateQueries({ queryKey: ["usage-cycle"] })]);
      push("Persistent data usage rollup cleared", "success");
    } catch (e) {
      push("Reset failed", "error", e instanceof Error ? e.message : undefined);
    } finally {
      setBusy(null);
      setConfirmReset(false);
    }
  }

  return (
    <div>
      <QueryErrors className="mt-4" queries={[["billing cycle totals", cycleQuery]]} />
      <Cols>
        {/* This cycle against the plan. */}
        <section>
          <div className="qm-sec-h flex-wrap">
            <h2 className="qm-eyebrow">{cycle ? "This cycle" : "This month"}</h2>
            <span className="text-xs text-muted">{cycle ? `${shortDay(cycle.cycleStart)} – ${shortDay(cycle.cycleEnd)}` : monthName(stats.monthLabel)}</span>
            <div className="qm-meta">
              <StateWord tone={planTone}>{planWord}</StateWord>
            </div>
          </div>
          {loading && !usage ? (
            <Skeleton className="h-9 w-40" />
          ) : (
            <div className="flex flex-wrap items-end justify-between gap-x-6 gap-y-2">
              <BigFigure value={heroNum} unit={heroUnit} />
              {usedPct != null && (
                <div className="text-sm text-ink-2">
                  <span className="qm-fig text-ink">{Math.round(usedPct ?? 0)}%</span> of the plan
                </div>
              )}
            </div>
          )}
          {cycle?.quotaBytes ? (
            <div className="mt-4">
              <CycleMeter cycle={cycle} />
            </div>
          ) : null}
          <p className="mt-3 text-sm text-ink-2">
            {cycle ? (
              <>
                Day {Math.min(cycle.cycleDays, Math.floor(cycle.daysElapsed) + 1)} of {cycle.cycleDays}, {cycle.daysRemaining} day{cycle.daysRemaining === 1 ? "" : "s"} left.
                {cycle.projectedPct != null ? ` On pace for ${Math.round(cycle.projectedPct)}% of the plan by ${shortDay(cycle.cycleEnd)}.` : ""}
              </>
            ) : (
              "Cellular traffic this calendar month. Totals are kept across restarts."
            )}
          </p>
          <KVGrid cols={2} flush className="mt-3">
            <KV label="Downloaded">{formatBytes(heroRx)}</KV>
            <KV label="Uploaded">{formatBytes(heroTx)}</KV>
          </KVGrid>
        </section>

        {/* Today and where the cycle is heading. */}
        <section>
          <CardHeader title="Today" meta={<Split rx={stats.todayRx} tx={stats.todayTx} />} />
          <BytesValue bytes={stats.todayTotal} />
          <KVGrid className="mt-5 border-t border-rule" flush>
            {cycle ? (
              <>
                <KV label={`Projected by ${shortDay(cycle.cycleEnd)}`}>{formatBytes(cycle.projectedBytes)}</KV>
                <KV label="Pace" text>
                  {cycle.projectedPct != null ? (
                    <StateWord tone={paceTone}>{cycle.projectedPct >= 100 ? "Over the plan" : cycle.projectedPct >= 80 ? "Close to the plan" : "Under the plan"}</StateWord>
                  ) : (
                    <span className="font-normal text-muted">No cap to compare with</span>
                  )}
                </KV>
                {cycle.previousCycle && <KV label="Previous cycle">{formatBytes(cycle.previousCycle.totalBytes)}</KV>}
                <KV label="Since counting began">{formatBytes(cycle.lifetime.rxBytes + cycle.lifetime.txBytes)}</KV>
              </>
            ) : (
              <KV label={`Daily average, last ${range} days`}>{formatBytes(stats.avg)}</KV>
            )}
          </KVGrid>
        </section>
      </Cols>

      {/* Daily chart */}
      <Card>
        <CardHeader
          title="Day by day"
          action={
            <SegmentedTabs<Range>
              ariaLabel="Days shown"
              options={[
                { id: "14", label: "14 days" },
                { id: "30", label: "30 days" },
              ]}
              value={range}
              onChange={setRange}
            />
          }
        />

        {hasDays ? (
          <>
            <div className="flex flex-wrap items-end justify-between gap-x-6 gap-y-1" aria-live="polite">
              <div>
                <div className="text-xs text-muted">{sel ? shortDay(sel.date) : "—"}</div>
                {sel?.has ? <BytesValue bytes={sel.rx + sel.tx} size="md" /> : <div className="mt-1 text-sm text-muted">No data for this day</div>}
              </div>
              {sel?.has && <Split rx={sel.rx} tx={sel.tx} />}
            </div>

            <div className="mt-7 flex gap-2">
              <div className="qm-fig relative h-44 w-11 shrink-0 text-right text-2xs text-muted" aria-hidden>
                {[1, 0.5, 0].map((f) => (
                  <span key={f} className="absolute right-0 -translate-y-1/2 whitespace-nowrap" style={{ top: `${(1 - f) * 100}%` }}>
                    {f === 0 ? "0" : formatBytes(stats.max * f, f === 1 ? 1 : 0)}
                  </span>
                ))}
              </div>
              <div className="min-w-0 flex-1">
                <div className="relative h-44">
                  {[0, 50, 100].map((t) => (
                    <div key={t} aria-hidden className="absolute inset-x-0 border-t border-rule" style={{ top: `${t}%` }} />
                  ))}
                  {cycleStartIdx > 0 && (
                    <div aria-hidden className="absolute inset-y-0 border-l border-dotted border-accent" style={{ left: `${(cycleStartIdx / stats.days.length) * 100}%` }}>
                      <span className="absolute -top-4 left-1 whitespace-nowrap text-2xs text-accent">Cycle starts</span>
                    </div>
                  )}
                  <div className="absolute inset-0 flex items-end">
                    {stats.days.map((x) => {
                      const total = x.rx + x.tx;
                      const h = total > 0 ? Math.max(2, (total / stats.max) * 100) : 0;
                      const active = sel?.date === x.date;
                      const label = `${shortDay(x.date)}: ${x.has ? formatBytes(total) : "no data"}`;
                      return (
                        <button
                          key={x.date}
                          type="button"
                          onClick={() => setPicked(x.date)}
                          title={label}
                          aria-label={label}
                          aria-pressed={active}
                          className="group relative flex h-full min-w-0 flex-1 cursor-pointer flex-col justify-end px-[1.5px] sm:px-1"
                        >
                          {peakDay?.date === x.date && total > 0 && !active && (
                            <span className="qm-fig pointer-events-none absolute left-1/2 -translate-x-1/2 -translate-y-full whitespace-nowrap pb-1 text-2xs text-ink-2" style={{ top: `${100 - h}%` }}>
                              {formatBytes(total, 1)}
                            </span>
                          )}
                          {x.has && total > 0 ? (
                            <span className={cn("block w-full rounded-t-[2px]", active ? "bg-ink" : "bg-rule-strong group-hover:bg-muted")} style={{ height: `${h}%` }} />
                          ) : (
                            <span className="mx-auto block h-px w-2 bg-rule-strong" />
                          )}
                        </button>
                      );
                    })}
                  </div>
                </div>
                <div className="qm-fig mt-2 flex text-2xs text-muted" aria-hidden>
                  {stats.days.map((x, i) => (
                    <span key={x.date} className={cn("min-w-0 flex-1 text-center", sel?.date === x.date && "font-semibold text-ink")}>
                      {(stats.days.length - 1 - i) % labelEvery === 0 || sel?.date === x.date ? x.dom : ""}
                    </span>
                  ))}
                </div>
              </div>
            </div>
            <p className="mt-3 text-xs text-muted">Select a bar to read that day. Each bar is download plus upload.</p>
            <table className="qm-sr-only">
              <caption>Daily cellular data use</caption>
              <thead>
                <tr>
                  <th scope="col">Day</th>
                  <th scope="col">Download</th>
                  <th scope="col">Upload</th>
                </tr>
              </thead>
              <tbody>
                {stats.days
                  .filter((x) => x.has)
                  .map((x) => (
                    <tr key={x.date}>
                      <th scope="row">{shortDay(x.date)}</th>
                      <td>{formatBytes(x.rx)}</td>
                      <td>{formatBytes(x.tx)}</td>
                    </tr>
                  ))}
              </tbody>
            </table>
          </>
        ) : loading ? (
          <Skeleton className="h-44 w-full" />
        ) : (
          <EmptyState title="No daily totals yet" hint="The gateway starts a new total at midnight. The first bar appears once some cellular traffic has been counted." />
        )}
      </Card>

      {/* Plan settings */}
      <Card>
        <CardHeader title="Your plan" subtitle="Used for the plan meter, cycle totals and usage alerts. It does not limit traffic." />
        <Field label="Renews on day" hint="The day of the month your plan resets, 1 to 31." htmlFor="cycle-day" edited={cycleDayD.dirty}>
          <Input id="cycle-day" type="number" inputMode="numeric" min={1} max={31} value={cycleDayInput} onChange={(e) => setCycleDayInput(e.target.value)} className="font-mono" />
          {cycleDayNum >= 29 && <p className="mt-2 text-xs text-muted">In shorter months the cycle renews on the last day of the month.</p>}
        </Field>
        <Field label="Data cap per cycle" hint="In GB, as your carrier states it. Leave empty or 0 for no cap." htmlFor="quota" edited={quotaD.dirty}>
          <div className="flex items-center gap-2">
            <Input id="quota" type="number" inputMode="decimal" min={0} value={quotaGiBInput} onChange={(e) => setQuotaGiBInput(e.target.value)} placeholder="No cap" className="font-mono" />
            <span className="text-xs text-muted">GB</span>
          </div>
          {quotaField.legacyBinary && !quotaD.dirty && (
            <p className="mt-2 max-w-prose text-xs text-muted">
              This cap was stored in binary units ({formatBytes(usage?.quotaBytes ?? 0)}). Save the plan once to store it as exactly {quotaField.gb} GB.
            </p>
          )}
        </Field>
        <Field label="Standby leak alert" hint="A backup link should be nearly idle. Raise an event when a day outside failover uses more than this. 0 turns it off." htmlFor="standby-floor" edited={floorD.dirty}>
          <div className="flex items-center gap-2">
            <Input id="standby-floor" type="number" inputMode="numeric" min={0} value={floorMiBInput} onChange={(e) => setFloorMiBInput(e.target.value)} placeholder="Off" className="font-mono" />
            <span className="whitespace-nowrap text-xs text-muted">MiB per day</span>
          </div>
          <p className="mt-2 text-xs text-muted">
            Today outside failover: <span className="qm-fig text-ink-2">{formatBytes(cycle?.standby.todayBytes ?? 0, 1)}</span>
            {cycle?.standby.alertedToday ? " (alert raised)" : ""}
          </p>
        </Field>
        <Field label="Plan alerts" hint="Raise an event at 50, 80, 95 and 100% of the cap, once per cycle. Applies as soon as you switch it.">
          <Switch checked={cycle?.alerts.thresholdsEnabled ?? true} onChange={(v) => void setThresholdAlerts(v)} disabled={!cycle || busy === "usage-alerts"} ariaLabel="Plan alerts" />
        </Field>
        <Actions>
          <Button variant="primary" onClick={saveDataUsagePolicy} loading={busy === "usage-save"} disabled={busy === "usage-save"}>
            Save plan
          </Button>
        </Actions>
        <ApplyNote effect="Only changes how usage is measured against your plan." persist="Saved with the usage log on the gateway and kept across restarts." />
      </Card>

      <Cols>
        {/* Monthly history */}
        <section>
          <CardHeader title="Month by month" subtitle="Calendar months, not billing cycles. Kept for up to two years." />
          <DataTable
            caption="Cellular data use per calendar month"
            columns={MONTH_COLUMNS}
            rows={stats.monthly}
            rowKey={(m) => m.month}
            empty={loading ? <Skeleton className="h-24 w-full" /> : <EmptyState title="No months recorded yet" hint="A month appears here after its first day of traffic." />}
          />
        </section>
        <section>
          <CardHeader title="Clear usage history" />
          <p className="max-w-prose text-sm text-ink-2">Deletes every daily and monthly total stored on the gateway and starts counting from zero. Your plan settings are kept.</p>
          <Button className="mt-4" variant="secondary" onClick={() => setConfirmReset(true)} disabled={busy === "usage-reset"}>
            Clear history…
          </Button>
        </section>
      </Cols>

      <Modal open={confirmReset} onClose={() => setConfirmReset(false)} title="Clear all usage history?">
        <p>
          This permanently deletes every daily and monthly total stored on the gateway. Counting starts again from zero; your plan
          settings are kept. It cannot be undone.
        </p>
        {confirmReset && <TypedConfirm className="mt-4" word="clear" onMatch={setResetTyped} />}
        <div className="mt-5 flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">
          <Button variant="secondary" onClick={() => setConfirmReset(false)}>
            Keep history
          </Button>
          <Button variant="danger" onClick={resetDataUsage} loading={busy === "usage-reset"} disabled={busy === "usage-reset" || !resetTyped}>
            Clear history
          </Button>
        </div>
      </Modal>
    </div>
  );
}

function BytesValue({ bytes, size = "lg" }: { bytes: number; size?: "md" | "lg" }) {
  const [v, u] = splitUnit(formatBytes(bytes));
  return <BigFigure value={v} unit={u} size={size} className="mt-1" />;
}
