import { useEffect, useMemo, useState } from "react";
import { ExternalLink, RefreshCw } from "lucide-react";
import {
  Button,
  Callout,
  Card,
  CardHeader,
  DataTable,
  EmptyState,
  Figure,
  Meter,
  PageHeader,
  Skeleton,
  Tabs,
  Tag,
  Term,
  type Column,
} from "../../components/ui";
import { buildCellMapperUrl, describeChannel, getCarrierMeta, normalizePlmn } from "../../lib/rf";
import type { NeighborCellInfo, ServingCellInfo } from "../../types/cellcore";
import { ConfirmModal, RsrpCell, deltaDb } from "./shared";
import { FailoverWarning } from "../../components/obs";
import { formatDateTime } from "../../lib/format";

/** The daemon's "2026-12-05 00:27" as "5 Dec 00:27"; anything unparseable is shown as sent. */
function scanWhen(ts: string): string {
  const d = new Date(ts.replace(" ", "T"));
  return Number.isNaN(d.getTime()) ? ts : formatDateTime(d);
}

export interface QscanEntry {
  rat: string;
  mcc: string;
  mnc: string;
  arfcn: number;
  pci: number;
  rsrp: number | null;
  rsrq: number | null;
  scs: string;
  band: string;
}

/** A survey usually finishes inside this many seconds; the progress bar is paced against it. */
const SURVEY_TYPICAL_SECS = 90;

function clock(secs: number): string {
  return `${Math.floor(secs / 60)}:${String(secs % 60).padStart(2, "0")}`;
}

/** Seconds since the survey was first seen running in this view; 0 when it is not running. */
function useElapsed(running: boolean): number {
  const [startedAt, setStartedAt] = useState<number | null>(null);
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!running) {
      setStartedAt(null);
      return;
    }
    setStartedAt(Date.now());
    setNow(Date.now());
    const id = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [running]);
  return running && startedAt != null ? Math.max(0, Math.round((now - startedAt) / 1000)) : 0;
}

type SurveyRow = QscanEntry & { key: string; operator: string; plmn: string; chan: { band: string; mhz: number | null }; serving: boolean };

export function ScanView({
  loading,
  fetching,
  neighbors,
  serving,
  scanRunning,
  scanResult,
  busy,
  onRefresh,
  onStartScan,
  onClearScan,
  onUseNeighbor,
  onUseScan,
}: {
  loading: boolean;
  fetching: boolean;
  neighbors: NeighborCellInfo[];
  serving: ServingCellInfo | null;
  scanRunning: boolean;
  scanResult?: { status?: string; timestamp?: string; entries?: QscanEntry[]; raw?: string; error?: string } | null;
  busy: string | null;
  onRefresh: () => void;
  onStartScan: () => Promise<void>;
  onClearScan: () => void;
  onUseNeighbor: (n: NeighborCellInfo) => void;
  onUseScan: (c: QscanEntry) => void;
}) {
  const [confirmScan, setConfirmScan] = useState(false);
  const [carrierFilter, setCarrierFilter] = useState<string>("all");
  const elapsed = useElapsed(scanRunning);
  const sortedNeighbors = useMemo(() => [...neighbors].sort((a, b) => (b.rsrp ?? -999) - (a.rsrp ?? -999)), [neighbors]);
  const best = sortedNeighbors[0] ?? null;
  const servingRsrp = serving?.rsrp ?? null;
  const advantage = best?.rsrp != null && servingRsrp != null ? Math.round((best.rsrp - servingRsrp) * 10) / 10 : null;
  const betterExists = advantage != null && advantage >= 3;

  const entries = scanResult?.entries ?? [];
  const groups = useMemo(() => {
    const map = new Map<string, QscanEntry[]>();
    for (const e of entries) {
      const k = normalizePlmn(e.mcc, e.mnc);
      map.set(k, [...(map.get(k) ?? []), e]);
    }
    return [...map.entries()]
      .map(([k, list]) => {
        const sorted = [...list].sort((a, b) => (b.rsrp ?? -999) - (a.rsrp ?? -999));
        const top = sorted[0];
        return {
          key: k,
          mcc: top.mcc,
          mnc: top.mnc,
          name: getCarrierMeta(top.mcc, top.mnc).name,
          cells: sorted,
          best: Math.max(...sorted.map((c) => c.rsrp ?? -999)),
          hasNr: sorted.some((c) => c.rat.toUpperCase().includes("NR")),
        };
      })
      .sort((a, b) => b.best - a.best || b.cells.length - a.cells.length);
  }, [entries]);
  const servingPlmn = serving ? normalizePlmn(serving.mcc, serving.mnc) : null;
  const filter = carrierFilter !== "all" && groups.some((g) => g.key === carrierFilter) ? carrierFilter : "all";
  const activeGroup = groups.find((g) => g.key === filter) ?? null;

  const surveyRows: SurveyRow[] = useMemo(
    () =>
      groups
        .filter((g) => filter === "all" || g.key === filter)
        .flatMap((g) =>
          g.cells.map((c, i) => ({
            ...c,
            key: `${g.key}-${c.arfcn}-${c.pci}-${i}`,
            operator: g.name,
            plmn: g.key,
            chan: describeChannel(c.rat, c.arfcn, c.band),
            serving: serving != null && serving.pci === c.pci && serving.arfcn === c.arfcn,
          }))
        )
        .sort((a, b) => (b.rsrp ?? -999) - (a.rsrp ?? -999)),
    [groups, filter, serving]
  );

  const hasSurvey = entries.length > 0 || Boolean(scanResult?.raw) || scanResult?.status === "completed";

  const neighborColumns: Array<Column<NeighborCellInfo>> = [
    {
      id: "pci",
      header: <Term k="pci">PCI</Term>,
      num: true,
      width: "64px",
      cell: (n) => n.pci ?? "—",
    },
    { id: "rat", header: "Network", width: "84px", cell: (n) => <Tag>{n.rat.includes("NR") ? "5G" : "LTE"}</Tag> },
    {
      id: "rsrp",
      header: (
        <>
          <Term k="rsrp">RSRP</Term> <span className="normal-case tracking-normal">dBm</span>
        </>
      ),
      cell: (n) => <RsrpCell value={n.rsrp} />,
    },
    {
      id: "delta",
      header: "vs serving",
      num: true,
      align: "right",
      cell: (n) => {
        const d = deltaDb(n.rsrp, servingRsrp);
        return d ? <span className={n.rsrp != null && servingRsrp != null && n.rsrp - servingRsrp >= 3 ? "text-ink" : "text-muted"}>{d}</span> : <span className="text-muted">—</span>;
      },
    },
    { id: "arfcn", header: <Term k="arfcn">ARFCN</Term>, num: true, priority: 2, cell: (n) => n.arfcn ?? "—" },
    { id: "sinr", header: <><Term k="sinr">SINR</Term> <span className="normal-case tracking-normal">dB</span></>, num: true, align: "right", priority: 2, cell: (n) => <Figure value={n.sinr} /> },
    {
      id: "type",
      header: "Channel",
      priority: 3,
      cell: (n) => <span className="text-ink-2">{n.type === "intra" ? "Same as serving" : "Different"}</span>,
      foldText: (n) => (n.type === "intra" ? "same as serving" : "different"),
    },
  ];

  const surveyColumns: Array<Column<SurveyRow>> = [
    {
      id: "band",
      header: <Term k="band">Band</Term>,
      cell: (c) => (
        <span className="inline-flex items-center gap-2">
          <span className="qm-fig qm-fig-cell text-ink">{c.chan.band}</span>
          <Tag>{c.rat.toUpperCase().includes("NR") ? "5G" : "LTE"}</Tag>
          {c.serving && <Tag solid>Serving</Tag>}
        </span>
      ),
    },
    { id: "pci", header: "PCI", num: true, cell: (c) => c.pci },
    {
      id: "rsrp",
      header: (
        <>
          RSRP <span className="normal-case tracking-normal">dBm</span>
        </>
      ),
      cell: (c) => <RsrpCell value={c.rsrp} />,
      width: "26%",
    },
    { id: "rsrq", header: <><Term k="rsrq">RSRQ</Term> <span className="normal-case tracking-normal">dB</span></>, num: true, align: "right", priority: 2, cell: (c) => <Figure value={c.rsrq} /> },
    { id: "arfcn", header: "ARFCN", num: true, priority: 2, cell: (c) => c.arfcn },
    {
      id: "mhz",
      header: "Frequency",
      num: true,
      priority: 3,
      cell: (c) => (
        <>
          {c.chan.mhz != null ? Math.round(c.chan.mhz) : "—"}
          <span className="qm-unit font-sans"> MHz</span>
          {c.scs && <span className="text-muted"> · {c.scs} kHz</span>}
        </>
      ),
      foldText: (c) => `${c.chan.mhz != null ? Math.round(c.chan.mhz) : "—"} MHz${c.scs ? ` · ${c.scs} kHz` : ""}`,
    },
    ...(filter === "all"
      ? ([
          {
            id: "op",
            header: "Operator",
            priority: 2,
            cell: (c) => (
              <span className="text-ink-2">
                {c.operator}
                {c.plmn === servingPlmn && <span className="text-muted"> (yours)</span>}
              </span>
            ),
            foldText: (c) => c.operator,
          },
        ] as Array<Column<SurveyRow>>)
      : []),
  ];

  return (
    <>
      <PageHeader
        section="/cellular"
        sub="scan"
        actions={
          <>
            <Button onClick={onRefresh} disabled={fetching} title="Read the neighbouring cells again">
              <RefreshCw className="h-4 w-4" aria-hidden />
              Refresh
            </Button>
            <Button variant="primary" onClick={() => setConfirmScan(true)} disabled={busy === "qscan" || scanRunning}>
              {scanRunning ? (
                "Survey running"
              ) : (
                <>
                  Run <span className="max-sm:hidden">full</span> survey
                </>
              )}
            </Button>
          </>
        }
      />

      {loading ? (
        <Skeleton className="mt-4 h-14" />
      ) : neighbors.length === 0 ? (
        <Callout tone="info" className="mt-4" title="The modem hears no neighbouring cells right now">
          {serving ? (
            <>
              It is on <span className="qm-fig text-ink">{serving.band}</span>, cell <span className="qm-fig text-ink">{serving.pci ?? "—"}</span>. Refresh in a
              few seconds, or run a full survey to look on every band.
            </>
          ) : (
            "Refresh in a few seconds, or run a full survey to look on every band."
          )}
        </Callout>
      ) : betterExists && best ? (
        <Callout
          tone="warn"
          className="mt-4"
          title={`A neighbouring cell is ${advantage} dB stronger than the one in use`}
          action={
            <Button size="sm" onClick={() => onUseNeighbor(best)}>
              Lock to cell {best.pci ?? ""}
            </Button>
          }
        >
          Cell <span className="qm-fig">{best.pci ?? "—"}</span> at <span className="qm-fig">{best.rsrp ?? "—"} dBm</span>
          {serving && (
            <>
              ; you are on cell <span className="qm-fig">{serving.pci ?? "—"}</span> at <span className="qm-fig">{servingRsrp ?? "—"} dBm</span>
            </>
          )}
          . The modem normally moves on its own; lock only if it does not.
        </Callout>
      ) : (
        <Callout tone="good" className="mt-4" title="You are on the strongest cell nearby">
          {serving && (
            <>
              <span className="qm-fig">{serving.band}</span>, cell <span className="qm-fig">{serving.pci ?? "—"}</span> at{" "}
              <span className="qm-fig">{servingRsrp ?? "—"} dBm</span>.{" "}
            </>
          )}
          {best && (
            <>
              The best neighbour is cell <span className="qm-fig">{best.pci ?? "—"}</span> at <span className="qm-fig">{best.rsrp ?? "—"} dBm</span>.
            </>
          )}
        </Callout>
      )}

      <Card>
        <CardHeader
          title="Neighbouring cells"
          subtitle="Cells of your operator that the modem is measuring right now, strongest first. Reading them does not interrupt data."
          meta={sortedNeighbors.length > 0 ? `${sortedNeighbors.length} heard` : undefined}
        />
        {loading ? (
          <Skeleton className="h-40" />
        ) : (
          <DataTable
            caption="Neighbouring cells"
            columns={neighborColumns}
            rows={sortedNeighbors}
            rowKey={(n, i) => `${n.arfcn}-${n.pci}-${i}`}
            empty={<EmptyState title="Nothing to compare" hint="The modem is not reporting neighbouring cells at the moment. Refresh in a few seconds." />}
            rowActions={(n) => (
              <Button size="sm" variant="ghost" onClick={() => onUseNeighbor(n)} aria-label={`Lock to cell ${n.pci ?? ""}`}>
                Lock
              </Button>
            )}
          />
        )}
      </Card>

      <Card>
        <CardHeader
          title="Full survey"
          subtitle={
            scanRunning
              ? "The modem is tuning through every band."
              : scanResult?.timestamp
                ? `Every cell in range, for every operator. Last run ${scanWhen(scanResult.timestamp)}.`
                : "Every cell in range, for every operator."
          }
          action={
            hasSurvey && !scanRunning ? (
              <Button size="sm" variant="ghost" destructive onClick={onClearScan} disabled={busy === "qscan-clear"}>
                Clear results
              </Button>
            ) : undefined
          }
        />

        {scanResult?.error && (
          <Callout tone="bad" className="mb-4" title="The last survey did not finish">
            {scanResult.error}
          </Callout>
        )}

        {scanRunning ? (
          <div className="max-w-xl py-2" role="status">
            <div className="mb-2 flex items-baseline gap-3">
              <span className="font-[550] text-ink">Survey running</span>
              <span className="qm-fig qm-fig-sm ml-auto">{clock(elapsed)}</span>
            </div>
            <Meter pct={Math.min(96, (elapsed / SURVEY_TYPICAL_SECS) * 100)} tone="accent" label="Survey progress, estimated" />
            <p className="mt-2 text-xs text-muted">
              Usually 30 to 90 seconds; the bar is an estimate against that. Data is paused until it finishes, and results appear here on their own.
            </p>
          </div>
        ) : loading ? (
          <Skeleton className="h-40" />
        ) : groups.length > 0 ? (
          <>
            <Tabs
              ariaLabel="Operator"
              className="mb-3"
              value={filter}
              onChange={setCarrierFilter}
              options={[{ id: "all", label: "All operators", badge: entries.length }, ...groups.map((g) => ({ id: g.key, label: g.name, badge: g.cells.length }))]}
            />
            {activeGroup && (
              <p className="mb-3 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted">
                <span>
                  Network code <span className="qm-fig text-ink-2">{activeGroup.key}</span>
                </span>
                {activeGroup.key === servingPlmn && <span>Your operator</span>}
                <span>
                  Strongest <span className="qm-fig text-ink-2">{activeGroup.best > -900 ? `${activeGroup.best} dBm` : "—"}</span>
                </span>
                <a
                  href={buildCellMapperUrl(activeGroup.mcc, activeGroup.mnc, activeGroup.hasNr ? "NR5G" : "LTE")}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="qm-link inline-flex items-center gap-1"
                >
                  Tower map on CellMapper <ExternalLink className="h-3 w-3" aria-hidden />
                </a>
              </p>
            )}
            <div role="tabpanel">
              <DataTable
                caption="Cells found by the survey"
                columns={surveyColumns}
                rows={surveyRows}
                rowKey={(c) => c.key}
                rowActions={(c) => (
                  <Button size="sm" variant="ghost" onClick={() => onUseScan(c)} aria-label={`Lock to cell ${c.pci}`}>
                    Lock
                  </Button>
                )}
              />
            </div>
          </>
        ) : scanResult?.raw ? (
          <pre className="qm-raw max-h-64 overflow-auto whitespace-pre-wrap">{scanResult.raw}</pre>
        ) : scanResult?.status === "completed" ? (
          <EmptyState title="The survey found no cells" hint="It finished without hearing any cell in range. Check the antennas, then run it again." />
        ) : (
          <EmptyState
            title="No survey yet"
            hint="A survey lists every cell in range for every operator. It takes 30 to 90 seconds, and data is paused while the radio tunes through each band."
            action={
              <Button onClick={() => setConfirmScan(true)} disabled={busy === "qscan"}>
                Run full survey
              </Button>
            }
          />
        )}
      </Card>

      <ConfirmModal
        open={confirmScan}
        title="Run a full survey?"
        body={
          <>
            <FailoverWarning action="A survey" />
            <p>The modem tunes through every band to find all cells in range. It takes 30 to 90 seconds.</p>
            <p className="font-[550] text-ink">Data is paused while the survey runs.</p>
          </>
        }
        confirmLabel="Start survey"
        tone="primary"
        busy={busy === "qscan"}
        onClose={() => setConfirmScan(false)}
        onConfirm={async () => {
          setConfirmScan(false);
          await onStartScan();
        }}
      />
    </>
  );
}
