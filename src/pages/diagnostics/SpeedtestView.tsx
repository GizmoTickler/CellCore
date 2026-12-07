import React, { useEffect, useMemo, useState } from "react";
import { ArrowDown, ArrowUp, Loader2, Minus } from "lucide-react";
import { apiFetch } from "../../lib/api";
import { disruptiveFetch, isCancelled } from "../../lib/disruptive";
import { fmtSigned } from "../../lib/format.ts";
import { cn } from "../../lib/utils";
import { useWsStore } from "../../stores/ws-store";
import { useToastStore } from "../../stores/toast-store";
import type { SpeedtestRun } from "../../types/cellcore";
import { Button, Callout, Card, CardHeader, Cols, DataTable, EmptyState, Fact, Facts, KV, KVGrid, Meter, Modal, SegmentedTabs, Select, StateWord, Tag, Term, type Column } from "../../components/ui";
import { loadSpeedtestPref, saveSpeedtestPref, speedtestStartBody, type SpeedtestEngine, type SpeedtestPref } from "../../lib/speedtest-pref";
import { LegendSwatch, LineChart, type ChartMarker } from "../../components/Charts";
import { DASH, errMsg, fmtMbps, gradeMeta, median, whenParts, type HeaderFn } from "./shared";

interface OoklaServer {
  id: number;
  host: string;
  name: string;
  sponsor: string;
  country: string;
  distanceKm: number | null;
}

const ENGINES: Array<{ id: SpeedtestEngine; label: string }> = [
  { id: "cloudflare", label: "Cloudflare" },
  { id: "ookla", label: "Ookla" },
];

/** Engine choice, and for Ookla the server: nearest by latency, or one from the nearby list. */
function EnginePicker({ pref, onChange, disabled }: { pref: SpeedtestPref; onChange: (p: SpeedtestPref) => void; disabled: boolean }) {
  const [servers, setServers] = useState<OoklaServer[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const ookla = pref.engine === "ookla";

  useEffect(() => {
    if (!ookla || servers) return;
    let live = true;
    apiFetch<{ servers: OoklaServer[] }>("/api/v1/speedtest/servers")
      .then((r) => {
        if (live) {
          setServers(r.servers ?? []);
          setError(null);
        }
      })
      .catch((e) => live && setError(errMsg(e, "Couldn't load the Ookla server list")));
    return () => {
      live = false;
    };
  }, [ookla, servers]);

  const known = pref.serverId == null || (servers ?? []).some((s) => s.id === pref.serverId);
  return (
    <div className="mt-5 flex flex-wrap items-center gap-x-3 gap-y-2">
      <SegmentedTabs
        ariaLabel="Speed test servers"
        options={ENGINES}
        value={pref.engine}
        onChange={(engine) => !disabled && onChange({ engine, serverId: engine === "ookla" ? pref.serverId : null })}
      />
      {ookla && (
        <Select
          aria-label="Ookla server"
          className="w-auto min-w-0 max-w-full flex-1 basis-56"
          disabled={disabled || (!servers && !error)}
          value={pref.serverId == null ? "" : String(pref.serverId)}
          onChange={(e) => onChange({ engine: "ookla", serverId: e.target.value ? Number(e.target.value) : null })}
        >
          <option value="">Nearest (lowest latency)</option>
          {!known && pref.serverId != null && <option value={String(pref.serverId)}>Server {pref.serverId}</option>}
          {(servers ?? []).map((s) => (
            <option key={s.id} value={String(s.id)}>
              {[s.sponsor || `Server ${s.id}`, s.name, s.distanceKm != null ? `${Math.round(s.distanceKm)} km` : ""].filter(Boolean).join(" · ")}
            </option>
          ))}
        </Select>
      )}
      {ookla && error && <p className="basis-full text-xs text-muted">{error}</p>}
    </div>
  );
}

const STEPS = [
  { id: "ping", label: "Latency" },
  { id: "download", label: "Download" },
  { id: "upload", label: "Upload" },
  { id: "complete", label: "Done" },
] as const;

const ms = (v: number | null | undefined) => (v != null && Number.isFinite(v) && v > 0 ? `${v} ms` : DASH);

/** One of the two headline rates: the series swatch and name, then the figure. */
function Rate({ label, index, value }: { label: string; index: 0 | 1; value: number | null | undefined }) {
  return (
    <div className="min-w-0">
      <div className="flex items-center gap-2 text-xs text-muted">
        <LegendSwatch index={index} />
        <span className="font-[550] text-ink-2">{label}</span>
        <span>Mbps</span>
      </div>
      <div className={cn("qm-fig qm-fig-xl mt-2", (value == null || !Number.isFinite(value) || value <= 0) && "text-muted")}>{fmtMbps(value)}</div>
    </div>
  );
}

/** The latest run against the median of the saved ones. A word and an arrow, never colour alone. */
function Delta({ latest, base }: { latest: number; base: number | null }) {
  if (base == null || base === 0) return null;
  const pct = Math.round(((latest - base) / base) * 100);
  const flat = Math.abs(pct) < 5;
  const Icon = flat ? Minus : pct > 0 ? ArrowUp : ArrowDown;
  return (
    <span className="inline-flex items-center gap-1 text-xs text-muted" title="Latest run compared with the median of saved runs">
      <Icon className="h-3 w-3" aria-hidden />
      {flat ? "Latest run is typical" : `Latest run ${Math.abs(pct)}% ${pct > 0 ? "above" : "below"}`}
    </span>
  );
}

function Grade({ grade }: { grade: string | null | undefined }) {
  const g = grade && grade !== "--" ? grade : "";
  return g ? <StateWord tone={gradeMeta(g).tone}>{g}</StateWord> : <span className="text-muted">{DASH}</span>;
}

interface SpeedtestRfSnapshotCompat {
  rat?: string | null;
  band?: string | null;
  pci?: number | null;
  caCount?: number | null;
  caBandwidthMhz?: number | null;
  rsrp?: number | null;
  sinr?: number | null;
}

function getRunRf(run: Partial<SpeedtestRun> | null | undefined): SpeedtestRfSnapshotCompat | null {
  if (!run || typeof run !== "object") return null;
  const rf = (run as Partial<SpeedtestRun> & { rf?: SpeedtestRfSnapshotCompat | null }).rf;
  if (!rf || typeof rf !== "object") return null;
  if (!rf.band && !rf.rat && rf.pci == null && rf.rsrp == null && rf.sinr == null && rf.caBandwidthMhz == null) {
    return null;
  }
  return rf;
}

/** Radio conditions captured with a run, as one line: "n41 · 200 MHz · 4 carriers · −75 dBm". */
function rfText(rf: SpeedtestRfSnapshotCompat): string {
  return [
    rf.band || rf.rat || "",
    rf.caBandwidthMhz != null && Number.isFinite(rf.caBandwidthMhz) ? `${Math.round(rf.caBandwidthMhz)} MHz` : "",
    rf.caCount != null && rf.caCount > 1 ? `${rf.caCount} carriers` : "",
    rf.rsrp != null ? `${fmtSigned(rf.rsrp)} dBm` : "",
  ]
    .filter(Boolean)
    .join(" · ");
}

/** What the radio is doing right now: the carriers in use. Updates with the modem frames. */
const LiveRadio = React.memo(function LiveRadio() {
  const modem = useWsStore((s) => s.modem);
  if (!modem || modem.carriers.length === 0) return null;
  const totalMhz = Math.round(modem.carriers.reduce((acc, c) => acc + (c.bandwidthMhz ?? 0), 0));
  return (
    <div className="mt-5 border-t border-rule pt-4">
      <div className="qm-sec-h">
        <h3 className="qm-eyebrow">Radio now</h3>
        <span className="qm-meta">
          {modem.carriers.length} carrier{modem.carriers.length === 1 ? "" : "s"} · {totalMhz} MHz
          {modem.serving?.sinr != null ? ` · SINR ${fmtSigned(modem.serving.sinr)} dB` : ""}
        </span>
      </div>
      <ul className="flex flex-wrap gap-x-4 gap-y-2 text-xs text-ink-2">
        {modem.carriers.map((c, idx) => {
          const isPcc = c.role === "PCC";
          const state = !isPcc && c.pcellState === 2 ? "active" : !isPcc && c.pcellState === 1 ? "idle" : "";
          return (
            <li key={`${c.role}-${c.arfcn}-${idx}`} className="inline-flex items-center gap-1.5">
              <Tag solid={isPcc}>{c.role}</Tag>
              <span className="qm-fig">
                {c.band}
                {c.bandwidthMhz ? ` ${c.bandwidthMhz} MHz` : ""}
                {c.dlMimoLayers ? ` ${c.dlMimoLayers}×${c.ulMimoLayers || 0}` : ""}
              </span>
              {state && <span className="text-muted">{state}</span>}
            </li>
          );
        })}
      </ul>
    </div>
  );
});

export function SpeedtestView({ header }: { header: HeaderFn }) {
  const push = useToastStore((s) => s.push);
  const [busy, setBusy] = useState<string | null>(null);
  const [confirmClear, setConfirmClear] = useState(false);
  const [pref, setPref] = useState<SpeedtestPref>(loadSpeedtestPref);
  const choosePref = (p: SpeedtestPref) => {
    setPref(p);
    saveSpeedtestPref(p);
  };

  const speedtest = useWsStore((s) => s.speedtest);
  const speedtestHistory = useWsStore((s) => s.speedtestHistory);
  const refreshSpeedtestHistory = useWsStore((s) => s.refreshSpeedtestHistory);
  const resetSpeedtest = useWsStore((s) => s.resetSpeedtest);

  useEffect(() => {
    void refreshSpeedtestHistory();
  }, [refreshSpeedtestHistory]);

  async function startSpeedtestRun() {
    setBusy("speedtest");
    try {
      await disruptiveFetch("speedtest", "/api/v1/speedtest/start", {
        method: "POST",
        body: speedtestStartBody(pref),
      });
      resetSpeedtest();
    } catch (e) {
      if (!isCancelled(e)) push("Couldn't start the speedtest", "error", errMsg(e, "Failed to start speedtest"));
    } finally {
      setBusy(null);
    }
  }

  async function stopSpeedtestRun() {
    setBusy("speedtest-stop");
    try {
      await apiFetch("/api/v1/speedtest/stop", { method: "POST", body: "{}" });
    } catch (e) {
      push("Couldn't stop the speedtest", "error", errMsg(e, "Failed to stop speedtest"));
    } finally {
      setBusy(null);
    }
  }

  async function clearSpeedtestHistory() {
    setBusy("speedtest-clear");
    try {
      await apiFetch("/api/v1/speedtest/history", { method: "DELETE" });
      await refreshSpeedtestHistory();
      push("Speedtest history cleared", "success");
    } catch (e) {
      push("Couldn't clear history", "error", errMsg(e, "Failed clearing history"));
    } finally {
      setBusy(null);
      setConfirmClear(false);
    }
  }

  const liveSamples = speedtest.samples ?? [];
  const isLive = speedtest.phase !== "idle";
  const running = speedtest.running;
  const activeRunDisplay: Partial<SpeedtestRun> | null = isLive
    ? {
        downloadMbps: speedtest.downloadMbps ?? 0,
        uploadMbps: speedtest.uploadMbps ?? 0,
        pingMs: speedtest.pingMs ?? 0,
        jitterMs: speedtest.jitterMs ?? 0,
        dlLatencyIqm: speedtest.dlLatencyIqm,
        ulLatencyIqm: speedtest.ulLatencyIqm,
        bufferbloatGrade: speedtest.bufferbloatGrade ?? "--",
        serverName: speedtest.serverName,
        serverLocation: speedtest.serverLocation,
        isp: speedtest.isp,
        packetLoss: speedtest.packetLoss,
      }
    : speedtestHistory[0] ?? null;

  const rawGrade = activeRunDisplay?.bufferbloatGrade || "--";
  const grade = (running && !speedtest.bufferbloatGrade) || rawGrade === "--" ? "" : rawGrade;
  const gm = gradeMeta(grade);
  const idlePing = activeRunDisplay?.pingMs || null;
  const loadedDl = activeRunDisplay?.dlLatencyIqm ?? null;
  const loadedUl = activeRunDisplay?.ulLatencyIqm ?? null;
  const worstLoaded = Math.max(loadedDl ?? 0, loadedUl ?? 0) || null;
  const addedLag = idlePing && worstLoaded ? Math.max(0, Math.round(worstLoaded - idlePing)) : null;

  const stepIdx = STEPS.findIndex((s) => s.id === speedtest.phase);
  const last = speedtestHistory[0];
  const lastWhen = last ? whenParts(last.timestamp) : null;

  const statusWord = running
    ? speedtest.phase === "starting"
      ? "Connecting"
      : speedtest.phase === "servers"
        ? "Choosing a server"
        : speedtest.phase === "ping"
        ? "Measuring latency"
        : speedtest.phase === "download"
          ? "Measuring download"
          : speedtest.phase === "upload"
            ? "Measuring upload"
            : "Testing"
    : speedtest.phase === "complete"
      ? "Run complete"
      : speedtest.phase === "stopped"
        ? "Run stopped"
        : speedtest.phase === "error"
          ? "Run failed"
          : last
            ? "Last run"
            : "No runs yet";

  // History, oldest → newest for the trend chart.
  const chrono = useMemo(() => [...speedtestHistory].reverse(), [speedtestHistory]);
  const medDl = median(speedtestHistory.map((r) => r.downloadMbps));
  const medUl = median(speedtestHistory.map((r) => r.uploadMbps));
  const gradeCounts = useMemo(() => {
    const m = new Map<string, number>();
    for (const r of speedtestHistory) {
      const g = r.bufferbloatGrade && r.bufferbloatGrade !== "--" ? r.bufferbloatGrade : "";
      if (g) m.set(g, (m.get(g) ?? 0) + 1);
    }
    return [...m.entries()].sort((a, b) => a[0].localeCompare(b[0]));
  }, [speedtestHistory]);

  const latestPhaseSampleMbps = useMemo(() => {
    for (let i = liveSamples.length - 1; i >= 0; i--) {
      const s = liveSamples[i];
      if (s.phase === speedtest.phase && Number.isFinite(s.mbps)) return s.mbps;
    }
    return null;
  }, [liveSamples, speedtest.phase]);

  // While a phase runs its figure follows the newest sample; afterwards it is the phase result.
  const shownDl = running && speedtest.phase === "download" && !(speedtest.downloadMbps && speedtest.downloadMbps > 0) ? latestPhaseSampleMbps : activeRunDisplay?.downloadMbps;
  const shownUl = running && speedtest.phase === "upload" && !(speedtest.uploadMbps && speedtest.uploadMbps > 0) ? latestPhaseSampleMbps : activeRunDisplay?.uploadMbps;

  const liveSeries = useMemo(() => [{ label: "Throughput", values: liveSamples.map((s) => s.mbps), unit: "Mbps" }], [liveSamples]);
  const liveLabels = useMemo(() => liveSamples.map((s) => (s.phase === "download" ? "Download" : s.phase === "upload" ? "Upload" : s.phase)), [liveSamples]);
  const liveMarkers = useMemo<ChartMarker[]>(() => {
    const i = liveSamples.findIndex((s) => s.phase === "upload");
    return i > 0 ? [{ index: i, label: "Upload starts", tone: "info" }] : [];
  }, [liveSamples]);
  const trendSeries = useMemo(
    () => [
      { label: "Download", values: chrono.map((r) => r.downloadMbps), unit: "Mbps" },
      { label: "Upload", values: chrono.map((r) => r.uploadMbps), unit: "Mbps" },
    ],
    [chrono]
  );
  const trendLabels = useMemo(
    () =>
      chrono.map((r) => {
        const w = whenParts(r.timestamp);
        return `${w.date} ${w.time}`;
      }),
    [chrono]
  );
  const trendTicks = trendLabels.length >= 2 ? [whenParts(chrono[0].timestamp).date, whenParts(chrono[chrono.length - 1].timestamp).date] : undefined;

  const lastRf = !isLive ? getRunRf(activeRunDisplay) : null;
  const server = [activeRunDisplay?.serverName, activeRunDisplay?.serverLocation].filter(Boolean).join(" · ");

  const columns = useMemo<Array<Column<SpeedtestRun>>>(
    () => [
      {
        id: "when",
        header: "When",
        cell: (r) => {
          const w = whenParts(r.timestamp);
          return (
            <span className="qm-fig qm-fig-cell">
              {w.date} <span className="text-muted">{w.time}</span>
            </span>
          );
        },
      },
      { id: "dl", header: "Down, Mbps", num: true, align: "right", cell: (r) => fmtMbps(r.downloadMbps) },
      { id: "ul", header: "Up, Mbps", num: true, align: "right", cell: (r) => fmtMbps(r.uploadMbps) },
      { id: "ping", header: "Latency, ms", num: true, align: "right", priority: 2, cell: (r) => r.pingMs || DASH },
      { id: "loaded", header: "Under load, ms", num: true, align: "right", priority: 2, cell: (r) => `${r.dlLatencyIqm ?? DASH} / ${r.ulLatencyIqm ?? DASH}` },
      { id: "grade", header: "Grade", cell: (r) => <Grade grade={r.bufferbloatGrade} /> },
      {
        id: "radio",
        header: "Radio",
        num: true,
        priority: 3,
        cell: (r) => {
          const rf = getRunRf(r);
          return rf ? rfText(rf) : DASH;
        },
      },
      { id: "server", header: "Server", priority: 3, cell: (r) => <span className="text-ink-2">{r.serverName || DASH}</span> },
    ],
    []
  );

  return (
    <>
      {header()}

      <Cols first>
        {/* The run: state, the two rates, progress, and the button. */}
        <section>
          <div className="qm-sec-h flex-wrap">
            <h2 className="qm-eyebrow" aria-live="polite">
              {statusWord}
            </h2>
            {running && <Loader2 className="h-3.5 w-3.5 animate-spin text-muted" aria-hidden />}
            {!isLive && lastWhen && (
              <span className="qm-fig text-xs text-muted">
                {lastWhen.date} {lastWhen.time}
              </span>
            )}
            {server && <span className="qm-meta max-sm:hidden">{server}</span>}
          </div>

          <div className="grid grid-cols-2 gap-4">
            <Rate label="Download" index={0} value={shownDl} />
            <Rate label="Upload" index={1} value={shownUl} />
          </div>

          {isLive && (
            <div className="mt-5">
              <Meter pct={speedtest.progress} tone="accent" label={`Test progress ${speedtest.progress}%`} />
              <ol className="mt-2 grid grid-cols-4 text-xs">
                {STEPS.map((s, i) => {
                  const done = stepIdx > i || speedtest.phase === "complete";
                  const active = running && (stepIdx === i || (i === 0 && speedtest.phase === "starting"));
                  return (
                    <li key={s.id} aria-current={active ? "step" : undefined} className={cn(i === 3 && "text-right", i > 0 && i < 3 && "text-center", active ? "font-semibold text-ink" : done ? "text-ink-2" : "text-muted")}>
                      {s.label}
                    </li>
                  );
                })}
              </ol>
            </div>
          )}

          {speedtest.error && (
            <Callout tone="bad" title="The test did not finish" className="mt-4">
              {speedtest.error}
            </Callout>
          )}

          <Facts cols={3} className="mt-5">
            <Fact label="Latency, idle">
              <span className="qm-fig">{ms(activeRunDisplay?.pingMs)}</span>
            </Fact>
            <Fact label="Jitter">
              <span className="qm-fig">{ms(activeRunDisplay?.jitterMs)}</span>
            </Fact>
            <Fact label="Packet loss">
              <span className="qm-fig">{activeRunDisplay?.packetLoss != null ? `${activeRunDisplay.packetLoss}%` : DASH}</span>
            </Fact>
            <Fact label="Provider">{activeRunDisplay?.isp || DASH}</Fact>
            <Fact label="Test server" title={server || undefined}>
              {activeRunDisplay?.serverName || DASH}
            </Fact>
            <Fact label="Radio during the run" title={lastRf ? rfText(lastRf) : undefined}>
              <span className="qm-fig">{lastRf ? [lastRf.band || lastRf.rat, lastRf.caBandwidthMhz != null ? `${Math.round(lastRf.caBandwidthMhz)} MHz` : ""].filter(Boolean).join(" · ") : DASH}</span>
            </Fact>
          </Facts>

          <EnginePicker pref={pref} onChange={choosePref} disabled={running || busy === "speedtest"} />

          <div className="mt-4 flex flex-wrap items-center gap-x-4 gap-y-2">
            {running ? (
              <Button size="lg" variant="secondary" className="max-sm:w-full" onClick={stopSpeedtestRun} loading={busy === "speedtest-stop"}>
                Stop test
              </Button>
            ) : (
              <Button size="lg" variant="primary" className="max-sm:w-full" onClick={startSpeedtestRun} loading={busy === "speedtest"}>
                Run speed test
              </Button>
            )}
            <p className="min-w-0 flex-1 basis-60 text-xs text-muted">Each run fills the link for several seconds and counts against your data plan. {pref.engine === "ookla"
                ? "Measured against an Ookla Speedtest server over eight parallel connections, by CellCore itself (no Ookla app)."
                : "Measured against Cloudflare over eight parallel connections."}</p>
          </div>
        </section>

        {/* Bufferbloat: how much delay a busy link adds. */}
        <section>
          <CardHeader title="Lag under load" meta={<Term k="bufferbloat">Bufferbloat</Term>} />
          {grade ? (
            <div className="flex items-end gap-4">
              <div className="qm-fig qm-fig-xl" aria-label={`Grade ${grade}`}>
                {grade}
              </div>
              <div className="min-w-0 pb-1">
                <StateWord tone={gm.tone}>{gm.verdict}</StateWord>
              </div>
            </div>
          ) : (
            <StateWord tone="muted" hollow>
              {running ? "Graded when the run finishes" : "Not graded yet"}
            </StateWord>
          )}
          <p className="mt-3 max-w-prose text-sm text-ink-2">{grade ? gm.detail : "The grade compares latency on an idle link with latency while the link is full. A is best."}</p>
          <KVGrid className="mt-3" flush>
            <KV label="Latency, idle">{ms(idlePing)}</KV>
            <KV label="While downloading">{ms(loadedDl)}</KV>
            <KV label="While uploading">{ms(loadedUl)}</KV>
            <KV label="Added by a busy link">{addedLag != null ? `${fmtSigned(addedLag, { plus: true })} ms` : DASH}</KV>
          </KVGrid>
          <LiveRadio />
        </section>
      </Cols>

      <Cols>
        <section>
          <div className="qm-sec-h flex-wrap">
            <h2 className="qm-eyebrow">This run</h2>
            <span className="text-xs text-muted">Mbps, sample by sample</span>
            <span className="qm-meta">{running ? `${speedtest.progress}%` : liveSamples.length > 0 ? `${liveSamples.length} samples` : ""}</span>
          </div>
          <LineChart
            series={liveSeries}
            labels={liveLabels}
            markers={liveMarkers}
            min={0}
            height={180}
            peak={!running && liveSamples.length > 2}
            emptyLabel="The trace draws here while a test runs."
            ariaLabel="Throughput during this run, in megabits per second"
          />
        </section>

        <section>
          <div className="qm-sec-h flex-wrap">
            <h2 className="qm-eyebrow">Trend</h2>
            <span className="text-xs text-muted">
              {speedtestHistory.length} saved run{speedtestHistory.length === 1 ? "" : "s"}
            </span>
          </div>
          {speedtestHistory.length === 0 ? (
            <EmptyState className="!py-0" title="No trend yet" hint="Typical speeds and a trend line appear after your first runs." />
          ) : (
            <>
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <div className="flex items-center gap-2 text-xs text-muted">
                    <LegendSwatch index={0} /> Typical download
                  </div>
                  <div className="qm-fig qm-fig-md mt-1.5">
                    {fmtMbps(medDl)} <span className="qm-unit text-sm">Mbps</span>
                  </div>
                  {last && <Delta latest={last.downloadMbps} base={medDl} />}
                </div>
                <div>
                  <div className="flex items-center gap-2 text-xs text-muted">
                    <LegendSwatch index={1} /> Typical upload
                  </div>
                  <div className="qm-fig qm-fig-md mt-1.5">
                    {fmtMbps(medUl)} <span className="qm-unit text-sm">Mbps</span>
                  </div>
                  {last && <Delta latest={last.uploadMbps} base={medUl} />}
                </div>
              </div>
              {chrono.length >= 2 ? (
                <LineChart className="mt-4" series={trendSeries} labels={trendLabels} xTicks={trendTicks} min={0} height={140} ariaLabel="Download and upload speed across saved runs" />
              ) : (
                <p className="mt-4 text-xs text-muted">Run one more test to draw a trend line.</p>
              )}
              {gradeCounts.length > 0 && (
                <p className="mt-3 text-xs text-muted">
                  Grades so far:{" "}
                  {gradeCounts.map(([g, n], i) => (
                    <span key={g}>
                      {i > 0 && ", "}
                      <span className="qm-fig text-ink-2">
                        {n} × {g}
                      </span>
                    </span>
                  ))}
                </p>
              )}
            </>
          )}
        </section>
      </Cols>

      {/* ── History ── */}
      <Card>
        <CardHeader
          title="Run history"
          meta={speedtestHistory.length > 0 ? `${speedtestHistory.length} of 50 kept, newest first` : undefined}
          action={
            speedtestHistory.length > 0 && (
              <Button variant="ghost" destructive size="sm" onClick={() => setConfirmClear(true)} disabled={busy === "speedtest-clear"}>
                Clear…
              </Button>
            )
          }
        />
        <DataTable
          caption="Saved speed test runs"
          columns={columns}
          rows={speedtestHistory}
          rowKey={(r) => r.id}
          empty={<EmptyState className="!py-0" title="No saved runs yet" hint="Results are kept here automatically after each run." />}
        />
      </Card>

      <Modal open={confirmClear} onClose={() => setConfirmClear(false)} title="Clear run history?">
        <p>
          This deletes all {speedtestHistory.length} saved speed test results from the gateway. It cannot be undone.
        </p>
        <div className="mt-5 flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">
          <Button variant="secondary" onClick={() => setConfirmClear(false)}>
            Keep history
          </Button>
          <Button variant="danger" onClick={clearSpeedtestHistory} loading={busy === "speedtest-clear"}>
            Clear history
          </Button>
        </div>
      </Modal>
    </>
  );
}
