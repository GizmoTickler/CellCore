import React from "react";
import { Button, Callout, DataTable, Fact, Facts, Figure, PortBar, Tag, type Column } from "../../../components/ui";
import { fmtSigned } from "../../../lib/format.ts";
import { cn } from "../../../lib/utils";
import type { AntennaAlignState } from "../../../types/cellcore";
import { type Chain, type FocusTarget, type Labels, type Vec } from "./model";

type Row = { chain: Chain; pos: number };

function balanceWord(db: number | null | undefined, ok: number): string {
  if (db == null) return "";
  return db <= ok ? "balanced" : db <= ok + 3 ? "uneven" : "far apart";
}

/**
 * The four antennas: live level, best so far and quality, one row each. A row is a button: it
 * solos that antenna, so the readout, the trace and the sound follow it alone. The weakest
 * chain is drawn in amber and named in plain words when it lags the others.
 */
export const AimAntennas = React.memo(function AimAntennas({
  chains,
  labels,
  rsrp,
  sinr,
  rsrq,
  peakRsrp,
  peakSinr,
  focus,
  align,
  activeChains,
  onSelect,
  onIdentify,
}: {
  /** In physical jack order when the jacks are labelled. */
  chains: Chain[];
  labels: Labels;
  rsrp: Vec;
  sinr: Vec;
  rsrq: Vec;
  peakRsrp: Vec;
  peakSinr: Vec;
  focus: FocusTarget;
  align?: AntennaAlignState | null;
  activeChains: number;
  /** Receives the chain index; choosing the soloed chain again returns to all four. */
  onSelect: (idx: number) => void;
  onIdentify: () => void;
}) {
  const valid = rsrp.filter((v): v is number => v != null && Number.isFinite(v));
  const best = valid.length ? Math.max(...valid) : null;
  const localSpread = valid.length >= 2 ? Math.round((best! - Math.min(...valid)) * 10) / 10 : null;
  const spread = align?.rsrpSpread ?? localSpread;
  const weakest = localSpread != null && localSpread > 6 ? rsrp.indexOf(Math.min(...valid)) : -1;
  const strongest = best != null ? rsrp.indexOf(best) : -1;
  const name = (i: number) => labels[i] || `RX${i}`;
  const rows: Row[] = chains.map((chain, pos) => ({ chain, pos }));
  const labelled = labels.some((l) => l);

  const columns: Array<Column<Row>> = [
    {
      id: "port",
      header: "Antenna",
      cell: ({ chain: c }) => (
        <span className="flex min-w-0 flex-col py-1.5">
          <span className="flex items-center gap-1.5">
            <span className={cn("truncate font-[550]", focus === c.idx ? "text-accent" : "text-ink")}>{name(c.idx)}</span>
            {focus === c.idx && <Tag solid>Solo</Tag>}
          </span>
          <span className="truncate text-2xs text-muted">
            {labels[c.idx] ? `${c.id} · ` : ""}
            {c.role}
          </span>
        </span>
      ),
    },
    {
      id: "bar",
      header: "RSRP",
      width: "30%",
      noFold: true,
      cell: ({ chain: c }) => <PortBar rsrp={rsrp[c.idx]} weak={c.idx === weakest} />,
    },
    {
      id: "dbm",
      header: <span className="normal-case tracking-normal">dBm</span>,
      num: true,
      align: "right",
      cell: ({ chain: c }) => (
        <span className={rsrp[c.idx] == null ? "text-muted" : "text-ink"}>
          <Figure value={rsrp[c.idx]} />
        </span>
      ),
    },
    {
      id: "peak",
      header: "Best",
      num: true,
      align: "right",
      priority: 2,
      cell: ({ chain: c }) => <Figure value={peakRsrp[c.idx]} />,
      foldText: ({ chain: c }) => (peakRsrp[c.idx] != null ? fmtSigned(peakRsrp[c.idx]) : "—"),
    },
    {
      id: "sinr",
      header: "SINR",
      num: true,
      align: "right",
      cell: ({ chain: c }) => (
        <>
          <Figure value={sinr[c.idx]} />
          {peakSinr[c.idx] != null && <span className="text-muted max-sm:hidden"> / {fmtSigned(peakSinr[c.idx])}</span>}
        </>
      ),
    },
    {
      id: "rsrq",
      header: "RSRQ",
      num: true,
      align: "right",
      priority: 2,
      cell: ({ chain: c }) => <Figure value={rsrq[c.idx]} />,
      foldText: ({ chain: c }) => (rsrq[c.idx] != null ? fmtSigned(rsrq[c.idx]) : "—"),
    },
  ];

  return (
    <section aria-labelledby="aim-ant">
      <div className="qm-sec-h">
        <h2 className="qm-eyebrow" id="aim-ant">
          Antennas
        </h2>
        {spread != null && (
          <span className="text-xs text-muted">
            spread <span className="qm-fig text-ink-2">{spread}</span> dB
          </span>
        )}
        <div className="qm-meta">
          <Button variant="link" onClick={onIdentify}>
            {labelled ? "Edit jack names" : "Identify jacks"}
          </Button>
        </div>
      </div>
      <DataTable
        caption="Signal on each of the four receive antennas. Choose a row to aim that antenna alone."
        columns={columns}
        rows={rows}
        rowKey={({ chain }) => chain.id}
        onRowClick={({ chain }) => onSelect(chain.idx)}
        rowActions={({ chain: c, pos }) => (
          <button
            type="button"
            className="qm-btn qm-btn-ghost qm-btn-sm"
            aria-pressed={focus === c.idx}
            title={`Shortcut key ${pos + 1}`}
            onClick={(e) => {
              e.stopPropagation();
              onSelect(c.idx);
            }}
          >
            {focus === c.idx ? "All" : "Solo"}
            <span className="qm-sr-only"> {name(c.idx)}</span>
          </button>
        )}
      />
      {weakest >= 0 && strongest >= 0 && (
        <Callout tone="warn" className="mt-3" title={`${name(weakest)} is ${localSpread} dB below ${name(strongest)}`}>
          Check that connector and cable before moving the mast. All four within about 6 dB lets the modem use four data streams at once.
        </Callout>
      )}
      <Facts cols={3} className="mt-4">
        <Fact label="Awake" sub={activeChains < 4 ? "RX2 and RX3 sleep when idle" : undefined}>
          {activeChains} of 4
        </Fact>
        <Fact label="RX0 vs RX1" sub={balanceWord(align?.pair01Skew, 4)} title="Level difference between the two antennas of the main cross-polarised pair">
          {align?.pair01Skew != null ? `${align.pair01Skew} dB` : "—"}
        </Fact>
        <Fact label="RX2 vs RX3" sub={balanceWord(align?.pair23Skew, 4)} title="Level difference between the two antennas of the second (MIMO) pair">
          {align?.pair23Skew != null ? `${align.pair23Skew} dB` : "—"}
        </Fact>
      </Facts>
    </section>
  );
});

/** What the modem is locked to while aiming: a different cell or beam changes what "best" means. */
export const AimLink = React.memo(function AimLink({ align, score, bestScore }: { align?: AntennaAlignState | null; score: number | null; bestScore: number }) {
  const csi = align?.nr5gMcs != null || align?.nr5gRi != null || align?.nr5gCqi != null;
  return (
    <section aria-labelledby="aim-link">
      <div className="qm-sec-h">
        <h2 className="qm-eyebrow" id="aim-link">
          Connected to
        </h2>
        <span className="text-xs text-muted">
          {[align?.servingRat, align?.rrcState].filter(Boolean).join(" · ")}
        </span>
      </div>
      <Facts cols={3}>
        <Fact label="Cell" sub={align?.servingPci != null ? `PCI ${align.servingPci}` : undefined}>
          {align?.servingBand || "—"}
        </Fact>
        <Fact label="Carriers" sub={align?.caTotalMhz ? `${align.caTotalMhz} MHz in all` : undefined}>
          {align?.caCount ?? "—"}
        </Fact>
        <Fact label="Tower distance" sub="by timing" title="Estimated from the timing advance the network assigns">
          {align?.taMeters != null ? `${align.taMeters} m` : "—"}
        </Fact>
        <Fact label="Aim score" sub={bestScore > 0 ? `best ${bestScore}` : undefined} title="0 to 100, from signal strength and signal to noise together">
          {score ?? "—"}
        </Fact>
        {align?.ssbBeamId != null && (
          <Fact label="Beam" sub="SSB index">
            {align.ssbBeamId}
          </Fact>
        )}
        {align?.nr5gPathlossDb != null && (
          <Fact label="Path loss" sub="tower to antenna">
            {align.nr5gPathlossDb} dB
          </Fact>
        )}
        {csi && (
          <Fact label="MCS / RI / CQI" sub="link adaptation">
            {align?.nr5gMcs ?? "—"} / {align?.nr5gRi ?? "—"} / {align?.nr5gCqi ?? "—"}
          </Fact>
        )}
        {align?.nr5gTxPwr && (
          <Fact label="Transmit power" sub="dBm">
            {align.nr5gTxPwr}
          </Fact>
        )}
        {align?.mimoLayers && align.mimoLayers.length > 0 && (
          <Fact label="Streams, down × up">
            {align.mimoLayers.map((l) => `${l.band || l.arfcn} ${l.dlLayers}×${l.ulLayers}`).join(", ")}
          </Fact>
        )}
      </Facts>
    </section>
  );
});
