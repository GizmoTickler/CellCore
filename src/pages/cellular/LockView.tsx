import { useState } from "react";
import {
  Button,
  Callout,
  Card,
  CardHeader,
  Cols,
  DataTable,
  Figure,
  Input,
  PageHeader,
  Select,
  Skeleton,
  StateWord,
  Switch,
  Term,
  type Column,
} from "../../components/ui";
import { hrefFor } from "../../stores/route-store";
import type { ServingCellInfo } from "../../types/cellcore";
import { ConfirmModal, FormField, rsrpWord } from "./shared";
import { useLockForm } from "./lock-form";

export interface LockStatus {
  lteLocked: boolean;
  nrLocked: boolean;
  ltePersist: boolean;
  nrPersist: boolean;
}

const DEADMAN_PRESETS = [
  { secs: 60, label: "1 minute" },
  { secs: 120, label: "2 minutes" },
  { secs: 180, label: "3 minutes" },
  { secs: 300, label: "5 minutes" },
  { secs: 600, label: "10 minutes" },
  { secs: 900, label: "15 minutes" },
];

/** The modem's own `+QNWLOCK` answer line, shown so an expert can see exactly what is set. */
function lockLine(raw?: string): string {
  return (
    (raw ?? "")
      .split("\n")
      .map((l) => l.trim())
      .find((l) => l.startsWith("+QNWLOCK")) ?? ""
  );
}

type LockRow = { id: "nr5g" | "lte"; name: string; locked: boolean; persist: boolean; line: string };

export function LockView({
  loading,
  status,
  lteRaw,
  nrRaw,
  bypassed,
  deadmanEnabled,
  deadmanSecs,
  deadmanDirty,
  setDeadmanEnabled,
  setDeadmanSecs,
  onSaveDeadman,
  onRearmBypassed,
  canRearm,
  nrPersistDraft,
  setNrPersistDraft,
  ltePersistDraft,
  setLtePersistDraft,
  schedule,
  schedStart,
  schedEnd,
  schedDirty,
  setSchedStart,
  setSchedEnd,
  onSaveSchedule,
  serving,
  busy,
  onPrefill,
  onLockNr,
  onLockLte,
  onClear,
  onToggleSchedule,
}: {
  loading: boolean;
  status: LockStatus;
  lteRaw?: string;
  nrRaw?: string;
  bypassed: boolean;
  deadmanEnabled: boolean;
  deadmanSecs: number;
  deadmanDirty: boolean;
  setDeadmanEnabled: (v: boolean) => void;
  setDeadmanSecs: (v: number) => void;
  onSaveDeadman: () => void;
  onRearmBypassed: () => void;
  canRearm: boolean;
  nrPersistDraft: boolean;
  setNrPersistDraft: (v: boolean) => void;
  ltePersistDraft: boolean;
  setLtePersistDraft: (v: boolean) => void;
  schedule?: { enabled: boolean; lteLock?: string; nr5gLock?: string } | null;
  schedStart: string;
  schedEnd: string;
  schedDirty: boolean;
  setSchedStart: (v: string) => void;
  setSchedEnd: (v: string) => void;
  onSaveSchedule: () => void;
  serving: ServingCellInfo | null;
  busy: string | null;
  onPrefill: () => void;
  onLockNr: () => void;
  onLockLte: () => void;
  onClear: (rat: "lte" | "nr5g" | "all") => Promise<void>;
  onToggleSchedule: (enabled: boolean) => void;
}) {
  const f = useLockForm();
  const [confirmAll, setConfirmAll] = useState(false);
  const anyLocked = status.lteLocked || status.nrLocked;

  const deadmanOptions = DEADMAN_PRESETS.some((p) => p.secs === deadmanSecs)
    ? DEADMAN_PRESETS
    : [...DEADMAN_PRESETS, { secs: deadmanSecs, label: `${deadmanSecs} seconds` }].sort((a, b) => a.secs - b.secs);

  const lockedNames = [status.nrLocked ? "5G" : "", status.lteLocked ? "LTE" : ""].filter(Boolean).join(" and ");
  const rows: LockRow[] = [
    { id: "nr5g", name: "5G", locked: status.nrLocked, persist: status.nrPersist, line: lockLine(nrRaw) },
    { id: "lte", name: "LTE", locked: status.lteLocked, persist: status.ltePersist, line: lockLine(lteRaw) },
  ];

  const columns: Array<Column<LockRow>> = [
    { id: "net", header: "Network", cell: (r) => <span className="font-[550] text-ink">{r.name}</span>, width: "72px" },
    {
      id: "state",
      header: "State",
      cell: (r) =>
        r.locked && bypassed ? (
          <StateWord tone="warn">Released for now</StateWord>
        ) : r.locked ? (
          <StateWord tone="good">Locked</StateWord>
        ) : (
          <StateWord tone="muted" hollow>
            Not locked
          </StateWord>
        ),
    },
    {
      id: "persist",
      header: "After a restart",
      priority: 2,
      cell: (r) => <span className="text-ink-2">{r.persist ? "Lock is kept" : "Lock is cleared"}</span>,
      foldText: (r) => (r.persist ? "lock is kept" : "lock is cleared"),
    },
    {
      id: "raw",
      header: "Modem reports",
      num: true,
      priority: 3,
      wrap: true,
      cell: (r) => (r.line ? <span className="text-ink-2">{r.line}</span> : <span className="text-muted">—</span>),
      foldText: (r) => r.line || "—",
    },
  ];

  return (
    <>
      <PageHeader section="/cellular" sub="lock" />

      {loading ? (
        <Skeleton className="mt-4 h-14" />
      ) : bypassed ? (
        <Callout
          tone="warn"
          role="alert"
          className="mt-4"
          title="The lock was released automatically because the locked cell stopped answering"
          action={
            canRearm ? (
              <Button size="sm" variant="primary" onClick={onRearmBypassed} loading={busy === "rearm"}>
                Lock again
              </Button>
            ) : (
              <Button size="sm" onClick={() => void onClear("all")} disabled={busy === "clear-all"}>
                Release for good
              </Button>
            )
          }
        >
          The modem is free to use any cell until you lock it again. Lock again once the tower is back
          {canRearm ? ", or release the lock for good in the table below." : "."}
        </Callout>
      ) : anyLocked ? (
        <Callout tone="good" className="mt-4" title={`${lockedNames} ${status.nrLocked && status.lteLocked ? "are" : "is"} locked to one cell`}>
          The modem stays on that cell even when a stronger one appears.
          {deadmanEnabled ? ` If the cell stops answering for ${deadmanSecs} seconds, the lock is released automatically.` : " Automatic release is off."}
        </Callout>
      ) : (
        <Callout tone="info" className="mt-4" title="No lock is set">
          The modem picks the best cell on its own. Lock it to one cell when it keeps hopping to a slower tower.
        </Callout>
      )}

      <Card>
        <CardHeader
          title="Current locks"
          action={
            <Button size="sm" variant={anyLocked ? "danger" : "secondary"} onClick={() => setConfirmAll(true)} disabled={busy === "clear-all"}>
              Release all locks
            </Button>
          }
        />
        {loading ? (
          <Skeleton className="h-20" />
        ) : (
          <DataTable
            caption="Cell locks by network"
            columns={columns}
            rows={rows}
            rowKey={(r) => r.id}
            rowActions={(r) =>
              r.locked ? (
                <Button size="sm" onClick={() => void onClear(r.id)} disabled={busy === `clear-${r.id}`} aria-label={`Release the ${r.name} lock`}>
                  Release
                </Button>
              ) : null
            }
          />
        )}
      </Card>

      <Card>
        <CardHeader
          title="Lock to a cell"
          subtitle={
            <>
              A cell is identified by its <Term k="pci">PCI</Term> and its channel (<Term k="arfcn">ARFCN</Term>). Take them from the serving cell, or
              from{" "}
              <a className="qm-link" href={hrefFor("/cellular", "scan")}>
                Cell Scan
              </a>
              .
            </>
          }
        />
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2 border-y border-rule py-3">
          <span className="qm-eyebrow">Serving cell</span>
          {serving ? (
            <span className="qm-fig qm-fig-cell text-ink">
              {serving.band}
              <span className="font-sans text-muted"> · PCI </span>
              {serving.pci ?? "—"}
              <span className="font-sans text-muted"> · channel </span>
              {serving.arfcn ?? "—"}
              {serving.scsKhz != null && (
                <>
                  <span className="font-sans text-muted"> · </span>
                  {serving.scsKhz} kHz
                </>
              )}
              <span className="font-sans text-muted"> · </span>
              <Figure value={serving.rsrp} />
              <span className="qm-unit font-sans"> dBm</span>
              <span className="font-sans text-muted"> {rsrpWord(serving.rsrp).toLowerCase()}</span>
            </span>
          ) : (
            <span className="text-muted">Waiting for the modem to report a cell.</span>
          )}
          <Button size="sm" className="ml-auto max-sm:ml-0 max-sm:w-full" onClick={onPrefill} disabled={!serving}>
            Use serving cell
          </Button>
        </div>

        <Cols ratio="even" className="mt-2">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              onLockNr();
            }}
          >
            <h3 className="mb-3 font-[550] text-ink">5G cell</h3>
            <div className="grid grid-cols-2 gap-x-3 gap-y-4">
              <FormField label="Cell ID" term="PCI" htmlFor="nr-pci">
                <Input id="nr-pci" inputMode="numeric" value={f.nrPci} onChange={(e) => f.set({ nrPci: e.target.value })} placeholder="589" className="font-mono" />
              </FormField>
              <FormField label="Band" term="n" htmlFor="nr-band">
                <Input id="nr-band" inputMode="numeric" value={f.nrBand} onChange={(e) => f.set({ nrBand: e.target.value })} placeholder="41" className="font-mono" />
              </FormField>
              <FormField label="Channel" term="NR-ARFCN" htmlFor="nr-arfcn">
                <Input id="nr-arfcn" inputMode="numeric" value={f.nrArfcn} onChange={(e) => f.set({ nrArfcn: e.target.value })} placeholder="521310" className="font-mono" />
              </FormField>
              <FormField label="Carrier spacing" term="SCS" htmlFor="nr-scs">
                <Select id="nr-scs" value={f.nrScs} onChange={(e) => f.set({ nrScs: e.target.value })}>
                  <option value="15">15 kHz</option>
                  <option value="30">30 kHz</option>
                  <option value="60">60 kHz</option>
                  <option value="120">120 kHz</option>
                </Select>
              </FormField>
            </div>
            <div className="mt-4">
              <Switch label="Keep the lock after a restart" description="Saved in the modem's own memory." checked={nrPersistDraft} onChange={setNrPersistDraft} />
            </div>
            <Button type="submit" variant="primary" className="mt-4 max-sm:w-full" loading={busy === "nr-lock"}>
              Lock 5G to this cell
            </Button>
          </form>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              onLockLte();
            }}
          >
            <h3 className="mb-3 font-[550] text-ink">LTE cell</h3>
            <div className="grid grid-cols-2 gap-x-3 gap-y-4">
              <FormField label="Cell ID" term="PCI" htmlFor="lte-pci">
                <Input id="lte-pci" inputMode="numeric" value={f.ltePci} onChange={(e) => f.set({ ltePci: e.target.value })} placeholder="123" className="font-mono" />
              </FormField>
              <FormField label="Channel" term="EARFCN" htmlFor="lte-earfcn">
                <Input id="lte-earfcn" inputMode="numeric" value={f.lteEarfcn} onChange={(e) => f.set({ lteEarfcn: e.target.value })} placeholder="66786" className="font-mono" />
              </FormField>
            </div>
            <div className="mt-4">
              <Switch label="Keep the lock after a restart" description="Saved in the modem's own memory." checked={ltePersistDraft} onChange={setLtePersistDraft} />
            </div>
            <Button type="submit" className="mt-4 max-sm:w-full" loading={busy === "lte-lock"}>
              Lock LTE to this cell
            </Button>
          </form>
        </Cols>
      </Card>

      <Cols ratio="even" className="border-t border-rule">
        <section>
          <CardHeader
            title="Automatic release"
            subtitle="A lock on a cell that goes off the air would leave the gateway offline. This releases the lock until you lock again."
            meta={deadmanDirty ? <span className="text-accent">Edited</span> : <StateWord tone={deadmanEnabled ? "good" : "muted"} hollow={!deadmanEnabled}>{deadmanEnabled ? "On" : "Off"}</StateWord>}
          />
          <Switch
            label="Release the lock when the cell stops answering"
            checked={deadmanEnabled}
            onChange={setDeadmanEnabled}
            disabled={busy === "deadman"}
          />
          <div className="mt-4 flex items-end gap-3">
            <FormField label="Release after" htmlFor="deadman-secs" className="flex-1 sm:max-w-[220px]">
              <Select
                id="deadman-secs"
                value={String(deadmanSecs)}
                onChange={(e) => setDeadmanSecs(Number(e.target.value))}
                disabled={!deadmanEnabled || busy === "deadman"}
              >
                {deadmanOptions.map((opt) => (
                  <option key={opt.secs} value={String(opt.secs)}>
                    {opt.label} without service
                  </option>
                ))}
              </Select>
            </FormField>
            <Button variant={deadmanDirty ? "primary" : "secondary"} onClick={onSaveDeadman} loading={busy === "deadman"} disabled={!deadmanDirty}>
              Save
            </Button>
          </div>
        </section>

        <section>
          <CardHeader
            title="Lock on a schedule"
            subtitle="Hold the lock during these hours and let the modem choose freely outside them."
            meta={schedDirty ? <span className="text-accent">Edited</span> : <StateWord tone={schedule?.enabled ? "good" : "muted"} hollow={!schedule?.enabled}>{schedule?.enabled ? "On" : "Off"}</StateWord>}
          />
          <Switch label="Follow the schedule" checked={Boolean(schedule?.enabled)} onChange={onToggleSchedule} disabled={busy === "sched"} />
          <div className="mt-4 flex items-end gap-3">
            <FormField label="From" htmlFor="sched-start" className="flex-1 sm:max-w-[140px]">
              <Input id="sched-start" type="time" value={schedStart} onChange={(e) => setSchedStart(e.target.value)} className="font-mono" />
            </FormField>
            <FormField label="Until" htmlFor="sched-end" className="flex-1 sm:max-w-[140px]">
              <Input id="sched-end" type="time" value={schedEnd} onChange={(e) => setSchedEnd(e.target.value)} className="font-mono" />
            </FormField>
            <Button variant={schedDirty ? "primary" : "secondary"} onClick={onSaveSchedule} loading={busy === "sched"} disabled={!schedDirty}>
              Save
            </Button>
          </div>
        </section>
      </Cols>

      <ConfirmModal
        open={confirmAll}
        title="Release all cell locks?"
        body={
          <p>
            The modem will be free to pick any 5G or LTE cell. It may move to a different tower right away, which can briefly interrupt the connection.
          </p>
        }
        confirmLabel="Release all"
        busy={busy === "clear-all"}
        onClose={() => setConfirmAll(false)}
        onConfirm={async () => {
          setConfirmAll(false);
          await onClear("all");
        }}
      />
    </>
  );
}
