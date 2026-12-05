import React from "react";
import { Check, Copy } from "lucide-react";
import { Button, DataTable, EmptyState, Figure, Input, Tag, type Column } from "../../../components/ui";
import type { AlignBookmark } from "./model";

/**
 * Marked positions: a reading saved at each spot or bearing tried, so two mounts can be compared
 * by number and not by memory. Kept in this browser only.
 */
export const AimPositions = React.memo(function AimPositions({
  bookmarks,
  bestId,
  label,
  onLabel,
  onAdd,
  canAdd,
  onRemove,
  onClear,
  onCopy,
  copied,
  showAdd,
}: {
  bookmarks: AlignBookmark[];
  bestId: string | null;
  label: string;
  onLabel: (v: string) => void;
  onAdd: () => void;
  canAdd: boolean;
  onRemove: (id: string) => void;
  onClear: () => void;
  onCopy: () => void;
  copied: boolean;
  /** Show the Mark button beside the name field (the phone has it in the action bar). */
  showAdd: boolean;
}) {
  const best = bookmarks.find((b) => b.id === bestId) ?? null;
  const columns: Array<Column<AlignBookmark>> = [
    {
      id: "label",
      header: "Position",
      wrap: true,
      cell: (b) => (
        <span className="inline-flex flex-wrap items-center gap-x-2 gap-y-0.5 py-1">
          <span className="font-[550] text-ink">{b.label}</span>
          {b.id === bestId && <Tag solid>Best</Tag>}
        </span>
      ),
    },
    {
      id: "rsrp",
      header: "RSRP",
      num: true,
      align: "right",
      cell: (b) => (
        <span className="text-ink">
          <Figure value={b.meanRsrp} />
        </span>
      ),
    },
    { id: "sinr", header: "SINR", num: true, align: "right", cell: (b) => <Figure value={b.meanSinr} /> },
    { id: "spread", header: "Spread", num: true, align: "right", priority: 2, cell: (b) => (b.spread != null ? `${b.spread} dB` : "—") },
    {
      id: "cell",
      header: "Cell",
      num: true,
      priority: 3,
      cell: (b) => `${b.band || "?"} PCI ${b.pci ?? "?"}${b.beam != null ? ` beam ${b.beam}` : ""}`,
    },
    { id: "time", header: "Time", num: true, align: "right", priority: 2, cell: (b) => <span className="text-muted">{b.ts}</span> },
  ];
  return (
    <section aria-labelledby="aim-pos">
      <div className="qm-sec-h flex-wrap">
        <h2 className="qm-eyebrow" id="aim-pos">
          Marked positions
        </h2>
        {best && bookmarks.length > 1 && <span className="text-xs text-muted">"{best.label}" is the one to beat</span>}
        {bookmarks.length > 0 && (
          <div className="qm-meta flex items-center gap-4">
            <Button variant="link" onClick={onCopy}>
              {copied ? <Check className="h-3.5 w-3.5" aria-hidden /> : <Copy className="h-3.5 w-3.5" aria-hidden />}
              {copied ? "Copied" : "Copy table"}
            </Button>
            <Button variant="link" onClick={onClear}>
              Clear
            </Button>
          </div>
        )}
      </div>
      <div className="mb-3 flex gap-2">
        <Input
          value={label}
          onChange={(e) => onLabel(e.target.value)}
          placeholder="Name the next mark, e.g. north gable"
          aria-label="Name for the next marked position"
          onKeyDown={(e) => {
            if (e.key === "Enter" && canAdd) onAdd();
          }}
        />
        {showAdd && (
          <Button className="shrink-0" onClick={onAdd} disabled={!canAdd}>
            Mark position
          </Button>
        )}
      </div>
      <DataTable
        caption="Marked positions"
        columns={columns}
        rows={bookmarks}
        rowKey={(b) => b.id}
        empty={<EmptyState className="!py-2" title="No marked positions" hint="Mark a spot to compare it with the next one. Marks stay in this browser." />}
        rowActions={(b) => (
          <Button variant="ghost" destructive size="sm" onClick={() => onRemove(b.id)} aria-label={`Remove ${b.label}`}>
            Remove
          </Button>
        )}
      />
    </section>
  );
});
