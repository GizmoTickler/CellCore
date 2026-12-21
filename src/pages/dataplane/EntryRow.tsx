import { useState, type ReactNode } from "react";
import { Trash2 } from "lucide-react";
import { StatusPill } from "@/components/shell/OrbitalPrimitives";

/** One stored entry (forward, rule, route, reservation) with its actions. Deleting takes two clicks. */
export function EntryRow({ name, detail, enabled, busy, onToggle, onEdit, onDelete }: {
  name: string;
  detail: ReactNode;
  /** Leave out for entries that cannot be switched off. */
  enabled?: boolean;
  busy: boolean;
  onToggle?: () => void;
  onEdit: () => void;
  onDelete: () => void;
}) {
  const [armed, setArmed] = useState(false);
  return (
    <li className="flex flex-wrap items-center justify-between gap-x-2 gap-y-1 rounded-lg border border-rule bg-raised/60 px-2.5 py-1.5">
      <div className="min-w-0 flex-1 basis-44">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="break-words text-ink">{name}</span>
          {enabled === false && <StatusPill>Off</StatusPill>}
        </div>
        <div className="break-words font-mono text-[11px] text-muted">{detail}</div>
      </div>
      <div className="flex items-center gap-1">
        {armed ? (
          <>
            <button type="button" onClick={() => setArmed(false)} className="og-btn og-btn-sm">Cancel</button>
            <button type="button" disabled={busy} onClick={() => { setArmed(false); onDelete(); }} className="og-btn og-btn-danger og-btn-sm">Delete</button>
          </>
        ) : (
          <>
            {onToggle && (
              <button type="button" disabled={busy} aria-label={`${enabled ? "Turn off" : "Turn on"} ${name}`} onClick={onToggle} className="og-btn og-btn-ghost og-btn-sm">
                {enabled ? "Turn off" : "Turn on"}
              </button>
            )}
            <button type="button" disabled={busy} aria-label={`Edit ${name}`} onClick={onEdit} className="og-btn og-btn-ghost og-btn-sm">Edit</button>
            <button type="button" disabled={busy} aria-label={`Delete ${name}`} onClick={() => setArmed(true)} className="og-btn og-btn-ghost og-btn-sm text-bad-ink">
              <Trash2 className="h-3.5 w-3.5" aria-hidden />
            </button>
          </>
        )}
      </div>
    </li>
  );
}

/** Buttons under an inline add or edit form. */
export function EntryFormActions({ busy, disabled, saveLabel, onSave, onCancel }: { busy: boolean; disabled: boolean; saveLabel: string; onSave: () => void; onCancel: () => void }) {
  return (
    <div className="flex justify-end gap-1.5">
      <button type="button" onClick={onCancel} className="og-btn og-btn-ghost og-btn-sm">Cancel</button>
      <button type="button" disabled={busy || disabled} onClick={onSave} className="og-btn og-btn-primary og-btn-sm">{busy ? "Saving…" : saveLabel}</button>
    </div>
  );
}

export const orNull = (text: string | null | undefined): string | null => text?.trim() || null;
