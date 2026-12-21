import { useCallback, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { useToastStore } from "@/stores/toast-store";

/**
 * A form over data that keeps refreshing. Only the fields the user touched are held here, so a
 * background refetch updates everything else and never wipes what is being typed.
 */
export function useDraft<T extends object>(source: T | null | undefined) {
  const [patch, setPatch] = useState<Partial<T>>({});
  const value = source ? { ...source, ...patch } : null;
  const changedKeys = source ? (Object.keys(patch) as Array<keyof T>).filter((k) => patch[k] !== source[k]) : [];
  const set = useCallback((p: Partial<T>) => setPatch((cur) => ({ ...cur, ...p })), []);
  const reset = useCallback(() => setPatch({}), []);
  /** Lets go of some fields only, for a sheet with more than one save button. */
  const drop = useCallback((keys: Array<keyof T>) => setPatch((cur) => {
    const next = { ...cur };
    for (const k of keys) delete next[k];
    return next;
  }), []);
  return { value, changedKeys, dirty: changedKeys.length > 0, set, reset, drop };
}

export interface ActionNote {
  title: string;
  detail?: string;
  tone?: "success" | "info" | "error";
}

const REFRESH_WAIT_MS = 4000;

/** Runs a request: one at a time, result and failure as a toast, then the named queries refresh. */
export function useAction(errorTitle: string) {
  const qc = useQueryClient();
  const push = useToastStore((s) => s.push);
  const [busy, setBusy] = useState<string | null>(null);

  const run = async <T>(
    key: string,
    fn: () => Promise<T>,
    done: string | ((result: T) => ActionNote),
    refresh: string[] = [],
    onDone?: (result: T) => void
  ): Promise<boolean> => {
    setBusy(key);
    try {
      const result = await fn();
      const note = typeof done === "string" ? { title: done } : done(result);
      push(note.title, note.tone ?? "success", note.detail);
      // Drafts are dropped by `onDone` only after the new values are in, so the old ones never flash up.
      await Promise.race([
        Promise.all(refresh.map((k) => qc.invalidateQueries({ queryKey: [k] }))),
        new Promise((ok) => window.setTimeout(ok, REFRESH_WAIT_MS)),
      ]);
      onDone?.(result);
      return true;
    } catch (e) {
      push(errorTitle, "error", e instanceof Error ? e.message : String(e));
      // The request may have been partly applied.
      for (const k of refresh) void qc.invalidateQueries({ queryKey: [k] });
      return false;
    } finally {
      setBusy(null);
    }
  };
  return { busy, run };
}

/** The whole number typed in a field, or null when it is not one inside the range. */
export function intIn(text: string, lo: number, hi: number): number | null {
  const t = text.trim();
  if (!/^\d{1,15}$/.test(t)) return null;
  const n = Number(t);
  return n >= lo && n <= hi ? n : null;
}

export function rangeError(text: string, lo: number, hi: number): string | undefined {
  return intIn(text, lo, hi) == null ? `Enter a whole number from ${lo.toLocaleString("en-US")} to ${hi.toLocaleString("en-US")}` : undefined;
}

/** "1.1.1.1, 9.9.9.9" as a list; commas and spaces both separate. */
export const splitList = (text: string): string[] => text.split(/[\s,]+/).filter(Boolean);

/** Messages a daemon answer carries beside its result (`warnings` or `notes`). */
export function answerNotes(res: unknown, key: "warnings" | "notes"): string[] {
  const v = res && typeof res === "object" ? (res as Record<string, unknown>)[key] : null;
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
}
