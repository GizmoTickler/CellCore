import { create } from "zustand";
import { ApiError, cancelRadioRevert, confirmRadioRevert, getRadioRevert } from "@/lib/api";
import {
  DEFAULT_CONFIRM_SECS,
  REVERT_REFUSED_TEXT,
  cancelBody,
  endedTrial,
  keepBody,
  keepRefusedCleanupOnly,
  keepRefusedLinkDown,
  keepRefusedReverting,
  keepRefusedTrialChanged,
  outcomeText,
  parsePending,
  parseStatus,
  rollbackStorageError,
  trialSubject,
  type LastRevert,
  type PendingRevert,
  type RevertStatus,
} from "../lib/radio-trial.ts";
import { useToastStore } from "./toast-store";

/**
 * The radio change on trial, as the daemon reports it (docs/SAFETY.md). The countdown and the
 * revert run in the daemon; this store mirrors its state from every place it arrives (the answer
 * to the change itself, the bootstrap, the `radio_revert` WebSocket frame, keep and revert), so
 * the bar comes back after a reload, a reconnect or a daemon restart. Nothing is kept in the
 * browser.
 */
interface RevertState {
  pending: PendingRevert | null;
  /** Browser time (ms) at which `pending` arrived; the countdown runs from here. */
  receivedAt: number;
  last: LastRevert | null;
  defaultSecs: number;
  recoveryBlocked: boolean;
  action: "idle" | "keeping" | "reverting";
  /** The last keep or revert that did not go through, in words. */
  error: string | null;
  /** Keep was refused because the link is down (the daemon's reason); the next Keep is forced. */
  keepBlocked: string | null;
  /** Counts trials that ended with the previous settings back, so the Cellular view drops its drafts. */
  restored: number;
  /** Takes any payload that may carry `pendingRevert` / `lastRevert` / `defaultConfirmSecs` / `recoveryBlocked`. */
  ingest: (payload: unknown, receivedAt?: number) => void;
  /** Re-reads the cellular revert status from the daemon. */
  refresh: () => Promise<void>;
  /** `force` keeps the change although the link is down (after `keepBlocked` was shown). */
  keep: (force?: boolean) => Promise<void>;
  revert: () => Promise<void>;
}

const subject = (p: PendingRevert | null) => trialSubject(p?.what ?? []);

let ingestSeq = 0;

function sameReviewedTrial(a: PendingRevert | null, b: PendingRevert | null): boolean {
  if (!a && !b) return true;
  if (!a || !b) return false;
  return a.id === b.id && a.reviewToken === b.reviewToken && a.revision === b.revision;
}

export const useRevertStore = create<RevertState>((set, get) => ({
  pending: null,
  receivedAt: 0,
  last: null,
  defaultSecs: DEFAULT_CONFIRM_SECS,
  recoveryBlocked: false,
  action: "idle",
  error: null,
  keepBlocked: null,
  restored: 0,

  ingest: (payload, receivedAt = Date.now()) => {
    const next: Partial<RevertStatus> = parseStatus(payload);
    if (
      !("pendingRevert" in next) &&
      !("lastRevert" in next) &&
      next.defaultConfirmSecs == null &&
      next.recoveryBlocked == null
    ) {
      return;
    }
    ingestSeq += 1;
    const prev = get().pending;
    const ended = endedTrial(prev?.id ?? null, next);
    const nextPending = "pendingRevert" in next ? (next.pendingRevert ?? null) : prev;
    const trialChanged = "pendingRevert" in next && !sameReviewedTrial(prev, nextPending);
    set((s) => ({
      pending: "pendingRevert" in next ? (next.pendingRevert ?? null) : s.pending,
      receivedAt: "pendingRevert" in next ? receivedAt : s.receivedAt,
      last: "lastRevert" in next ? (next.lastRevert ?? null) : s.last,
      defaultSecs: next.defaultConfirmSecs ?? s.defaultSecs,
      recoveryBlocked: next.recoveryBlocked ?? s.recoveryBlocked,
      // A new trial or updated revision clears errors/force flags from the prior revision.
      error: trialChanged ? null : s.error,
      keepBlocked: trialChanged ? null : s.keepBlocked,
      restored: ended?.outcome === "reverted" ? s.restored + 1 : s.restored,
    }));
    if (ended) {
      const t = outcomeText(ended, subject(prev));
      useToastStore.getState().push(t.title, t.tone === "good" ? "success" : t.tone === "bad" ? "error" : "info", t.detail);
    }
  },

  refresh: async () => {
    const seqBefore = ingestSeq;
    try {
      const res = await getRadioRevert();
      if (ingestSeq !== seqBefore) return;
      get().ingest(res);
    } catch (err) {
      // The bootstrap and the WebSocket frame carry the same state; the next one fixes this.
      console.warn("[revert] failed to refresh revert status", err);
    }
  },

  keep: async (force = false) => {
    if (get().action !== "idle") return;
    const reviewed = get().pending;
    const seqBefore = ingestSeq;
    set({ action: "keeping", error: null });
    try {
      const body = JSON.parse(keepBody(force, reviewed?.reviewToken)) as Record<string, unknown>;
      const res = (await confirmRadioRevert(body)) as {
        confirmed?: boolean;
        lastRevert?: unknown;
      };
      if (ingestSeq !== seqBefore && !sameReviewedTrial(get().pending, reviewed)) {
        return;
      }
      set({ keepBlocked: null });
      get().ingest(res);
      if (res.confirmed === false && !get().pending) {
        // The timeout revert was already writing when Keep arrived; it finished first.
        const last = get().last;
        if (last?.outcome !== "reverted") useToastStore.getState().push("Nothing was on trial", "info", "The change had already ended.");
      }
    } catch (e) {
      if (ingestSeq !== seqBefore && !sameReviewedTrial(get().pending, reviewed)) {
        return;
      }
      if (e instanceof ApiError && keepRefusedTrialChanged(e.status, e.data)) {
        set({ keepBlocked: null });
        if (e.data) get().ingest(e.data);
        set({
          error:
            "This radio trial changed while you were reviewing it. Inspect the updated settings before keeping or reverting.",
        });
      } else if (e instanceof ApiError && keepRefusedCleanupOnly(e.status, e.data)) {
        set({ keepBlocked: null });
        if (e.data) get().ingest(e.data);
        set({
          error:
            e.message ||
            "The previous radio settings were already restored; only rollback journal cleanup remains.",
        });
      } else if (e instanceof ApiError && rollbackStorageError(e.status, e.data)) {
        set({ keepBlocked: null });
        if (e.data) get().ingest(e.data);
        set({
          error:
            e.message ||
            "Rollback journal cleanup failed on flash; retry Keep or Revert without changing the radio.",
        });
      } else if (e instanceof ApiError && keepRefusedReverting(e.status, e.data)) {
        // The previous setting is already being restored; the bar shows that from the payload.
        if (e.data) get().ingest(e.data);
        set({ error: "The previous setting is already being restored; there is nothing left to keep." });
      } else {
        const blocked = e instanceof ApiError ? keepRefusedLinkDown(e.status, e.data) : null;
        if (blocked) {
          // Nothing was kept; the bar asks again, and a second Keep is forced.
          if (e instanceof ApiError && e.data) get().ingest(e.data);
          set({ keepBlocked: blocked });
        } else {
          set({ error: e instanceof Error ? e.message : "The gateway did not answer." });
        }
      }
    } finally {
      set({ action: "idle" });
    }
  },

  revert: async () => {
    if (get().action !== "idle") return;
    const reviewed = get().pending;
    const seqBefore = ingestSeq;
    set({ action: "reverting", error: null, keepBlocked: null });
    try {
      const body = JSON.parse(cancelBody(reviewed?.reviewToken)) as Record<string, unknown>;
      const res = await cancelRadioRevert(body);
      if (ingestSeq !== seqBefore && !sameReviewedTrial(get().pending, reviewed)) {
        return;
      }
      get().ingest(res);
    } catch (e) {
      if (ingestSeq !== seqBefore && !sameReviewedTrial(get().pending, reviewed)) {
        return;
      }
      if (e instanceof ApiError && keepRefusedTrialChanged(e.status, e.data)) {
        if (e.data) get().ingest(e.data);
        set({
          error:
            "This radio trial changed while you were reviewing it. Inspect the updated settings before keeping or reverting.",
        });
      } else if (e instanceof ApiError && rollbackStorageError(e.status, e.data)) {
        if (e.data) get().ingest(e.data);
        set({
          error:
            e.message ||
            "Rollback journal cleanup could not complete on flash; retry cleanup without replaying radio changes.",
        });
      } else if (e instanceof ApiError && e.status === 502) {
        // The modem refused; the trial stays pending and the daemon retries by itself.
        if (e.data) get().ingest(e.data);
        set({ error: REVERT_REFUSED_TEXT });
      } else {
        set({ error: e instanceof Error ? e.message : "The gateway did not answer." });
      }
    } finally {
      set({ action: "idle" });
    }
  },
}));

/** For an apply flow: take the `pendingRevert` of a radio change's answer. */
export function ingestRadioChange(res: unknown) {
  const o = res && typeof res === "object" ? (res as Record<string, unknown>) : null;
  if (!o || !("pendingRevert" in o)) return;
  const pending = parsePending(o.pendingRevert);
  // A change that wrote nothing answers `pendingRevert: null`; an earlier trial may still run, so
  // only a new value replaces what the store has.
  if (pending) useRevertStore.getState().ingest({ pendingRevert: o.pendingRevert });
}
