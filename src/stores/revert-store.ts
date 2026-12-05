import { create } from "zustand";
import { disruptiveFetch } from "../lib/disruptive";
import { decodePending, encodePending, type BandSettings, type PendingRevert } from "../lib/keep-or-revert.ts";

/**
 * The pending keep-or-revert confirmation for a band or network mode change.
 *
 * It lives here, not in the Cellular page, so it survives navigation (the dialog is rendered by
 * the app shell), and it is mirrored to sessionStorage so a reload of the tab resumes the
 * countdown or, when the deadline has long passed, asks instead of forgetting.
 */
const STORAGE_KEY = "qm-band-revert";

function load(): PendingRevert | null {
  try {
    return decodePending(sessionStorage.getItem(STORAGE_KEY));
  } catch {
    return null;
  }
}

function persist(p: PendingRevert | null) {
  try {
    if (p) sessionStorage.setItem(STORAGE_KEY, encodePending(p));
    else sessionStorage.removeItem(STORAGE_KEY);
  } catch {
    // No storage: the confirmation still survives navigation, only not a reload.
  }
}

interface RevertState {
  pending: PendingRevert | null;
  /** "failed" keeps the dialog open with the error and a retry. */
  status: "idle" | "reverting" | "failed";
  error: string | null;
  /** Counts completed restores, so an open Cellular view can drop its drafts. */
  restored: number;
  begin: (previous: BandSettings) => void;
  keep: () => void;
  /** Restores the previous settings. Resolves true when the gateway accepted them. */
  revert: () => Promise<boolean>;
}

export const useRevertStore = create<RevertState>((set, get) => ({
  pending: load(),
  status: "idle",
  error: null,
  restored: 0,
  begin: (previous) => {
    const pending = { startedAt: Date.now(), previous };
    persist(pending);
    set({ pending, status: "idle", error: null });
  },
  keep: () => {
    persist(null);
    set({ pending: null, status: "idle", error: null });
  },
  revert: async () => {
    const { pending, status } = get();
    if (!pending || status === "reverting") return false;
    set({ status: "reverting", error: null });
    try {
      // Restoring the previous settings is the safe direction; the dialog that leads here shows
      // the failover warning, so no second confirmation is asked.
      await disruptiveFetch("restore previous bands", "/api/v1/cellular/bands", { method: "POST", body: JSON.stringify(pending.previous) }, { confirmed: true });
      persist(null);
      set((s) => ({ pending: null, status: "idle", error: null, restored: s.restored + 1 }));
      return true;
    } catch (e) {
      // Keep the confirmation (and its stored copy): the owner can retry or keep the new settings.
      set({ status: "failed", error: e instanceof Error ? e.message : "The gateway did not accept the request." });
      return false;
    }
  },
}));
