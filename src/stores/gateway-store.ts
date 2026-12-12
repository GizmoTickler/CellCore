import { create } from "zustand";
import { apiFetch } from "../lib/api";
import { mergeSafeMode, readSafeMode, readSetupRequired, setupCompleteBody, type SafeModeStatus } from "../lib/setup-state.ts";

/**
 * Gateway-wide conditions the daemon reports in `auth/status` and the bootstrap: whether the
 * first-run guide is due (`setupRequired`) and whether the daemon runs in safe mode.
 */
interface GatewayState {
  setupRequired: boolean | null;
  safeMode: SafeModeStatus | null;
  wizardOpen: boolean;
  wizardHandled: boolean;
  openWizard: () => void;
  closeWizard: () => void;
  /** Takes `setupRequired` / `safeMode` from any payload that carries them. */
  ingest: (payload: unknown) => void;
  markSafeModeStarted: () => void;
  /** POST /api/v1/system/setup/complete; the guide is not offered again once it answered. */
  completeSetup: (finished: boolean) => Promise<boolean>;
}

export const useGatewayStore = create<GatewayState>((set, get) => ({
  setupRequired: null,
  safeMode: null,
  wizardOpen: false,
  wizardHandled: false,
  openWizard: () => set({ wizardOpen: true }),
  closeWizard: () => set({ wizardOpen: false, wizardHandled: true }),
  ingest: (payload) => {
    const required = readSetupRequired(payload);
    const safe = readSafeMode(payload);
    set((s) => ({
      setupRequired: required ?? s.setupRequired,
      safeMode: mergeSafeMode(s.safeMode, safe),
    }));
  },
  markSafeModeStarted: () => set((s) => ({ safeMode: { ...(s.safeMode ?? { abnormalExits: 0, threshold: 4, windowSecs: 600, heldForUpgrade: false }), active: true } })),
  completeSetup: async (finished) => {
    // Assume it worked so the guide does not come back on this page load; the answer confirms it.
    const before = get().setupRequired;
    set({ setupRequired: false });
    try {
      get().ingest(await apiFetch("/api/v1/system/setup/complete", { method: "POST", body: setupCompleteBody(finished) }));
      return true;
    } catch {
      // Not recorded on the gateway: the guide is offered again at the next visit.
      if (before !== false) set({ setupRequired: before });
      return false;
    }
  },
}));
