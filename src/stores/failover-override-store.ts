import { create } from "zustand";

export interface PendingFailoverOverride {
  path: string;
  reason: string;
  failover?: Record<string, unknown>;
  resolve: (confirmed: boolean) => void;
}

interface FailoverOverrideState {
  pending: PendingFailoverOverride | null;
  requestOverride: (path: string, reason: string, failover?: Record<string, unknown>) => Promise<boolean>;
  confirm: () => void;
  cancel: () => void;
}

export const useFailoverOverrideStore = create<FailoverOverrideState>((set, get) => ({
  pending: null,
  requestOverride: (path, reason, failover) =>
    new Promise<boolean>((resolve) => {
      const existing = get().pending;
      if (existing) existing.resolve(false);
      set({ pending: { path, reason, failover, resolve } });
    }),
  confirm: () => {
    const p = get().pending;
    if (!p) return;
    set({ pending: null });
    p.resolve(true);
  },
  cancel: () => {
    const p = get().pending;
    if (!p) return;
    set({ pending: null });
    p.resolve(false);
  },
}));
