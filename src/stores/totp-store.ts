import { create } from "zustand";

interface PendingStepUp {
  path: string;
  reason?: string;
  resolve: (code: string | null) => void;
}

interface TotpPromptState {
  pending: PendingStepUp | null;
  requestCode: (path: string, reason?: string) => Promise<string | null>;
  submitCode: (code: string) => void;
  cancel: () => void;
}

export const useTotpStore = create<TotpPromptState>((set, get) => ({
  pending: null,
  requestCode: (path, reason) =>
    new Promise<string | null>((resolve) => {
      const existing = get().pending;
      if (existing) existing.resolve(null);
      set({ pending: { path, reason, resolve } });
    }),
  submitCode: (code) => {
    const p = get().pending;
    if (!p) return;
    set({ pending: null });
    p.resolve(code.trim());
  },
  cancel: () => {
    const p = get().pending;
    if (!p) return;
    set({ pending: null });
    p.resolve(null);
  },
}));
