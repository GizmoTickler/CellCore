import { create } from "zustand";

export interface PendingStepUp {
  kind: "totp" | "confirm";
  path: string;
  reason?: string;
  expectedPhrase?: string;
  resolve: (value: string | null) => void;
}

interface TotpPromptState {
  pending: PendingStepUp | null;
  requestCode: (path: string, reason?: string) => Promise<string | null>;
  requestConfirmPhrase: (path: string, expectedPhrase: string, reason?: string) => Promise<string | null>;
  submitCode: (value: string) => void;
  cancel: () => void;
}

export const useTotpStore = create<TotpPromptState>((set, get) => ({
  pending: null,
  requestCode: (path, reason) =>
    new Promise<string | null>((resolve) => {
      const existing = get().pending;
      if (existing) existing.resolve(null);
      set({ pending: { kind: "totp", path, reason, resolve } });
    }),
  requestConfirmPhrase: (path, expectedPhrase, reason) =>
    new Promise<string | null>((resolve) => {
      const existing = get().pending;
      if (existing) existing.resolve(null);
      set({ pending: { kind: "confirm", path, reason, expectedPhrase, resolve } });
    }),
  submitCode: (value) => {
    const p = get().pending;
    if (!p) return;
    set({ pending: null });
    p.resolve(value.trim());
  },
  cancel: () => {
    const p = get().pending;
    if (!p) return;
    set({ pending: null });
    p.resolve(null);
  },
}));
