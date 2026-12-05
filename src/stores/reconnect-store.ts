import { create } from "zustand";
import { DEFAULT_LIMITS, startReconnect, type ReconnectLimits, type ReconnectProgress } from "../lib/reconnect-policy.ts";

export interface ReconnectRequest {
  /** What is happening, as a heading: "Restarting the gateway". */
  title: string;
  /** One sentence on what to expect. */
  detail: string;
  limits?: Partial<ReconnectLimits>;
  /** The caller already saw the gateway stop answering (see `startReconnect`). */
  alreadyDown?: boolean;
}

interface ReconnectState {
  active: boolean;
  title: string;
  detail: string;
  limits: ReconnectLimits;
  progress: ReconnectProgress | null;
  /** Call right after the gateway accepted an action that will drop this connection. */
  begin: (req: ReconnectRequest) => void;
  setProgress: (p: ReconnectProgress) => void;
  dismiss: () => void;
}

export const useReconnectStore = create<ReconnectState>((set) => ({
  active: false,
  title: "",
  detail: "",
  limits: DEFAULT_LIMITS,
  progress: null,
  begin: (req) =>
    set({
      active: true,
      title: req.title,
      detail: req.detail,
      limits: { ...DEFAULT_LIMITS, ...req.limits },
      progress: startReconnect(Date.now(), req.alreadyDown),
    }),
  setProgress: (progress) => set({ progress }),
  dismiss: () => set({ active: false, progress: null }),
}));
