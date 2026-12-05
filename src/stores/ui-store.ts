import { create } from "zustand";

/** Console-wide dialogs that views far from the shell need to open (Preferences, the command palette). */
interface UiState {
  setupOpen: boolean;
  openSetup: () => void;
  closeSetup: () => void;
}

export const useUiStore = create<UiState>((set) => ({
  setupOpen: false,
  openSetup: () => set({ setupOpen: true }),
  closeSetup: () => set({ setupOpen: false }),
}));
