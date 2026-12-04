import { create } from "zustand";

/** Console-wide dialogs that views far from the shell need to open (Preferences, the command palette). */
interface UiState {
  appearanceOpen: boolean;
  setupOpen: boolean;
  openAppearance: () => void;
  closeAppearance: () => void;
  openSetup: () => void;
  closeSetup: () => void;
}

export const useUiStore = create<UiState>((set) => ({
  appearanceOpen: false,
  setupOpen: false,
  openAppearance: () => set({ appearanceOpen: true }),
  closeAppearance: () => set({ appearanceOpen: false }),
  openSetup: () => set({ setupOpen: true }),
  closeSetup: () => set({ setupOpen: false }),
}));
