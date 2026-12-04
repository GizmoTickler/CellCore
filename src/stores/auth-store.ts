import { create } from "zustand";

// The session itself lives in the HttpOnly `qm_session` cookie and is never
// visible to script. The only thing kept here is the CSRF token, which the
// API requires as a header on every change.
interface AuthState {
  authenticated: boolean;
  checking: boolean;
  csrfToken: string | null;
  setAuthenticated: (authenticated: boolean, csrfToken?: string | null) => void;
  setChecking: (checking: boolean) => void;
  clearAuth: () => void;
}

const LEGACY_TOKEN_STORAGE_KEY = "qm_session_token";
const CSRF_STORAGE_KEY = "qm_csrf_token";

function readStored(key: string): string | null {
  try {
    const val = sessionStorage.getItem(key);
    if (val && /^[0-9a-fA-F]{16,64}$/.test(val)) return val;
  } catch {
    // ignore
  }
  return null;
}

// Builds before 4.2 kept the session token in sessionStorage; drop any copy.
try {
  sessionStorage.removeItem(LEGACY_TOKEN_STORAGE_KEY);
} catch {
  // ignore
}

export const useAuthStore = create<AuthState>((set) => ({
  authenticated: false,
  checking: true,
  csrfToken: readStored(CSRF_STORAGE_KEY),
  setAuthenticated: (authenticated, csrfToken) => {
    const cleanCsrf = csrfToken && /^[0-9a-fA-F]{16,64}$/.test(csrfToken) ? csrfToken : null;
    try {
      if (authenticated && cleanCsrf) sessionStorage.setItem(CSRF_STORAGE_KEY, cleanCsrf);
      else if (!authenticated) sessionStorage.removeItem(CSRF_STORAGE_KEY);
    } catch {
      // ignore
    }
    set((prev) => ({
      authenticated,
      checking: false,
      csrfToken: authenticated ? (cleanCsrf ?? prev.csrfToken) : null,
    }));
  },
  setChecking: (checking) => set({ checking }),
  clearAuth: () => {
    try {
      sessionStorage.removeItem(CSRF_STORAGE_KEY);
    } catch {
      // ignore
    }
    set({ authenticated: false, checking: false, csrfToken: null });
  },
}));
