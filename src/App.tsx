import { Suspense, lazy, useCallback, useEffect, useState } from "react";
import { ErrorBoundary } from "@/boot/ErrorBoundary";
import { GatewayUnreachable, LoginSkeleton, ShellSkeleton } from "@/boot/screens";
import { ApiError, getAuthStatus } from "@/lib/api";
import { importWithReload, installPreloadErrorHandler } from "@/lib/chunk-reload.ts";
import { registerServiceWorker } from "@/lib/sw-register";
import { useAuthStore } from "@/stores/auth-store";
import { useGatewayStore } from "@/stores/gateway-store";
import { useObsStore } from "@/stores/obs-store";
import { useRouteStore } from "@/stores/route-store";
import { useWsStore } from "@/stores/ws-store";

const SESSION_HINT_KEY = "cellcore-session-hint";

const loadConsole = importWithReload(() => import("@/AuthedApp"));
const loadLogin = importWithReload(() => import("@/pages/LoginPage"));
const AuthedApp = lazy(loadConsole);
const LoginPage = lazy(() => loadLogin().then((m) => ({ default: m.LoginPage })));

function readHint(): boolean {
  try {
    return localStorage.getItem(SESSION_HINT_KEY) === "1";
  } catch {
    return false;
  }
}

function writeHint(on: boolean) {
  try {
    if (on) localStorage.setItem(SESSION_HINT_KEY, "1");
    else localStorage.removeItem(SESSION_HINT_KEY);
  } catch {
    // private mode fallback
  }
}

const expectSession = readHint() && useRouteStore.getState().section !== "/login";
if (expectSession) {
  void loadConsole().catch((err) => console.warn("preload console failed:", err));
  if (useRouteStore.getState().section === "/") {
    void import("@/pages/FlightDeckPage").catch((err) => console.warn("preload flight deck failed:", err));
  }
  void useWsStore.getState().hydrateBootstrap({ speculative: true });
} else {
  void loadLogin().catch((err) => console.warn("preload login failed:", err));
}
installPreloadErrorHandler();
registerServiceWorker();

function RouterView() {
  const authenticated = useAuthStore((s) => s.authenticated);
  const checking = useAuthStore((s) => s.checking);
  const setAuthenticated = useAuthStore((s) => s.setAuthenticated);
  const hydrateBootstrap = useWsStore((s) => s.hydrateBootstrap);
  const connectWs = useWsStore((s) => s.connect);
  const disconnectWs = useWsStore((s) => s.disconnect);
  const route = useRouteStore((s) => s.section);
  const [unreachable, setUnreachable] = useState<number | null>(null);
  const [attempt, setAttempt] = useState(0);
  const retry = useCallback(() => setAttempt((n) => n + 1), []);

  useEffect(() => {
    let active = true;
    getAuthStatus()
      .then((res) => {
        if (!active) return;
        setUnreachable(null);
        const ok = Boolean(res?.authenticated || res?.state === "valid");
        if (ok) useGatewayStore.getState().ingest(res);
        setAuthenticated(ok, res?.csrfToken ?? null);
        if (!ok && useRouteStore.getState().section !== "/login") {
          window.location.hash = "#/login";
        }
      })
      .catch((err: unknown) => {
        if (!active) return;
        if (!(err instanceof ApiError) || err.status >= 500) {
          setUnreachable((n) => (n == null ? 0 : n + 1));
          return;
        }
        setUnreachable(null);
        setAuthenticated(false);
        if (useRouteStore.getState().section !== "/login") {
          window.location.hash = "#/login";
        }
      });
    return () => {
      active = false;
    };
  }, [setAuthenticated, attempt]);

  useEffect(() => {
    if (authenticated) {
      void hydrateBootstrap();
      void useObsStore.getState().load();
      connectWs();
    } else {
      disconnectWs();
    }
    return () => {
      disconnectWs();
    };
  }, [authenticated, hydrateBootstrap, connectWs, disconnectWs]);

  useEffect(() => {
    if (!checking) writeHint(authenticated);
  }, [authenticated, checking]);

  useEffect(() => {
    if (authenticated && route === "/login") {
      window.location.hash = "#/";
    }
  }, [authenticated, route]);

  useEffect(() => {
    window.scrollTo({ top: 0 });
  }, [route]);

  if (unreachable != null && !authenticated) {
    return <GatewayUnreachable attempt={unreachable} onRetry={retry} />;
  }

  if (checking) {
    return expectSession ? <ShellSkeleton /> : <LoginSkeleton />;
  }

  if (!authenticated || route === "/login") {
    return (
      <Suspense fallback={<LoginSkeleton />}>
        <LoginPage />
      </Suspense>
    );
  }

  return (
    <Suspense fallback={<ShellSkeleton />}>
      <AuthedApp />
    </Suspense>
  );
}

export function App() {
  return (
    <ErrorBoundary scope="page">
      <RouterView />
    </ErrorBoundary>
  );
}

export default App;
