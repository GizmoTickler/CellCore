import { Suspense, lazy, useDeferredValue, useEffect } from "react";
import "@/styles/app.css";
import { QueryCache, QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { ErrorBoundary } from "@/boot/ErrorBoundary";
import { AppShell } from "@/components/AppShell";
import { ReconnectOverlay } from "@/components/ReconnectOverlay";
import { Skeleton, ToastViewport } from "@/components/ui";
import { ApiError } from "@/lib/api";
import { importWithReload } from "@/lib/chunk-reload.ts";
import { useReconnectStore } from "@/stores/reconnect-store";
import { useRevertStore } from "@/stores/revert-store";
import { useRouteStore } from "@/stores/route-store";
import { useToastStore } from "@/stores/toast-store";

const page = <T,>(load: () => Promise<T>) => importWithReload(load);
// Status is a chunk of its own so the shell (navigation, link capsule) paints without waiting for
// the charts; App.tsx starts fetching it together with this chunk when the visit opens on Status.
const loadOverview = () => import("@/pages/OverviewPage");
const loadCellular = () => import("@/pages/CellularPage");
const loadDiagnostics = () => import("@/pages/DiagnosticsPage");
const loadNetwork = () => import("@/pages/NetworkPage");
const loadSystem = () => import("@/pages/SystemPage");
const loadAdmin = () => import("@/pages/AdminPage");
const OverviewPage = lazy(page(() => loadOverview().then((m) => ({ default: m.OverviewPage }))));
const CellularPage = lazy(page(() => loadCellular().then((m) => ({ default: m.CellularPage }))));
const DiagnosticsPage = lazy(page(() => loadDiagnostics().then((m) => ({ default: m.DiagnosticsPage }))));
const NetworkPage = lazy(page(() => loadNetwork().then((m) => ({ default: m.NetworkPage }))));
const SystemPage = lazy(page(() => loadSystem().then((m) => ({ default: m.SystemPage }))));
const AdminPage = lazy(page(() => loadAdmin().then((m) => ({ default: m.AdminPage }))));

/**
 * Once the console has painted and the browser is idle, fetch the other sections' chunks so the
 * first visit to each one renders at once. Failures are ignored here: this is a background warm-up,
 * and a stale chunk is handled by `importWithReload` when the section is really opened (a reload
 * from an idle prefetch could throw away input the user is typing).
 */
let prefetched = false;
function prefetchSections(): () => void {
  if (prefetched) return () => {};
  const nav = navigator as Navigator & { connection?: { saveData?: boolean } };
  if (nav.connection?.saveData) return () => {};
  const loaders = [loadOverview, loadCellular, loadNetwork, loadDiagnostics, loadSystem, loadAdmin];
  const run = () => {
    prefetched = true;
    for (const load of loaders) load().catch(() => {});
  };
  if (typeof window.requestIdleCallback === "function") {
    const id = window.requestIdleCallback(run, { timeout: 5_000 });
    return () => window.cancelIdleCallback(id);
  }
  const t = window.setTimeout(run, 1_500);
  return () => window.clearTimeout(t);
}

// The keep-or-revert dialog is rendered here, outside the routed views, so it survives navigation.
// Its code is only needed while a confirmation is pending: the Cellular page fetches the same
// chunk when it loads and waits for it before applying a change (the dialog must not depend on
// the network once the link may be cut); after a reload it is fetched with the app.
const BandRevertHost = lazy(page(() => import("@/components/KeepOrRevert").then((m) => ({ default: m.BandRevertHost }))));

/**
 * A view whose data never arrived must say so instead of spinning or rendering blanks. Every
 * query that fails before it ever had data raises one error toast (per query, at most every
 * 30 s); views add their own inline error state. Failed background refreshes of data already
 * on screen stay quiet (the stale indicator covers those), 401 is handled by the login flow, and
 * while a reboot or update is being tracked the reconnect overlay explains the outage instead.
 */
const lastErrorToast = new Map<string, number>();
const queryCache = new QueryCache({
  onError: (error, query) => {
    if (query.state.data !== undefined) return;
    if (error instanceof ApiError && error.status === 401) return;
    if (useReconnectStore.getState().active) return;
    const now = Date.now();
    if (now - (lastErrorToast.get(query.queryHash) ?? 0) < 30_000) return;
    lastErrorToast.set(query.queryHash, now);
    useToastStore.getState().push("Couldn't load data", "error", error instanceof Error ? error.message : undefined);
  },
});

const queryClient = new QueryClient({
  queryCache,
  defaultOptions: {
    queries: {
      retry: 1,
      refetchOnWindowFocus: false,
      // Switching tabs within 15 s shows the cached answer instead of asking the modem again.
      // Mutations invalidate what they change (invalidation ignores staleTime), and queries that
      // must track the gateway set their own staleTime / refetchInterval.
      staleTime: 15_000,
    },
  },
});

// A radio trial can end without a mutation on this page (timer expiry, revert from another tab, a
// daemon retry), so the radio views refetch whenever one ends rather than waiting out staleTime.
const RADIO_KEYS = [["cellular-bands"], ["cellular-mode"], ["cell-lock-state"], ["cellular-tuning"], ["cellular-profiles"]];
useRevertStore.subscribe((s, prev) => {
  if (s.restored === prev.restored && !(prev.pending && !s.pending)) return;
  for (const queryKey of RADIO_KEYS) void queryClient.invalidateQueries({ queryKey });
});

/** The signed-in console: shell, routed pages, toasts. Loaded as its own chunk after sign-in. */
export default function AuthedApp() {
  const route = useRouteStore((s) => s.section);
  // The navigation highlights the new section at once; the page itself renders from the deferred
  // value, so React keeps the previous page on screen while a section's chunk is still loading
  // instead of replacing it with a skeleton.
  const shown = useDeferredValue(route);
  // A caught error clears when the section or the sub-view changes, so one broken tab does not
  // take the rest of its section with it.
  const sub = useRouteStore((s) => s.sub);
  const revertPending = useRevertStore((s) => s.pending != null);
  useEffect(() => prefetchSections(), []);
  return (
    <QueryClientProvider client={queryClient}>
      <AppShell route={route === "/login" ? "/" : route}>
        <ErrorBoundary scope="view" resetKey={`${shown}/${sub ?? ""}`}>
          <Suspense fallback={<Skeleton className="h-[60vh]" />}>
            {shown === "/" && <OverviewPage />}
            {shown === "/cellular" && <CellularPage />}
            {shown === "/network" && <NetworkPage />}
            {shown === "/diagnostics" && <DiagnosticsPage />}
            {shown === "/system" && <SystemPage />}
            {shown === "/admin" && <AdminPage />}
          </Suspense>
        </ErrorBoundary>
      </AppShell>
      {revertPending && (
        <Suspense fallback={null}>
          <BandRevertHost />
        </Suspense>
      )}
      <ReconnectOverlay />
      <ToastViewport />
    </QueryClientProvider>
  );
}
