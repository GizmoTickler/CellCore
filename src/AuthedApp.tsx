import { Suspense, useDeferredValue, useEffect } from "react";
import { QueryCache, QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { ErrorBoundary } from "@/boot/ErrorBoundary";
import { ReconnectOverlay } from "@/components/ReconnectOverlay";
import { OrbitalShell } from "@/components/shell/OrbitalShell";
import { Skeleton, ToastViewport } from "@/components/ui";
import { ApiError } from "@/lib/api";
import { lazyPreload, preloadWhenIdle } from "@/lib/lazy-preload";
import { shouldOpenSetup } from "@/lib/setup-state";
import { useGatewayStore } from "@/stores/gateway-store";
import { useReconnectStore } from "@/stores/reconnect-store";
import { useRevertStore } from "@/stores/revert-store";
import { useRouteStore } from "@/stores/route-store";
import { useToastStore } from "@/stores/toast-store";
import { useWsStore } from "@/stores/ws-store";

const FlightDeckPage = lazyPreload(() => import("@/pages/FlightDeckPage").then((m) => ({ default: m.FlightDeckPage })));
const RfStudioPage = lazyPreload(() => import("@/pages/RfStudioPage").then((m) => ({ default: m.RfStudioPage })));
const AntennaAimPage = lazyPreload(() => import("@/pages/AntennaAimPage").then((m) => ({ default: m.AntennaAimPage })));
const DataplaneEdgePage = lazyPreload(() => import("@/pages/DataplaneEdgePage").then((m) => ({ default: m.DataplaneEdgePage })));
const MeshTunnelsPage = lazyPreload(() => import("@/pages/MeshTunnelsPage").then((m) => ({ default: m.MeshTunnelsPage })));
const VaultOsPage = lazyPreload(() => import("@/pages/VaultOsPage").then((m) => ({ default: m.VaultOsPage })));
const SetupWizardView = lazyPreload(() => import("@/pages/wizard/SetupWizardView").then((m) => ({ default: m.SetupWizardView })));

let prefetched = false;
function prefetchSections(): void {
  if (prefetched) return;
  prefetched = true;
  const nav = navigator as Navigator & { connection?: { saveData?: boolean } };
  if (nav.connection?.saveData) return;
  preloadWhenIdle(FlightDeckPage, RfStudioPage, AntennaAimPage, DataplaneEdgePage, MeshTunnelsPage, VaultOsPage);
}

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
      staleTime: 15_000,
    },
  },
});

const RADIO_KEYS = [["cellular-bands"], ["cellular-mode"], ["cell-lock-state"], ["cellular-tuning"], ["cellular-profiles"]];
useRevertStore.subscribe((s, prev) => {
  if (s.restored === prev.restored && !(prev.pending && !s.pending)) return;
  for (const queryKey of RADIO_KEYS) void queryClient.invalidateQueries({ queryKey });
});

export default function AuthedApp() {
  const route = useRouteStore((s) => s.section);
  const shown = useDeferredValue(route);
  const sub = useRouteStore((s) => s.sub);
  const setupRequired = useGatewayStore((s) => s.setupRequired);
  const wizardOpen = useGatewayStore((s) => s.wizardOpen);
  const wizardHandled = useGatewayStore((s) => s.wizardHandled);
  const openWizard = useGatewayStore((s) => s.openWizard);
  const hydrated = useWsStore((s) => s.hydrated);
  const wsStatus = useWsStore((s) => s.status);

  useEffect(prefetchSections, []);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const searchParams = new URLSearchParams(window.location.search);
    if (searchParams.get("wizard") === "1") {
      openWizard();
    }
  }, [openWizard]);

  useEffect(() => {
    if (
      shouldOpenSetup({
        required: setupRequired,
        ready: hydrated || wsStatus === "connected",
        open: wizardOpen,
        handled: wizardHandled,
      })
    ) {
      openWizard();
    }
  }, [setupRequired, hydrated, wsStatus, wizardOpen, wizardHandled, openWizard]);

  return (
    <QueryClientProvider client={queryClient}>
      <OrbitalShell route={route === "/login" ? "/" : route}>
        <ErrorBoundary scope="view" resetKey={wizardOpen ? "setup-wizard" : `${shown}/${sub ?? ""}`}>
          <Suspense fallback={<Skeleton className="h-[60vh]" />}>
            {wizardOpen ? (
              <SetupWizardView />
            ) : (
              <>
                {shown === "/" && <FlightDeckPage />}
                {shown === "/radio" && <RfStudioPage />}
                {shown === "/aim" && <AntennaAimPage />}
                {shown === "/network" && <DataplaneEdgePage />}
                {shown === "/tunnels" && <MeshTunnelsPage />}
                {shown === "/appliance" && <VaultOsPage />}
              </>
            )}
          </Suspense>
        </ErrorBoundary>
      </OrbitalShell>
      <ReconnectOverlay />
      <ToastViewport />
    </QueryClientProvider>
  );
}
