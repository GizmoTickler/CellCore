import React, { Suspense } from "react";
import { RefreshCw } from "lucide-react";
import { useSubRoute } from "../stores/route-store";
import { useLiveness } from "../stores/ws-store";
import { Button, PageHeader, QueryErrors, Skeleton, StateWord } from "../components/ui";
import { SYS_TABS, type SysTab, useSystemController } from "./system/useSystemController";
import { InternalsView } from "./system/InternalsView";
import { LogsView } from "./system/LogsView";
import { MaintenanceView } from "./system/MaintenanceView";
import { ConfigBackupView } from "./system/ConfigBackupView";
import { PreferencesView } from "./system/PreferencesView";
import { lazyPreload, preloadWhenIdle } from "../lib/lazy-preload.ts";

const SystemBackupView = lazyPreload(() => import("./admin/BackupView").then((m) => ({ default: m.BackupView })));
const HardwareView = lazyPreload(() => import("./system/HardwareView").then((m) => ({ default: m.HardwareView })));
const OtaView = lazyPreload(() => import("./system/OtaView").then((m) => ({ default: m.OtaView })));
const SecurityView = lazyPreload(() => import("./system/SecurityView").then((m) => ({ default: m.SecurityView })));
preloadWhenIdle(SystemBackupView, HardwareView, OtaView, SecurityView);

export { validateImeiLuhn } from "./system/useSystemController";

const loading = <Skeleton className="mt-4 h-64" />;

export function SystemPage() {
  const [tab] = useSubRoute<SysTab>("/system", SYS_TABS, "hardware");
  const ctl = useSystemController(tab);
  const liveness = useLiveness();

  let actions: React.ReactNode = null;
  if (tab === "internals") {
    actions = (
      <StateWord tone={liveness.tone} hollow={!liveness.live}>
        {liveness.live ? "Live, every 5 s" : liveness.label.split(" ·")[0]}
      </StateWord>
    );
  } else if (tab === "ota") {
    const checking = ctl.busy === "ota-check";
    actions = (
      <Button size="sm" onClick={ctl.checkOtaFeed} loading={checking}>
        {!checking && <RefreshCw className="h-3.5 w-3.5" aria-hidden />}
        {checking ? "Checking…" : "Check for updates"}
      </Button>
    );
  }

  return (
    <>
      <PageHeader section="/system" sub={tab} actions={actions} />
      <QueryErrors
        className="mt-4"
        queries={
          tab === "internals"
            ? // Internals also arrive over the live connection; a failed REST call is only an
              // error when there is nothing at all to show.
              ctl.internals
              ? []
              : [["the service internals", ctl.internalsQuery]]
            : tab === "logs"
              ? [["the logs", ctl.logsQuery]]
              : tab === "alerts"
                ? [["the alert and schedule settings", ctl.maintQuery]]
                : tab === "ota"
                  ? [["the installed version", ctl.pkgInfoQuery], ["the firmware slots", ctl.firmwareAbQuery]]
                  : []
        }
      />
      {tab === "hardware" && (
        <Suspense fallback={loading}>
          <HardwareView ctl={ctl} />
        </Suspense>
      )}
      {tab === "internals" && <InternalsView ctl={ctl} />}
      {tab === "logs" && <LogsView ctl={ctl} />}
      {tab === "alerts" && <MaintenanceView ctl={ctl} />}
      {tab === "ota" && (
        <Suspense fallback={loading}>
          <OtaView ctl={ctl} />
        </Suspense>
      )}
      {tab === "backup" && (
        <>
          <ConfigBackupView />
          <Suspense fallback={loading}>
            <SystemBackupView />
          </Suspense>
        </>
      )}
      {tab === "prefs" && <PreferencesView ctl={ctl} />}
      {tab === "security" && (
        <Suspense fallback={loading}>
          <SecurityView ctl={ctl} />
        </Suspense>
      )}
    </>
  );
}
