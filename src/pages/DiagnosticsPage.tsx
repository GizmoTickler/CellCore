import { useCallback, useState } from "react";
import type React from "react";
import { FileDown } from "lucide-react";
import { Button, PageHeader } from "../components/ui";
import { apiFetch } from "../lib/api";
import { useSubRoute } from "../stores/route-store";
import { useToastStore } from "../stores/toast-store";
import { SpeedtestView } from "./diagnostics/SpeedtestView";
import { HealthView } from "./diagnostics/HealthView";
import { LatencyView } from "./diagnostics/LatencyView";
import { AtConsoleView } from "./diagnostics/AtConsoleView";
import { SmsView } from "./diagnostics/SmsView";
import { EventsView } from "./diagnostics/EventsView";
import type { HeaderFn } from "./diagnostics/shared";

const DIAG_TABS = ["speedtest", "health", "latency", "at", "sms", "events"] as const;
type DiagTab = (typeof DIAG_TABS)[number];

function snapshotFilename(now = new Date()): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  return `cellcore-diag-${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}-${pad(now.getHours())}${pad(now.getMinutes())}.json`;
}

export function DiagnosticsPage() {
  const [tab] = useSubRoute<DiagTab>("/diagnostics", DIAG_TABS, "speedtest");
  const [snapBusy, setSnapBusy] = useState(false);
  const pushToast = useToastStore((s) => s.push);

  const handleDiagnosticSnapshot = useCallback(async () => {
    if (snapBusy) return;
    setSnapBusy(true);
    try {
      const data = await apiFetch<unknown>("/api/v1/diagnostics/snapshot");
      const filename = snapshotFilename();
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      pushToast(
        "Diagnostic snapshot downloaded",
        "success",
        `${filename}. Serial numbers, SIM identifiers and tokens are left out.`
      );
    } catch (e) {
      pushToast(
        "Diagnostic snapshot failed",
        "error",
        e instanceof Error ? e.message : "Could not capture diagnostic snapshot"
      );
    } finally {
      setSnapBusy(false);
    }
  }, [pushToast, snapBusy]);

  // Every sub-view opens with the page header; each supplies its own actions.
  const header: HeaderFn = (actions?: React.ReactNode) => (
    <PageHeader
      section="/diagnostics"
      sub={tab}
      actions={
        <>
          {actions}
          <Button
            variant="secondary"
            size="sm"
            className="max-lg:!flex-none"
            onClick={() => void handleDiagnosticSnapshot()}
            loading={snapBusy}
            aria-label="Diagnostic snapshot"
            title="Downloads a JSON report of the gateway's state. Serial numbers, SIM identifiers and tokens are left out."
          >
            {!snapBusy && <FileDown className="h-3.5 w-3.5" aria-hidden />}
            <span className="max-lg:hidden">Diagnostic snapshot</span>
          </Button>
        </>
      }
    />
  );

  return (
    <div>
      {tab === "speedtest" && <SpeedtestView header={header} />}
      {tab === "health" && <HealthView header={header} />}
      {tab === "latency" && <LatencyView header={header} />}
      {tab === "at" && <AtConsoleView header={header} />}
      {tab === "sms" && <SmsView header={header} />}
      {tab === "events" && <EventsView header={header} />}
    </div>
  );
}
