import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { getAdminAccess, getAdminSystem, getAdminTimezones } from "@/lib/api";
import { InspectorSheet, QueryErrorBanner, SegmentedTabs } from "@/components/ui";
import { AdminAuditPanel } from "./AdminAuditPanel";
import { AdminBackupPanel } from "./AdminBackupPanel";
import { MaintenancePanel } from "./MaintenancePanel";
import { ProcessesPanel } from "./ProcessesPanel";
import { SshPanel } from "./SshPanel";
import { SystemClockPanel } from "./SystemClockPanel";

export type AdminOsSheetMode = "audit" | "backup" | "internals" | "openwrt";
type OsTab = "sys" | "ssh" | "proc";

const TITLES: Record<AdminOsSheetMode, string> = {
  audit: "Audit log, diagnostics and metrics",
  backup: "Backup and restore",
  internals: "Maintenance, USB and restart",
  openwrt: "Operating system",
};

export function AdminOsSheets({ open, mode, startTab, onClose }: { open: boolean; mode: AdminOsSheetMode; startTab: OsTab; onClose: () => void }) {
  const [tab, setTab] = useState<OsTab>(startTab);
  useEffect(() => {
    setTab(startTab);
  }, [open, startTab]);

  const os = open && mode === "openwrt";
  const sysQ = useQuery({ queryKey: ["ow-sys"], queryFn: () => getAdminSystem(), enabled: os && tab === "sys", refetchInterval: 10_000 });
  const tzQ = useQuery({ queryKey: ["ow-tz"], queryFn: () => getAdminTimezones(), enabled: os && tab === "sys" });
  const accQ = useQuery({ queryKey: ["ow-acc"], queryFn: () => getAdminAccess(), enabled: os && tab === "ssh" });

  return (
    <InspectorSheet open={open} onClose={onClose} title={TITLES[mode]} widthClass="md:w-[560px] lg:w-[640px]">
      {mode === "audit" && <AdminAuditPanel open={open} />}
      {mode === "backup" && <AdminBackupPanel />}
      {mode === "internals" && <MaintenancePanel />}
      {mode === "openwrt" && (
        <div className="space-y-4">
          <SegmentedTabs
            ariaLabel="Operating system view"
            value={tab}
            onChange={setTab}
            options={[
              { id: "sys", label: "Name and time" },
              { id: "ssh", label: accQ.data?.keys ? `SSH (${accQ.data.keys.length})` : "SSH" },
              { id: "proc", label: "Processes" },
            ]}
          />
          {tab === "sys" && (
            <>
              <QueryErrorBanner title="System settings unavailable" error={sysQ.error ?? tzQ.error} onRetry={() => { void sysQ.refetch(); void tzQ.refetch(); }} />
              {sysQ.data?.hostname != null && <SystemClockPanel system={sysQ.data} zones={tzQ.data?.zones ?? []} />}
            </>
          )}
          {tab === "ssh" && (
            <>
              <QueryErrorBanner title="SSH settings unavailable" error={accQ.error} onRetry={() => void accQ.refetch()} />
              {accQ.data && <SshPanel access={accQ.data} />}
            </>
          )}
          {tab === "proc" && <ProcessesPanel />}
        </div>
      )}
    </InspectorSheet>
  );
}
