import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { getSystemOta } from "@/lib/api";
import { InspectorSheet, QueryErrorBanner, SegmentedTabs } from "@/components/ui";
import { FirmwareAbPanel } from "./FirmwareAbPanel";
import { OtaPanel } from "./OtaPanel";
import { rec } from "./form";

export type FirmwareSheetTab = "ab" | "ota";

export function FirmwareOtaSheet({ open, initialTab, onClose }: { open: boolean; initialTab: FirmwareSheetTab; onClose: () => void }) {
  const [tab, setTab] = useState<FirmwareSheetTab>(initialTab);
  useEffect(() => {
    if (open) setTab(initialTab);
  }, [open, initialTab]);

  const otaQ = useQuery({
    queryKey: ["system-ota"],
    queryFn: () => getSystemOta(),
    enabled: open && tab === "ota",
    refetchInterval: (q) => (rec(q.state.data?.upgrade).state === "running" ? 2_000 : false),
  });

  return (
    <InspectorSheet open={open} onClose={onClose} title="Firmware and updates" widthClass="md:w-[560px] lg:w-[640px]">
      <SegmentedTabs
        ariaLabel="Firmware view"
        className="mb-4"
        value={tab}
        onChange={setTab}
        options={[
          { id: "ab", label: "Modem firmware" },
          { id: "ota", label: otaQ.data?.updateAvailable ? "CellCore update (new)" : "CellCore update" },
        ]}
      />
      {tab === "ab" && <FirmwareAbPanel />}
      {tab === "ota" && (
        <>
          <QueryErrorBanner title="Update status unavailable" error={otaQ.error} onRetry={() => void otaQ.refetch()} className="mb-3" />
          {otaQ.data && <OtaPanel status={otaQ.data} />}
        </>
      )}
    </InspectorSheet>
  );
}
