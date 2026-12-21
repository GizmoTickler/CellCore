import { InspectorSheet } from "@/components/ui";
import type { DataplaneConfigView, MbnProfile, NetworkLanView, QuecProfileItem, WdsProfileSummary } from "@/types/cellcore";
import { ApnProfileForm } from "./ApnProfileForm";
import { DataplaneConfigForm } from "./DataplaneConfigForm";
import { DataUsagePanel } from "./DataUsagePanel";
import { FailoverPanel } from "./FailoverPanel";
import { LanPolicyForm } from "./LanPolicyForm";
import { MbnPanel } from "./MbnPanel";

export type DataplaneSheetMode = "profile" | "mbn" | "lan" | "usage" | "failover";

const HEAD: Record<DataplaneSheetMode, [title: string, subtitle: string]> = {
  profile: ["Add APN profile", "Used for the SIM it names, or for any SIM"],
  mbn: ["Carrier profile", "The carrier configuration (MBN) loaded in the modem"],
  lan: ["LAN and passthrough", "Data connection, passthrough, Ethernet and packet settings"],
  usage: ["Data usage", "Billing cycle, plan and alerts"],
  failover: ["Failover", "Whether this gateway carries traffic, and how it decides"],
};

/** One drawer for the network page. Each form lives only while it is open, so it starts clean. */
export function DataplaneInspectorSheet({ mode, profile, mbnProfiles, mbnAutoSel, dpConfig, lanData, wdsProfiles, onClose }: {
  mode: DataplaneSheetMode | null;
  profile: QuecProfileItem | null;
  mbnProfiles: MbnProfile[];
  mbnAutoSel: boolean | null;
  dpConfig: DataplaneConfigView | undefined;
  lanData: NetworkLanView | undefined;
  wdsProfiles: WdsProfileSummary[];
  onClose: () => void;
}) {
  const [title, subtitle] = mode ? HEAD[mode] : ["", ""];
  return (
    <InspectorSheet
      open={mode != null}
      onClose={onClose}
      title={mode === "profile" && profile ? `Edit ${profile.name || "APN profile"}` : title}
      subtitle={subtitle}
      widthClass="md:w-[540px] lg:w-[600px]"
    >
      {mode === "profile" && <ApnProfileForm key={profile?.index ?? "new"} profile={profile} mbnProfiles={mbnProfiles} onClose={onClose} />}
      {mode === "mbn" && <MbnPanel profiles={mbnProfiles} autoSel={mbnAutoSel} onClose={onClose} />}
      {mode === "lan" && (
        <div className="space-y-4">
          {dpConfig ? <DataplaneConfigForm config={dpConfig} wdsProfiles={wdsProfiles} /> : <p className="text-xs text-muted">Data connection settings are not available.</p>}
          {lanData ? <LanPolicyForm data={lanData} native={dpConfig?.mode === "native"} /> : <p className="text-xs text-muted">LAN settings are not available.</p>}
        </div>
      )}
      {mode === "usage" && <DataUsagePanel />}
      {mode === "failover" && <FailoverPanel />}
    </InspectorSheet>
  );
}
