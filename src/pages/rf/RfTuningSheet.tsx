import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { RefreshCw } from "lucide-react";
import { InspectorSheet, QueryErrorBanner, SegmentedTabs } from "@/components/ui";
import { getCellularDsp, getRadioTuning } from "@/lib/api";
import type { RadioTuningResponse } from "@/types/cellcore";
import { CellLockTab, EMPTY_LOCK, type LockForm, type LockPrefill } from "./CellLockTab";
import { PhyStatusPanel, type DspResp } from "./PhyStatusPanel";
import { pushRadioError, TrialWindowSelect } from "./radio-ui";
import { RfBandForm } from "./RfBandStudioCard";
import { TuningForm } from "./TuningForm";
import type { TuningDraft } from "./tuning-fields";

export type { LockPrefill };
export type TuningTab = "lock" | "bands" | "tuning";

/** Locks, bands and tuning. Drafts live here, so they outlast a tab change and a closed sheet. */
export function RfTuningSheet({ open, onClose, activeTab, onSelectTab, prefill, confirmSecs, setConfirmSecs }: {
  open: boolean;
  onClose: () => void;
  activeTab: TuningTab;
  onSelectTab: (tab: TuningTab) => void;
  prefill: LockPrefill | null;
  confirmSecs: number | undefined;
  setConfirmSecs: (secs: number | undefined) => void;
}) {
  const [lockForm, setLockForm] = useState<LockForm>(EMPTY_LOCK);
  const [draft, setDraft] = useState<TuningDraft>({});

  useEffect(() => {
    if (prefill) setLockForm((f) => ({ ...f, ...prefill }));
  }, [prefill]);

  return (
    <InspectorSheet open={open} onClose={onClose} title="Radio settings" subtitle="Every change is tried first and undone unless you keep it" widthClass="md:w-[480px] lg:w-[540px]">
      <div className="space-y-3">
        <SegmentedTabs
          ariaLabel="Radio settings"
          options={[
            { id: "lock", label: "Cell lock" },
            { id: "bands", label: "Bands and mode" },
            { id: "tuning", label: "Tuning" },
          ]}
          value={activeTab}
          onChange={onSelectTab}
        />
        <TrialWindowSelect value={confirmSecs} onChange={setConfirmSecs} />
        {activeTab === "lock" && <CellLockTab form={lockForm} setForm={setLockForm} confirmSecs={confirmSecs} onTrial={onClose} />}
        {activeTab === "bands" && <RfBandForm confirmSecs={confirmSecs} onTrial={onClose} />}
        {activeTab === "tuning" && <TuningTabPanel draft={draft} setDraft={setDraft} confirmSecs={confirmSecs} onTrial={onClose} />}
      </div>
    </InspectorSheet>
  );
}

function TuningTabPanel(props: { draft: TuningDraft; setDraft: (d: TuningDraft) => void; confirmSecs: number | undefined; onTrial: () => void }) {
  const qc = useQueryClient();
  const [reading, setReading] = useState(false);
  const tuningQ = useQuery({ queryKey: ["cellular-tuning"], queryFn: () => getRadioTuning<RadioTuningResponse>() });
  const dspQ = useQuery({ queryKey: ["cellular-dsp"], queryFn: () => getCellularDsp<DspResp>() });

  async function readModem() {
    setReading(true);
    try {
      qc.setQueryData(["cellular-tuning"], await getRadioTuning<RadioTuningResponse>(true));
      await dspQ.refetch();
    } catch (e) {
      pushRadioError("The modem could not be read", e);
    } finally {
      setReading(false);
    }
  }

  return (
    <div className="space-y-3">
      {(tuningQ.error || dspQ.error) && (
        <QueryErrorBanner
          title="The radio state could not be read"
          error={tuningQ.error ?? dspQ.error}
          onRetry={() => {
            void tuningQ.refetch();
            void dspQ.refetch();
          }}
        />
      )}
      <div className="flex items-center justify-between gap-2 text-xs text-muted">
        <span>{tuningQ.data ? (tuningQ.data.cached ? "Stored reading from the gateway" : "Read from the modem") : "Waiting for a reading…"}</span>
        <button type="button" disabled={reading} onClick={() => void readModem()} className="og-btn og-btn-sm">
          <RefreshCw className={`h-3.5 w-3.5 ${reading ? "animate-spin" : ""}`} aria-hidden />
          {reading ? "Reading…" : "Read modem"}
        </button>
      </div>
      <PhyStatusPanel phy={tuningQ.data?.phy} tuning={tuningQ.data?.tuning} dsp={dspQ.data} />
      <h3 className="pt-1 text-xs font-semibold text-ink">Tuning</h3>
      <TuningForm data={tuningQ.data} {...props} />
    </div>
  );
}
