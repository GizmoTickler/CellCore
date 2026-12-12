import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { StudioCard } from "@/components/shell/OrbitalPrimitives";
import { QueryErrorBanner } from "@/components/ui";
import {
  applyCellularBands,
  applyCellularMode,
  getCellularBands,
  getCellularCapabilities,
  getCellularMode,
} from "@/lib/api";
import { withTrial } from "@/lib/radio-trial";
import { ingestRadioChange } from "@/stores/revert-store";
import { useToastStore } from "@/stores/toast-store";
import { RfBandMatrixTab } from "./RfBandMatrixTab";

interface BandsResp {
  lteBands?: string[];
  nsaNr5gBands?: string[];
  nr5gBands?: string[];
}

interface ModeResp {
  modePref?: string;
  nr5gDisableMode?: number;
  simSlot?: number;
}

export function RfBandStudioCard() {
  const qc = useQueryClient();
  const [busy, setBusy] = useState<string | null>(null);
  const [selLte, setSelLte] = useState<string[]>([]);
  const [selNsa, setSelNsa] = useState<string[]>([]);
  const [selSa, setSelSa] = useState<string[]>([]);
  const [modePref, setModePref] = useState("AUTO");
  const [nrDisable, setNrDisable] = useState("0");
  const [simSlot, setSimSlot] = useState("1");

  const capsQ = useQuery({
    queryKey: ["cellular-capabilities"],
    queryFn: getCellularCapabilities,
    staleTime: 300_000,
  });
  const bandsQ = useQuery({
    queryKey: ["cellular-bands"],
    queryFn: () => getCellularBands<BandsResp>(),
    staleTime: 30_000,
  });
  const modeQ = useQuery({
    queryKey: ["cellular-mode"],
    queryFn: () => getCellularMode<ModeResp>(),
    staleTime: 30_000,
  });

  useEffect(() => {
    if (bandsQ.data) {
      setSelLte(bandsQ.data.lteBands ?? []);
      setSelNsa(bandsQ.data.nsaNr5gBands ?? []);
      setSelSa(bandsQ.data.nr5gBands ?? []);
    }
  }, [bandsQ.data]);

  useEffect(() => {
    if (modeQ.data?.modePref) setModePref(modeQ.data.modePref);
    if (modeQ.data?.nr5gDisableMode != null) setNrDisable(String(modeQ.data.nr5gDisableMode));
    if (modeQ.data?.simSlot != null) setSimSlot(String(modeQ.data.simSlot));
  }, [modeQ.data]);

  async function onSwitchSim(sl: "1" | "2") {
    setBusy(`sim-${sl}`);
    try {
      await applyCellularMode({ simSlot: Number(sl) });
      setSimSlot(sl);
      void qc.invalidateQueries({ queryKey: ["cellular-mode"] });
      useToastStore.getState().push(`Switched to SIM ${sl}`, "success");
    } catch (e) {
      useToastStore.getState().push("SIM switch failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  async function onApplyAtomic() {
    setBusy("bands");
    try {
      ingestRadioChange(
        await applyCellularBands(
          withTrial({
            lteBands: selLte,
            nsaNr5gBands: selNsa,
            nr5gBands: selSa,
            modePref,
            nr5gDisableMode: Number(nrDisable),
          })
        )
      );
      void qc.invalidateQueries({ queryKey: ["cellular-bands"] });
      void qc.invalidateQueries({ queryKey: ["cellular-mode"] });
      useToastStore.getState().push("Atomic band matrix & mode trial started", "success");
    } catch (e) {
      useToastStore.getState().push("Band apply failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  const err = capsQ.error ?? bandsQ.error ?? modeQ.error;

  return (
    <StudioCard
      title="Carrier Band Matrix & Presets"
      subtitle="Hardware-filtered LTE / NR5G-SA / NR5G-NSA band masks applied atomically inside a keep-or-revert trial"
    >
      {err && (
        <QueryErrorBanner
          title="Band capabilities error"
          error={err}
          onRetry={() => {
            void capsQ.refetch();
            void bandsQ.refetch();
            void modeQ.refetch();
          }}
          className="mb-3"
        />
      )}
      <RfBandMatrixTab
        caps={capsQ.data}
        modePref={modePref}
        setModePref={setModePref}
        nrDisable={nrDisable}
        setNrDisable={setNrDisable}
        simSlot={simSlot}
        onSwitchSim={(sl) => void onSwitchSim(sl)}
        selLte={selLte}
        setSelLte={setSelLte}
        selNsa={selNsa}
        setSelNsa={setSelNsa}
        selSa={selSa}
        setSelSa={setSelSa}
        busy={busy}
        onApplyAtomic={() => void onApplyAtomic()}
      />
    </StudioCard>
  );
}
