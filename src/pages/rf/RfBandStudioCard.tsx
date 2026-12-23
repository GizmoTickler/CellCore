import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { StudioCard } from "@/components/shell/OrbitalPrimitives";
import { QueryErrorBanner } from "@/components/ui";
import { applyCellularBands, applyCellularMode, getCellularBands, getCellularCapabilities, getCellularMode } from "@/lib/api";
import { withTrial } from "@/lib/radio-trial";
import { useToastStore } from "@/stores/toast-store";
import { TrialWindowSelect, takeTrial, useRadioRun } from "./radio-ui";
import { RfBandMatrixTab } from "./RfBandMatrixTab";

interface BandsResp {
  /** Null: the modem did not answer for this list. */
  lteBands?: string[] | null;
  nsaNr5gBands?: string[] | null;
  nr5gBands?: string[] | null;
  widenedForFailover?: boolean;
}

interface ModeResp {
  modePref?: string | null;
  nr5gDisableMode?: number | null;
  simSlot?: number;
}

interface BandDraft {
  lte?: string[];
  nsa?: string[];
  sa?: string[];
  mode?: string;
  disable?: string;
}

const NONE: string[] = [];

/** Bands and network mode. Edits lie over the modem's values, so a refetch never drops them. */
export function RfBandForm({ confirmSecs, onTrial }: { confirmSecs: number | undefined; onTrial?: () => void }) {
  const qc = useQueryClient();
  const { busy, run } = useRadioRun();
  const [draft, setDraft] = useState<BandDraft>({});
  const edit = (patch: BandDraft) => setDraft((d) => ({ ...d, ...patch }));

  const capsQ = useQuery({ queryKey: ["cellular-capabilities"], queryFn: getCellularCapabilities, staleTime: 60_000 });
  const bandsQ = useQuery({ queryKey: ["cellular-bands"], queryFn: () => getCellularBands<BandsResp>(), staleTime: 30_000 });
  const modeQ = useQuery({ queryKey: ["cellular-mode"], queryFn: () => getCellularMode<ModeResp>(), staleTime: 30_000 });

  const mode = draft.mode ?? modeQ.data?.modePref ?? "";
  const disable = draft.disable ?? (modeQ.data?.nr5gDisableMode != null ? String(modeQ.data.nr5gDisableMode) : "");
  const lte = draft.lte ?? bandsQ.data?.lteBands ?? NONE;
  const nsa = draft.nsa ?? bandsQ.data?.nsaNr5gBands ?? NONE;
  const sa = draft.sa ?? bandsQ.data?.nr5gBands ?? NONE;

  // An unread list looks like "no bands" and would be written as such: hold Apply until it is known.
  const unread = [
    bandsQ.data && draft.lte === undefined && !bandsQ.data.lteBands ? "LTE bands" : "",
    bandsQ.data && draft.nsa === undefined && !bandsQ.data.nsaNr5gBands ? "5G NSA bands" : "",
    bandsQ.data && draft.sa === undefined && !bandsQ.data.nr5gBands ? "5G SA bands" : "",
    modeQ.data && !modeQ.data.modePref ? "network mode" : "",
  ].filter(Boolean);

  const onSwitchSim = (sl: "1" | "2") =>
    run(`sim-${sl}`, "The SIM was not switched", async () => {
      await applyCellularMode({ simSlot: Number(sl) });
      // Bands are kept per SIM too.
      void qc.invalidateQueries({ queryKey: ["cellular-bands"] });
      await qc.invalidateQueries({ queryKey: ["cellular-mode"] });
      useToastStore.getState().push(`Switched to SIM ${sl}`, "success");
    });

  const onApply = () =>
    run("bands", "The bands were not applied", async () => {
      // The handler needs all three lists; the mode goes along only when it was changed.
      const res = await applyCellularBands(
        withTrial(
          {
            lteBands: lte,
            nsaNr5gBands: nsa,
            nr5gBands: sa,
            ...(draft.mode && draft.mode !== modeQ.data?.modePref ? { modePref: draft.mode } : {}),
            ...(draft.disable && Number(draft.disable) !== modeQ.data?.nr5gDisableMode ? { nr5gDisableMode: Number(draft.disable) } : {}),
          },
          confirmSecs
        )
      );
      setDraft({});
      void qc.invalidateQueries({ queryKey: ["cellular-bands"] });
      void qc.invalidateQueries({ queryKey: ["cellular-mode"] });
      if (takeTrial(res, "Bands and mode")) onTrial?.();
    });

  const err = capsQ.error ?? bandsQ.error ?? modeQ.error;
  return (
    <>
      {err && (
        <QueryErrorBanner
          title="The band settings could not be read"
          error={err}
          onRetry={() => {
            void capsQ.refetch();
            void bandsQ.refetch();
            void modeQ.refetch();
          }}
          className="mb-3"
        />
      )}
      {unread.length > 0 && (
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-warn/50 bg-warn-soft px-3 py-2 text-xs text-warn-ink">
          <span>The modem did not answer for: {unread.join(", ")}. Applying waits until it does.</span>
          <button type="button" className="og-btn og-btn-sm" onClick={() => { void bandsQ.refetch(); void modeQ.refetch(); }}>
            Read again
          </button>
        </div>
      )}
      {bandsQ.data?.widenedForFailover && (
        <p className="mb-3 rounded-xl border border-warn/50 bg-warn-soft px-3 py-2 text-xs text-warn-ink">
          No network was found during a failover, so the gateway allowed more bands or modes than you chose. Your settings return
          once the failover is over and the link is steady.
        </p>
      )}
      <RfBandMatrixTab
        caps={capsQ.data}
        modePref={mode}
        setModePref={(v) => edit({ mode: v })}
        nrDisable={disable}
        setNrDisable={(v) => edit({ disable: v })}
        simSlot={modeQ.data?.simSlot != null ? String(modeQ.data.simSlot) : ""}
        onSwitchSim={(sl) => void onSwitchSim(sl)}
        selLte={lte}
        setSelLte={(v) => edit({ lte: v })}
        selNsa={nsa}
        setSelNsa={(v) => edit({ nsa: v })}
        selSa={sa}
        setSelSa={(v) => edit({ sa: v })}
        busy={busy ?? (bandsQ.data && modeQ.data && unread.length === 0 ? null : "loading")}
        onDiscard={Object.keys(draft).length > 0 ? () => setDraft({}) : undefined}
        onApplyAtomic={() => void onApply()}
      />
    </>
  );
}

export function RfBandStudioCard({ confirmSecs, setConfirmSecs }: { confirmSecs: number | undefined; setConfirmSecs: (secs: number | undefined) => void }) {
  return (
    <StudioCard title="Bands and network mode" subtitle="Bands and mode are applied together and undone unless you keep them">
      <div className="space-y-3">
        <TrialWindowSelect value={confirmSecs} onChange={setConfirmSecs} />
        <RfBandForm confirmSecs={confirmSecs} />
      </div>
    </StudioCard>
  );
}
