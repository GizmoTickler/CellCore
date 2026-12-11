import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Lock, Radio, ShieldAlert, Sliders, Unlock } from "lucide-react";
import { MetricTile, StatusPill } from "@/components/shell/OrbitalPrimitives";
import { InspectorSheet, QueryErrorBanner } from "@/components/ui";
import {
  applyCellLock,
  applyCellularBands,
  applyCellularMode,
  applyRadioTuning,
  clearCellLock,
  getCellLock,
  getCellularBands,
  getCellularDsp,
  getCellularMode,
  getRadioRevert,
  getRadioTuning,
} from "@/lib/api";
import { NO_DATA } from "@/lib/format";
import { withTrial } from "@/lib/radio-trial";
import { ingestRadioChange } from "@/stores/revert-store";
import { useToastStore } from "@/stores/toast-store";

export type TuningTab = "lock" | "bands" | "tuning";

export interface LockPrefill {
  rat: "nr5g" | "lte";
  pci: string;
  arfcn: string;
  band: string;
  scs: string;
}

interface CellLockResp {
  lteRaw?: string;
  nr5gRaw?: string;
  bypassed?: boolean;
}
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
interface TuningResp {
  tuning?: Record<string, unknown>;
  phy?: {
    nr5gCsi?: { mcs: number; ri: number; cqi: number; pmi: number } | null;
    qosBearers?: Array<{ cid: number; apn: string; qfi: number; fiveQi: number; priorityLabel: string }>;
    airSecurity?: { rat: string; cipherName: string; integrityName: string; nullCipherAlert: boolean } | null;
  };
}
interface DspResp {
  tmdThrottling?: boolean;
  sarState?: number;
}

const LTE_POOL = ["2", "4", "5", "12", "13", "14", "25", "30", "41", "48", "66", "71"];
const NR_POOL = ["2", "5", "12", "25", "41", "48", "66", "71", "77"];

export function RfTuningSheet({ open, onClose, activeTab, onSelectTab, prefill }: {
  open: boolean; onClose: () => void; activeTab: TuningTab; onSelectTab: (tab: TuningTab) => void; prefill: LockPrefill | null;
}) {
  const qc = useQueryClient();
  const [busy, setBusy] = useState<string | null>(null);
  const [rat, setRat] = useState<"nr5g" | "lte">("nr5g");
  const [pci, setPci] = useState("");
  const [arfcn, setArfcn] = useState("");
  const [band, setBand] = useState("41");
  const [scs, setScs] = useState("30");
  const [persist, setPersist] = useState(true);
  const [selLte, setSelLte] = useState<string[]>([]);
  const [selNsa, setSelNsa] = useState<string[]>([]);
  const [selSa, setSelSa] = useState<string[]>([]);
  const [modePref, setModePref] = useState("AUTO");
  const [nrDisable, setNrDisable] = useState("0");
  const [simSlot, setSimSlot] = useState("1");
  const [nrArfcnList, setNrArfcnList] = useState("");

  useEffect(() => {
    if (!prefill) return;
    setRat(prefill.rat);
    setPci(prefill.pci);
    setArfcn(prefill.arfcn);
    setBand(prefill.band || "41");
    setScs(prefill.scs || "30");
  }, [prefill]);

  const lockQ = useQuery({ queryKey: ["cell-lock-state"], queryFn: () => getCellLock<CellLockResp>(), enabled: open && activeTab === "lock" });
  const bandsQ = useQuery({ queryKey: ["cellular-bands"], queryFn: () => getCellularBands<BandsResp>(), enabled: open && activeTab === "bands" });
  const modeQ = useQuery({ queryKey: ["cellular-mode"], queryFn: () => getCellularMode<ModeResp>(), enabled: open && activeTab === "bands" });
  const tuningQ = useQuery({ queryKey: ["cellular-tuning"], queryFn: () => getRadioTuning<TuningResp>(), enabled: open && activeTab === "tuning" });
  const dspQ = useQuery({ queryKey: ["cellular-dsp"], queryFn: () => getCellularDsp<DspResp>(), enabled: open && activeTab === "tuning" });
  const revertQ = useQuery({ queryKey: ["cellular-revert"], queryFn: () => getRadioRevert<Record<string, unknown>>(), enabled: open && activeTab === "tuning" });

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

  useEffect(() => {
    const locks = tuningQ.data?.tuning?.nr5gEarfcnLock;
    if (Array.isArray(locks)) setNrArfcnList(locks.map(String).join(", "));
  }, [tuningQ.data]);

  async function runMut(key: string, fn: () => Promise<void>, errLabel: string) {
    setBusy(key);
    try {
      await fn();
    } catch (e) {
      useToastStore.getState().push(errLabel, "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  const toggleBand = (list: string[], setList: (v: string[]) => void, b: string) =>
    setList(list.includes(b) ? list.filter((x) => x !== b) : [...list, b]);

  const airSec = tuningQ.data?.phy?.airSecurity ?? null;
  const isNullCipher = Boolean(airSec && (airSec.nullCipherAlert || /^(NEA0|EEA0|GEA0)$/i.test(airSec.cipherName)));
  const sheetErr = lockQ.error ?? bandsQ.error ?? modeQ.error ?? tuningQ.error ?? dspQ.error ?? revertQ.error;

  return (
    <InspectorSheet
      open={open}
      onClose={onClose}
      title="RF Studio Tuning & Locks"
      subtitle="Keep-or-Revert protected radio mutations (docs/SAFETY.md)"
      widthClass="md:w-[480px] lg:w-[540px]"
    >
      <div className="space-y-4">
        <div className="grid grid-cols-3 gap-1 rounded-xl border border-rule bg-raised p-1">
          {(
            [
              ["lock", "Cell Lock", Lock],
              ["bands", "Bands & Mode", Radio],
              ["tuning", "PHY & Cipher", Sliders],
            ] as const
          ).map(([id, label, Icon]) => (
            <button
              key={id}
              type="button"
              onClick={() => onSelectTab(id)}
              className={
                activeTab === id
                  ? "inline-flex items-center justify-center gap-1.5 rounded-lg bg-accent px-2 py-1.5 text-xs font-semibold text-on-accent"
                  : "inline-flex items-center justify-center gap-1.5 rounded-lg px-2 py-1.5 text-xs font-medium text-ink-2 hover:bg-fill"
              }
            >
              <Icon className="h-3.5 w-3.5" aria-hidden />
              {label}
            </button>
          ))}
        </div>

        {sheetErr && (
          <QueryErrorBanner title="RF query error" error={sheetErr} onRetry={() => { void lockQ.refetch(); void bandsQ.refetch(); void modeQ.refetch(); void tuningQ.refetch(); }} />
        )}

        {activeTab === "lock" && (
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-ink">Target RAT</span>
              <div className="inline-flex rounded-lg border border-rule bg-raised p-0.5">
                {(["nr5g", "lte"] as const).map((r) => (
                  <button
                    key={r}
                    type="button"
                    onClick={() => setRat(r)}
                    className={rat === r ? "rounded-md bg-accent px-2.5 py-1 text-xs font-semibold text-on-accent" : "rounded-md px-2.5 py-1 text-xs text-muted hover:text-ink"}
                  >
                    {r.toUpperCase()}
                  </button>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-2 gap-2.5">
              <label className="space-y-1 text-xs">
                <span className="text-muted">PCI</span>
                <input value={pci} onChange={(e) => setPci(e.target.value)} className="og-input font-mono" placeholder="e.g. 214" />
              </label>
              <label className="space-y-1 text-xs">
                <span className="text-muted">{rat === "nr5g" ? "NR-ARFCN" : "EARFCN"}</span>
                <input value={arfcn} onChange={(e) => setArfcn(e.target.value)} className="og-input font-mono" placeholder="e.g. 520110" />
              </label>
              {rat === "nr5g" && (
                <>
                  <label className="space-y-1 text-xs">
                    <span className="text-muted">NR Band</span>
                    <input value={band} onChange={(e) => setBand(e.target.value)} className="og-input font-mono" placeholder="41" />
                  </label>
                  <label className="space-y-1 text-xs">
                    <span className="text-muted">SCS (kHz)</span>
                    <select value={scs} onChange={(e) => setScs(e.target.value)} className="og-input font-mono">
                      <option value="15">15 kHz</option>
                      <option value="30">30 kHz</option>
                      <option value="60">60 kHz</option>
                    </select>
                  </label>
                </>
              )}
            </div>

            <label className="flex items-center gap-2 text-xs text-ink-2">
              <input type="checkbox" checked={persist} onChange={(e) => setPersist(e.target.checked)} />
              Persist across reboot (save_ctrl=1)
            </label>

            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                disabled={busy !== null}
                onClick={() => {
                  if (!pci.trim() || !arfcn.trim()) {
                    useToastStore.getState().push("PCI and ARFCN are required", "error");
                    return;
                  }
                  void runMut(
                    "lock",
                    async () => {
                      const payload =
                        rat === "nr5g"
                          ? { rat: "nr5g", pci: Number(pci), arfcn: Number(arfcn), band: Number(band), scs: Number(scs), persist }
                          : { rat: "lte", pci: Number(pci), arfcn: Number(arfcn), persist };
                      ingestRadioChange(await applyCellLock(withTrial(payload)));
                      void qc.invalidateQueries({ queryKey: ["cell-lock-state"] });
                      useToastStore.getState().push(`${rat.toUpperCase()} lock trial started`, "success", `PCI ${pci} · ARFCN ${arfcn}`);
                    },
                    "Cell lock failed"
                  );
                }}
                className="og-btn og-btn-primary flex-1"
              >
                <Lock className="h-3.5 w-3.5" aria-hidden />
                {busy === "lock" ? "Locking…" : "Start Lock Trial"}
              </button>
              <button
                type="button"
                disabled={busy !== null}
                onClick={() =>
                  void runMut(
                    "unlock",
                    async () => {
                      ingestRadioChange(await clearCellLock(withTrial({ rat: "all" })));
                      void qc.invalidateQueries({ queryKey: ["cell-lock-state"] });
                      useToastStore.getState().push("Cell locks cleared", "success");
                    },
                    "Unlock failed"
                  )
                }
                className="og-btn og-btn-danger"
              >
                <Unlock className="h-3.5 w-3.5" aria-hidden />
                Clear Locks
              </button>
            </div>

            <div className="space-y-1.5 border-t border-rule pt-3">
              <div className="text-xs font-semibold text-ink">NR-ARFCN Frequency-Only Lock (Multi-PCI Handover Safe)</div>
              <div className="flex gap-1.5">
                <input
                  value={nrArfcnList}
                  onChange={(e) => setNrArfcnList(e.target.value)}
                  placeholder="e.g. 520110, 636576 (empty clears)"
                  className="og-input font-mono text-xs"
                />
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runMut(
                      "arfcn-lock",
                      async () => {
                        const list = nrArfcnList.split(",").map((x) => x.trim()).filter(Boolean);
                        ingestRadioChange(await applyRadioTuning(withTrial({ nr5gEarfcnLock: list })));
                        void qc.invalidateQueries({ queryKey: ["cellular-tuning"] });
                        useToastStore.getState().push(list.length ? "NR-ARFCN frequency lock trial started" : "NR-ARFCN frequency lock cleared", "success");
                      },
                      "NR-ARFCN lock failed"
                    )
                  }
                  className="og-btn og-btn-sm shrink-0"
                >
                  Apply Freq
                </button>
              </div>
            </div>

            <div className="rounded-xl border border-rule bg-raised/60 p-3 font-mono text-[11px] text-ink-2">
              <div>NR5G: {lockQ.data?.nr5gRaw || "Unlocked"}</div>
              <div className="mt-1">LTE: {lockQ.data?.lteRaw || "Unlocked"}</div>
              {lockQ.data?.bypassed && <div className="mt-1 text-warn-ink">Bypassed by LinkWatch safety guard</div>}
            </div>
          </div>
        )}

        {activeTab === "bands" && (
          <div className="space-y-3">
            <div className="grid grid-cols-3 gap-2">
              <label className="space-y-1 text-xs">
                <span className="text-muted">Network Mode</span>
                <select value={modePref} onChange={(e) => setModePref(e.target.value)} className="og-input">
                  <option value="AUTO">AUTO</option>
                  <option value="LTE:NR5G">LTE + 5G</option>
                  <option value="NR5G">5G Only</option>
                  <option value="LTE">LTE Only</option>
                </select>
              </label>
              <label className="space-y-1 text-xs">
                <span className="text-muted">5G Mode</span>
                <select value={nrDisable} onChange={(e) => setNrDisable(e.target.value)} className="og-input">
                  <option value="0">SA + NSA</option>
                  <option value="1">NSA Only</option>
                  <option value="2">SA Only</option>
                </select>
              </label>
              <label className="space-y-1 text-xs">
                <span className="text-muted">Active SIM</span>
                <div className="flex gap-1">
                  {(["1", "2"] as const).map((sl) => (
                    <button
                      key={sl}
                      type="button"
                      disabled={busy !== null}
                      onClick={() =>
                        void runMut(
                          `sim-${sl}`,
                          async () => {
                            await applyCellularMode({ simSlot: Number(sl) });
                            setSimSlot(sl);
                            void qc.invalidateQueries({ queryKey: ["cellular-mode"] });
                            useToastStore.getState().push(`Switched to SIM ${sl}`, "success");
                          },
                          "SIM switch failed"
                        )
                      }
                      className={`og-btn og-btn-sm flex-1 font-mono ${simSlot === sl ? "og-btn-primary" : ""}`}
                    >
                      #{sl}
                    </button>
                  ))}
                </div>
              </label>
            </div>

            {(
              [
                ["NR5G-SA", "n", NR_POOL, selSa, setSelSa],
                ["NR5G-NSA", "n", NR_POOL, selNsa, setSelNsa],
                ["LTE", "B", LTE_POOL, selLte, setSelLte],
              ] as const
            ).map(([label, pfx, pool, sel, setSel]) => (
              <div key={label} className="space-y-1.5">
                <div className="text-xs font-semibold text-ink">{label}</div>
                <div className="flex flex-wrap gap-1.5">
                  {pool.map((b) => (
                    <button
                      key={b}
                      type="button"
                      onClick={() => toggleBand(sel, setSel, b)}
                      className={
                        sel.includes(b)
                          ? "rounded-lg border border-accent bg-accent-soft px-2 py-1 font-mono text-xs font-semibold text-accent-ink"
                          : "rounded-lg border border-rule bg-raised px-2 py-1 font-mono text-xs text-muted hover:text-ink"
                      }
                    >
                      {pfx}{b}
                    </button>
                  ))}
                </div>
              </div>
            ))}

            <button
              type="button"
              disabled={busy !== null}
              onClick={() =>
                void runMut(
                  "bands",
                  async () => {
                    ingestRadioChange(await applyCellularMode(withTrial({ modePref, nr5gDisableMode: Number(nrDisable) })));
                    ingestRadioChange(
                      await applyCellularBands(
                        withTrial({ lteBands: selLte, nsaNr5gBands: selNsa, nr5gBands: selSa, modePref, nr5gDisableMode: Number(nrDisable) })
                      )
                    );
                    void qc.invalidateQueries({ queryKey: ["cellular-bands"] });
                    void qc.invalidateQueries({ queryKey: ["cellular-mode"] });
                    useToastStore.getState().push("Band matrix & mode trial started", "success");
                  },
                  "Band apply failed"
                )
              }
              className="og-btn og-btn-primary w-full"
            >
              {busy === "bands" ? "Applying Trial…" : "Apply Band Matrix & Mode Trial"}
            </button>
          </div>
        )}

        {activeTab === "tuning" && (
          <div className="space-y-3">
            {isNullCipher && (
              <div role="alert" className="flex items-start gap-2.5 rounded-xl border border-bad bg-bad-soft p-3 text-xs text-bad-ink">
                <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />
                <div>
                  <div className="font-semibold text-ink">Rogue-Cell Alert: Null Air-Cipher ({airSec?.cipherName})</div>
                  <p className="mt-0.5">Air interface encryption is disabled (NEA0/EEA0). Inspect serving PCI/ARFCN immediately.</p>
                </div>
              </div>
            )}

            <div className="grid grid-cols-2 gap-2">
              <MetricTile label="Air Cipher" value={airSec?.cipherName ?? NO_DATA} hint={airSec?.integrityName ? `Integrity: ${airSec.integrityName}` : undefined} tone={isNullCipher ? "bad" : "good"} mono />
              <MetricTile
                label="NR5G CSI"
                value={tuningQ.data?.phy?.nr5gCsi ? `CQI ${tuningQ.data.phy.nr5gCsi.cqi} · RI ${tuningQ.data.phy.nr5gCsi.ri}` : NO_DATA}
                hint={tuningQ.data?.phy?.nr5gCsi ? `MCS ${tuningQ.data.phy.nr5gCsi.mcs} · PMI ${tuningQ.data.phy.nr5gCsi.pmi}` : undefined}
              />
              <MetricTile label="DSP Thermal / SAR" value={dspQ.data?.tmdThrottling ? "Throttled" : "Nominal"} hint={dspQ.data?.sarState != null ? `SAR State ${dspQ.data.sarState}` : undefined} tone={dspQ.data?.tmdThrottling ? "warn" : "good"} />
              <MetricTile label="5QI Bearers" value={tuningQ.data?.phy?.qosBearers?.length ?? 0} hint={tuningQ.data?.phy?.qosBearers?.[0] ? `5QI ${tuningQ.data.phy.qosBearers[0].fiveQi}` : "Default QCI"} />
            </div>

            <div className="space-y-1.5 rounded-xl border border-rule bg-raised/60 p-3">
              <div className="text-xs font-semibold text-ink">Radio Feature Toggles</div>
              {(
                [
                  ["nrCaEnabled", "NR5G Carrier Aggregation"],
                  ["lteCaEnabled", "LTE Carrier Aggregation"],
                  ["nr4mimoEnabled", "NR5G 4×4 MIMO"],
                  ["nrUl256qamFr1", "NR5G UL 256QAM (FR1)"],
                  ["nrCdrxEnabled", "NR5G C-DRX Power Save"],
                  ["rrcInactiveEnabled", "RRC Inactive State"],
                ] as const
              ).map(([k, label]) => {
                const val = Boolean(tuningQ.data?.tuning?.[k]);
                return (
                  <div key={k} className="flex items-center justify-between gap-2 py-1 text-xs">
                    <span className="text-ink-2">{label}</span>
                    <button
                      type="button"
                      disabled={busy !== null}
                      onClick={() =>
                        void runMut(
                          k,
                          async () => {
                            ingestRadioChange(await applyRadioTuning(withTrial({ [k]: !val })));
                            void qc.invalidateQueries({ queryKey: ["cellular-tuning"] });
                            useToastStore.getState().push(`Updated ${label}`, "success");
                          },
                          "Tuning update failed"
                        )
                      }
                      className="og-btn og-btn-sm"
                    >
                      <StatusPill tone={val ? "good" : "neutral"}>{val ? "ON" : "OFF"}</StatusPill>
                    </button>
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </div>
    </InspectorSheet>
  );
}
