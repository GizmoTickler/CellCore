import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  confirmFirmwareAbSlot,
  flashFirmwareAb,
  getFirmwareAbStaged,
  getFirmwareAbStatus,
  getSystemOta,
  inspectFirmwareAb,
  runSystemOta,
  switchFirmwareAb,
  uploadFirmwareAbZip,
} from "@/lib/api";
import { formatBinaryBytes, NO_DATA } from "@/lib/format";
import type { FirmwareAbInspectReport, FirmwareAbScope } from "@/types/cellcore";
import { InspectorSheet, QueryErrorBanner } from "@/components/ui";
import { InlineConfirmBox, StatusPill } from "@/components/shell/OrbitalPrimitives";
import { useReconnectStore } from "@/stores/reconnect-store";
import { useToastStore } from "@/stores/toast-store";

export type FirmwareSheetTab = "ab" | "ota";
type Rec = Record<string, unknown>;
const s = (v: unknown, fb = NO_DATA): string => (typeof v === "string" && v ? v : v != null ? String(v) : fb);

export function FirmwareOtaSheet({
  open,
  initialTab,
  onClose,
}: {
  open: boolean;
  initialTab: FirmwareSheetTab;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const push = useToastStore((st) => st.push);
  const [tab, setTab] = useState<FirmwareSheetTab>(initialTab);
  const [busy, setBusy] = useState<string | null>(null);

  const [uploadPct, setUploadPct] = useState<number | null>(null);
  const [selectedPath, setSelectedPath] = useState("");
  const [scope, setScope] = useState<FirmwareAbScope>("rootfs");
  const [inspectReport, setInspectReport] = useState<FirmwareAbInspectReport | null>(null);
  const [confirmSwitch, setConfirmSwitch] = useState(false);
  const [confirmPhrase, setConfirmPhrase] = useState("");

  useEffect(() => {
    if (open) {
      setTab(initialTab);
      setConfirmSwitch(false);
      setConfirmPhrase("");
    }
  }, [open, initialTab]);

  const abQ = useQuery({ queryKey: ["firmware-ab"], queryFn: getFirmwareAbStatus, enabled: open && tab === "ab", refetchInterval: 5_000 });
  const stagedQ = useQuery({ queryKey: ["firmware-ab-staged"], queryFn: getFirmwareAbStaged, enabled: open && tab === "ab" });
  const otaQ = useQuery({ queryKey: ["system-ota"], queryFn: () => getSystemOta<Rec>(), enabled: open && tab === "ota" });

  const act = async (key: string, fn: () => Promise<unknown>, okMsg: string, invalidate: string[][]) => {
    setBusy(key);
    try {
      await fn();
      push(okMsg, "success");
      for (const k of invalidate) void qc.invalidateQueries({ queryKey: k });
    } catch (e) {
      push("Operation failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  };

  const onFileUpload = async (file: File | undefined) => {
    if (!file) return;
    setBusy("upload");
    setUploadPct(0);
    try {
      const res = await uploadFirmwareAbZip(file, (pct) => setUploadPct(pct));
      setSelectedPath(res.path);
      push("Firmware archive uploaded", "success", res.path);
      void qc.invalidateQueries({ queryKey: ["firmware-ab-staged"] });
    } catch (e) {
      push("Upload failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
      setUploadPct(null);
    }
  };

  const ab = abQ.data;
  const staged = stagedQ.data?.files ?? [];

  return (
    <InspectorSheet
      open={open}
      onClose={onClose}
      title="Firmware A/B & Signed OTA"
      subtitle="22-partition SDX75 flash banks & signed daemon OTA"
      widthClass="md:w-[560px] lg:w-[640px]"
    >
      <div className="mb-4 flex gap-1.5 rounded-xl border border-rule bg-fill/60 p-1">
        <button type="button" onClick={() => setTab("ab")} className={`og-btn og-btn-sm flex-1 ${tab === "ab" ? "og-btn-primary" : "og-btn-ghost"}`}>
          SDX75 SLOT-A / SLOT-B
        </button>
        <button type="button" onClick={() => setTab("ota")} className={`og-btn og-btn-sm flex-1 ${tab === "ota" ? "og-btn-primary" : "og-btn-ghost"}`}>
          Signed Daemon OTA
        </button>
      </div>

      {tab === "ab" && (
        <div className="space-y-4">
          <QueryErrorBanner title="A/B status unavailable" error={abQ.error ?? stagedQ.error} onRetry={() => void abQ.refetch()} />

          <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rule bg-fill/50 p-3 text-xs">
            <div>
              <div className="font-semibold text-ink">
                Active: <span className="font-mono">{ab?.activeSlot ?? NO_DATA}</span> · Inactive:{" "}
                <span className="font-mono">{ab?.inactiveSlot ?? NO_DATA}</span>
              </div>
              <div className="text-muted">
                {ab?.projectName ?? "SDX75"} · <span className="tabular">{ab?.abBaseCount ?? 22}</span> A/B partitions ·{" "}
                <span className="tabular">{ab?.tmpAvailMib ?? 0}</span> MiB /tmp free
              </div>
            </div>
            <div className="flex items-center gap-1.5">
              {ab?.trialBootActive && (
                <button
                  type="button"
                  disabled={busy != null}
                  onClick={() => void act("confirm", () => confirmFirmwareAbSlot(), "Active slot confirmed", [["firmware-ab"], ["banner-firmware-ab"]])}
                  className="og-btn og-btn-primary og-btn-sm"
                >
                  Confirm Slot
                </button>
              )}
              <button type="button" onClick={() => setConfirmSwitch(true)} className="og-btn og-btn-sm">
                Switch Slot
              </button>
            </div>
          </div>

          <div className="space-y-2 rounded-xl border border-rule p-3 text-xs">
            <div className="font-semibold text-ink">Upload &amp; Inspect Firmware ZIP</div>
            <input type="file" accept=".zip" disabled={busy != null} onChange={(e) => void onFileUpload(e.target.files?.[0])} className="og-input" />
            {uploadPct != null && <div className="tabular font-mono text-accent">Uploading… {uploadPct}%</div>}
            <div className="grid grid-cols-3 gap-1.5">
              <select value={selectedPath} onChange={(e) => setSelectedPath(e.target.value)} className="og-input col-span-2 font-mono">
                <option value="">Select staged archive…</option>
                {staged.map((f) => (
                  <option key={f.path} value={f.path}>
                    {f.name} ({formatBinaryBytes(f.sizeBytes)})
                  </option>
                ))}
              </select>
              <select value={scope} onChange={(e) => setScope(e.target.value as FirmwareAbScope)} className="og-input font-mono">
                <option value="rootfs">rootfs</option>
                <option value="baseband">baseband</option>
                <option value="full">full</option>
              </select>
            </div>
            <div className="flex justify-end gap-1.5">
              <button
                type="button"
                disabled={busy != null || !selectedPath}
                onClick={async () => {
                  setBusy("inspect");
                  try {
                    const rep = await inspectFirmwareAb({ path: selectedPath, scope });
                    setInspectReport(rep);
                    push("Archive inspected", "success", `${rep.plan.partitions.length} partitions planned`);
                  } catch (e) {
                    push("Inspect failed", "error", e instanceof Error ? e.message : String(e));
                  } finally {
                    setBusy(null);
                  }
                }}
                className="og-btn og-btn-sm"
              >
                Inspect Plan
              </button>
              <button
                type="button"
                disabled={busy != null || !selectedPath || !inspectReport}
                onClick={() =>
                  void act(
                    "flash",
                    () =>
                      flashFirmwareAb({
                        path: selectedPath,
                        scope,
                        preserveCellcore: true,
                        verifyReadback: true,
                        sha256: inspectReport?.packageSha256,
                      }),
                    "A/B flash started",
                    [["firmware-ab"]]
                  )
                }
                className="og-btn og-btn-danger og-btn-sm"
              >
                Flash Inactive Slot
              </button>
            </div>
          </div>

          {inspectReport && (
            <div className="space-y-1.5 rounded-xl border border-rule bg-fill/50 p-3 text-xs">
              <div className="font-semibold text-ink">
                Flash Plan: <span className="font-mono">{inspectReport.plan.targetSlot}</span> ({inspectReport.plan.partitions.length} partitions)
              </div>
              <div className="max-h-36 space-y-1 overflow-y-auto font-mono text-[11px]">
                {inspectReport.plan.partitions.map((p) => (
                  <div key={p.targetPartition} className="flex justify-between">
                    <span>{p.targetPartition}</span>
                    <span className="tabular text-muted">mtd{p.mtdNum} · {formatBinaryBytes(p.fileSize)}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {confirmSwitch && (
            <InlineConfirmBox
              phrase="SWITCH-SLOT"
              value={confirmPhrase}
              onChange={setConfirmPhrase}
              label={`Switch boot bank to ${ab?.inactiveSlot ?? "inactive"} and reboot?`}
              busy={busy === "switch"}
              onCancel={() => setConfirmSwitch(false)}
              onConfirm={() =>
                void act(
                  "switch",
                  async () => {
                    await switchFirmwareAb({ slot: ab?.inactiveSlot ?? undefined, reboot: true });
                    useReconnectStore.getState().begin({
                      title: `Switching to slot ${ab?.inactiveSlot ?? "inactive"}`,
                      detail: "Rebooting into the standby firmware bank (~75s to API).",
                    });
                  },
                  "Slot switch initiated",
                  [["firmware-ab"]]
                ).then(() => setConfirmSwitch(false))
              }
            />
          )}
        </div>
      )}

      {tab === "ota" && (
        <div className="space-y-4">
          <QueryErrorBanner title="OTA status error" error={otaQ.error} onRetry={() => void otaQ.refetch()} />

          <div className="space-y-3 rounded-xl border border-rule bg-fill/50 p-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <div className="font-semibold text-ink">Signed CellCore Daemon OTA</div>
                <div className="font-mono text-muted">
                  Current: {s(otaQ.data?.currentVersion)} · Latest: {s(otaQ.data?.latestVersion)}
                </div>
              </div>
              <StatusPill tone={otaQ.data?.updateAvailable ? "accent" : "good"} mono>
                {otaQ.data?.updateAvailable ? "Update Available" : "Up to Date"}
              </StatusPill>
            </div>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                disabled={busy != null}
                onClick={() => void act("ota-check", () => runSystemOta({ action: "check" }), "OTA check complete", [["system-ota"]])}
                className="og-btn og-btn-sm"
              >
                Check Signed Feed
              </button>
              <button
                type="button"
                disabled={busy != null}
                onClick={() =>
                  void act(
                    "ota-apply",
                    async () => {
                      await runSystemOta({ action: "upgrade" });
                      useReconnectStore.getState().begin({
                        title: "Applying signed OTA upgrade",
                        detail: "Installing verified CellCore release and restarting daemon.",
                      });
                    },
                    "Signed OTA upgrade started",
                    [["system-ota"]]
                  )
                }
                className="og-btn og-btn-primary og-btn-sm"
              >
                Install Signed Upgrade
              </button>
            </div>
          </div>
        </div>
      )}
    </InspectorSheet>
  );
}
