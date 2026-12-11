import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  checkAdminSoftwareUpdates,
  confirmFirmwareAbSlot,
  flashFirmwareAb,
  getAdminSoftware,
  getAdminSoftwareAvailable,
  getAdminSoftwareFeeds,
  getAdminSoftwareInfo,
  getFirmwareAbStaged,
  getFirmwareAbStatus,
  getSelfUpgradeStatus,
  getSystemOta,
  inspectFirmwareAb,
  installAdminPackage,
  removeAdminPackage,
  runSelfUpgrade,
  runSystemOta,
  saveAdminSoftwareFeeds,
  switchFirmwareAb,
  updateAdminSoftwareLists,
  uploadFirmwareAbZip,
} from "@/lib/api";
import { formatBinaryBytes, NO_DATA } from "@/lib/format";
import type { FirmwareAbInspectReport, FirmwareAbScope } from "@/types/cellcore";
import { InspectorSheet, QueryErrorBanner } from "@/components/ui";
import { InlineConfirmBox, StatusPill } from "@/components/shell/OrbitalPrimitives";
import { useToastStore } from "@/stores/toast-store";

export type FirmwareSheetTab = "ab" | "ota";
type Rec = Record<string, unknown>;
const arr = (v: unknown): Rec[] => (Array.isArray(v) ? (v as Rec[]) : []);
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

  // A/B state
  const [uploadPct, setUploadPct] = useState<number | null>(null);
  const [selectedPath, setSelectedPath] = useState("");
  const [scope, setScope] = useState<FirmwareAbScope>("rootfs");
  const [inspectReport, setInspectReport] = useState<FirmwareAbInspectReport | null>(null);
  const [confirmKind, setConfirmKind] = useState<"flash" | "switch" | null>(null);
  const [confirmPhrase, setConfirmPhrase] = useState("");

  // OTA / Packages state
  const [pkgQuery, setPkgQuery] = useState("");
  const [pkgInfo, setPkgInfo] = useState<Rec | null>(null);
  const [feedsText, setFeedsText] = useState("");
  const [updatesList, setUpdatesList] = useState<Rec[]>([]);

  useEffect(() => {
    if (open) {
      setTab(initialTab);
      setConfirmKind(null);
      setConfirmPhrase("");
    }
  }, [open, initialTab]);

  const abQ = useQuery({ queryKey: ["firmware-ab"], queryFn: () => getFirmwareAbStatus(), enabled: open && tab === "ab", refetchInterval: 5_000 });
  const stagedQ = useQuery({ queryKey: ["firmware-ab-staged"], queryFn: () => getFirmwareAbStaged(), enabled: open && tab === "ab" });
  const otaQ = useQuery({ queryKey: ["system-ota"], queryFn: () => getSystemOta<Rec>(), enabled: open && tab === "ota" });
  const selfQ = useQuery({ queryKey: ["self-upgrade"], queryFn: () => getSelfUpgradeStatus<Rec>(), enabled: open && tab === "ota" });
  const swQ = useQuery({ queryKey: ["admin-sw"], queryFn: () => getAdminSoftware<Rec>(), enabled: open && tab === "ota" });
  const availQ = useQuery({
    queryKey: ["admin-sw-avail", pkgQuery],
    queryFn: () => getAdminSoftwareAvailable<Rec>(pkgQuery.trim() ? `?q=${encodeURIComponent(pkgQuery.trim())}` : ""),
    enabled: open && tab === "ota" && pkgQuery.trim().length >= 2,
  });
  const feedsQ = useQuery({ queryKey: ["admin-sw-feeds"], queryFn: () => getAdminSoftwareFeeds<Rec>(), enabled: open && tab === "ota" });

  useEffect(() => {
    if (feedsQ.data && typeof feedsQ.data.content === "string") setFeedsText(feedsQ.data.content);
  }, [feedsQ.data]);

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
      subtitle="22-partition SDX75 flash banks & usign-verified opkg management"
      widthClass="md:w-[560px] lg:w-[640px]"
    >
      <div className="mb-4 flex gap-1.5 rounded-xl border border-rule bg-fill/60 p-1">
        <button type="button" onClick={() => setTab("ab")} className={`og-btn og-btn-sm flex-1 ${tab === "ab" ? "og-btn-primary" : "og-btn-ghost"}`}>
          SDX75 SLOT-A / SLOT-B
        </button>
        <button type="button" onClick={() => setTab("ota")} className={`og-btn og-btn-sm flex-1 ${tab === "ota" ? "og-btn-primary" : "og-btn-ghost"}`}>
          Signed OTA &amp; opkg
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
                  onClick={() => void act("confirm", () => confirmFirmwareAbSlot(), "Active slot confirmed", [["firmware-ab"]])}
                  className="og-btn og-btn-primary og-btn-sm"
                >
                  Confirm Slot
                </button>
              )}
              <button type="button" onClick={() => setConfirmKind("switch")} className="og-btn og-btn-sm">
                Switch Slot
              </button>
            </div>
          </div>

          <div className="space-y-2 rounded-xl border border-rule p-3 text-xs">
            <div className="font-semibold text-ink">Upload &amp; Inspect Firmware ZIP</div>
            <input
              type="file"
              accept=".zip"
              disabled={busy != null}
              onChange={(e) => void onFileUpload(e.target.files?.[0])}
              className="og-input"
            />
            {uploadPct != null && (
              <div className="tabular font-mono text-accent">Uploading… {uploadPct}%</div>
            )}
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
                disabled={busy != null || !selectedPath}
                onClick={() => setConfirmKind("flash")}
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

          {confirmKind === "flash" && (
            <InlineConfirmBox
              phrase="FLASH-INACTIVE"
              value={confirmPhrase}
              onChange={setConfirmPhrase}
              label={`Flash ${selectedPath} (${scope}) to inactive slot?`}
              busy={busy === "flash"}
              onCancel={() => setConfirmKind(null)}
              onConfirm={() =>
                void act(
                  "flash",
                  () => flashFirmwareAb({ path: selectedPath, scope, preserveCellcore: true, verifyReadback: true }),
                  "A/B flash started",
                  [["firmware-ab"]]
                ).then(() => setConfirmKind(null))
              }
            />
          )}

          {confirmKind === "switch" && (
            <InlineConfirmBox
              phrase="SWITCH-SLOT"
              value={confirmPhrase}
              onChange={setConfirmPhrase}
              label={`Switch boot bank to ${ab?.inactiveSlot ?? "inactive"} and reboot?`}
              busy={busy === "switch"}
              onCancel={() => setConfirmKind(null)}
              onConfirm={() =>
                void act(
                  "switch",
                  () => switchFirmwareAb({ slot: ab?.inactiveSlot ?? undefined, reboot: true }),
                  "Slot switch initiated",
                  [["firmware-ab"]]
                ).then(() => setConfirmKind(null))
              }
            />
          )}
        </div>
      )}

      {tab === "ota" && (
        <div className="space-y-4">
          <QueryErrorBanner title="OTA/Software error" error={otaQ.error ?? swQ.error} onRetry={() => void otaQ.refetch()} />

          <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rule bg-fill/50 p-3 text-xs">
            <div>
              <div className="font-semibold text-ink">Signed usign Self-Upgrade &amp; OTA</div>
              <div className="font-mono text-muted">
                Current: {s(selfQ.data?.currentVersion ?? otaQ.data?.currentVersion)} · Latest:{" "}
                {s(selfQ.data?.availableVersion ?? otaQ.data?.latestVersion)}
              </div>
            </div>
            <div className="flex flex-wrap gap-1.5">
              <button
                type="button"
                disabled={busy != null}
                onClick={() => void act("ota", () => runSystemOta({ action: "check" }), "OTA check complete", [["system-ota"]])}
                className="og-btn og-btn-sm"
              >
                Check OTA
              </button>
              <button
                type="button"
                disabled={busy != null}
                onClick={() => void act("self", () => runSelfUpgrade({}), "Self-upgrade started", [["self-upgrade"], ["admin-sw"]])}
                className="og-btn og-btn-primary og-btn-sm"
              >
                Run Self-Upgrade
              </button>
            </div>
          </div>

          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-semibold text-ink">opkg Packages ({arr(swQ.data?.installed).length} installed)</span>
              <div className="flex gap-1.5">
                <button
                  type="button"
                  disabled={busy != null}
                  onClick={() => void act("opkg-upd", () => updateAdminSoftwareLists(), "Package lists updated", [["admin-sw"]])}
                  className="og-btn og-btn-sm"
                >
                  opkg update
                </button>
                <button
                  type="button"
                  disabled={busy != null}
                  onClick={async () => {
                    setBusy("chk-upd");
                    try {
                      const r = await checkAdminSoftwareUpdates<Rec>();
                      setUpdatesList(arr(r.updates ?? r.upgradable));
                      push("Update check complete", "success");
                    } catch (e) {
                      push("Check failed", "error", e instanceof Error ? e.message : String(e));
                    } finally {
                      setBusy(null);
                    }
                  }}
                  className="og-btn og-btn-sm"
                >
                  Check Updates
                </button>
              </div>
            </div>

            {updatesList.length > 0 && (
              <div className="rounded-xl border border-accent/40 bg-accent-soft p-2 text-xs">
                <span className="tabular font-semibold">{updatesList.length}</span> upgradable packages found.
              </div>
            )}

            <input
              value={pkgQuery}
              onChange={(e) => setPkgQuery(e.target.value)}
              placeholder="Search available packages (2+ chars)…"
              className="og-input font-mono"
            />
            {arr(availQ.data?.packages).slice(0, 8).map((p) => {
              const name = s(p.name);
              return (
                <div key={name} className="flex items-center justify-between rounded-lg border border-rule px-2.5 py-1.5 text-xs">
                  <button
                    type="button"
                    onClick={async () => {
                      try {
                        setPkgInfo(await getAdminSoftwareInfo<Rec>(name));
                      } catch (e) {
                        push("Package info failed", "error", e instanceof Error ? e.message : String(e));
                      }
                    }}
                    className="truncate text-left font-mono text-ink underline decoration-dotted"
                  >
                    {name} <span className="text-muted">{s(p.version)}</span>
                  </button>
                  <button
                    type="button"
                    disabled={busy != null}
                    onClick={() => void act(`inst-${name}`, () => installAdminPackage({ package: name }), `Installing ${name}`, [["admin-sw"]])}
                    className="og-btn og-btn-sm"
                  >
                    Install
                  </button>
                </div>
              );
            })}

            {pkgInfo && (
              <div className="rounded-lg border border-rule bg-fill/50 p-2 font-mono text-[11px] text-ink-2">
                {s(pkgInfo.name)} {s(pkgInfo.version)} — {s(pkgInfo.description, "No description")}
              </div>
            )}

            <div className="max-h-36 space-y-1 overflow-y-auto">
              {arr(swQ.data?.installed).slice(0, 15).map((p) => {
                const name = s(p.name);
                return (
                  <div key={name} className="flex items-center justify-between rounded-lg border border-rule px-2.5 py-1 text-xs">
                    <span className="truncate font-mono text-ink">
                      {name} <StatusPill tone="neutral" mono>{s(p.version)}</StatusPill>
                    </span>
                    <button
                      type="button"
                      disabled={busy != null}
                      onClick={() => void act(`rm-${name}`, () => removeAdminPackage({ package: name }), `Removed ${name}`, [["admin-sw"]])}
                      className="og-btn og-btn-ghost og-btn-sm text-bad-ink"
                    >
                      Remove
                    </button>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="space-y-1.5 border-t border-rule pt-3">
            <div className="text-xs font-semibold text-ink">Custom opkg Feeds</div>
            <textarea value={feedsText} onChange={(e) => setFeedsText(e.target.value)} rows={3} className="og-input font-mono text-xs" />
            <div className="flex justify-end">
              <button
                type="button"
                disabled={busy != null}
                onClick={() => void act("feeds", () => saveAdminSoftwareFeeds({ content: feedsText }), "Feeds saved", [["admin-sw-feeds"]])}
                className="og-btn og-btn-sm"
              >
                Save Feeds
              </button>
            </div>
          </div>
        </div>
      )}
    </InspectorSheet>
  );
}
