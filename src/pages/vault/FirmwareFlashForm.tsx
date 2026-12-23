import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { deleteFirmwareAbStaged, flashFirmwareAb, getFirmwareAbStaged, inspectFirmwareAb, uploadFirmwareAbZip } from "@/lib/api";
import { formatBinaryBytes, formatDateTime } from "@/lib/format";
import type { FirmwareAbInspectReport, FirmwareAbScope, FirmwareAbStatus } from "@/types/cellcore";
import { Callout, QueryErrorBanner } from "@/components/ui";
import { ArmButton } from "@/pages/rf/radio-ui";
import { useToastStore } from "@/stores/toast-store";
import { slotName } from "./firmware-words";
import { Check, Disclosure, INLINE, Info, SelectField, ServerConfirm, errText, useAction } from "./form";

const SCOPES = [
  ["rootfs", "System (kernel and root file system)"],
  ["baseband", "Modem radio firmware"],
  ["full", "Everything, including the bootloader"],
] as const;

const DEFAULTS = { activateSlot: false, reboot: false, preserveCellcore: true, verifyReadback: true, allowProjectMismatch: false, allowNoManifest: false };

export function FirmwareFlashForm({ ab, jobRunning, onStarted }: { ab: FirmwareAbStatus; jobRunning: boolean; onStarted: (slot: string, reboot: boolean) => void }) {
  const qc = useQueryClient();
  const push = useToastStore((s) => s.push);
  const stagedQ = useQuery({ queryKey: ["firmware-ab-staged"], queryFn: getFirmwareAbStaged });
  const action = useAction();
  const { act, busy } = action;
  const [uploadPct, setUploadPct] = useState<number | null>(null);
  const [path, setPath] = useState("");
  const [scope, setScope] = useState<FirmwareAbScope>("rootfs");
  const [o, setO] = useState(DEFAULTS);
  const [report, setReport] = useState<FirmwareAbInspectReport | null>(null);

  const blocked = busy != null || uploadPct != null || jobRunning;
  const slot = slotName(ab.inactiveSlot);
  /** Any change makes a pending confirmation, and for some options the inspection, out of date. */
  const change = (fn: () => void, reinspect = false) => {
    fn();
    action.cancelAsk();
    if (reinspect) setReport(null);
  };
  const flag = (k: keyof typeof DEFAULTS, reinspect = false) => (v: boolean) => change(() => setO((p) => ({ ...p, [k]: v })), reinspect);

  const risks = [
    scope === "full" && "It also writes the bootloader. If that fails, the device may not start and needs USB recovery.",
    o.allowProjectMismatch && "Firmware for another device model is accepted. It may not start or may break the radio.",
    o.allowNoManifest && "Images without a checksum are accepted, so a damaged package is not noticed.",
    !o.verifyReadback && "Written data is not read back, so a bad write is not noticed.",
    !o.preserveCellcore && scope !== "baseband" && "CellCore is not copied to the new slot. After a switch this console, SSH settings and failover integration are missing there.",
  ].filter((r): r is string => Boolean(r));

  const upload = async (file: File | undefined) => {
    if (!file) return;
    setUploadPct(0);
    try {
      const res = await uploadFirmwareAbZip(file, setUploadPct);
      change(() => setPath(res.path), true);
      push("Package uploaded", "success", res.path);
      void qc.invalidateQueries({ queryKey: ["firmware-ab-staged"] });
    } catch (e) {
      push("Upload failed", "error", errText(e));
    } finally {
      setUploadPct(null);
    }
  };

  const overrides = { ...(o.allowProjectMismatch ? { allowProjectMismatch: true } : {}), ...(o.allowNoManifest ? { allowNoManifest: true } : {}) };
  const flash = (dryRun: boolean) =>
    void act(
      dryRun ? "dry" : "flash",
      async (confirm) => {
        await flashFirmwareAb(
          {
            path,
            scope,
            dryRun,
            preserveCellcore: o.preserveCellcore,
            verifyReadback: o.verifyReadback,
            activateSlot: !dryRun && o.activateSlot,
            reboot: !dryRun && o.activateSlot && o.reboot,
            ...overrides,
            ...(report?.packageSha256 ? { sha256: report.packageSha256 } : {}),
            ...(confirm ? { confirm } : {}),
          },
          INLINE
        );
        onStarted(slot, !dryRun && o.activateSlot && o.reboot);
      },
      { ok: dryRun ? "Dry run started" : `Flashing slot ${slot}`, fail: dryRun ? "Dry run did not start" : "The flash did not start", keys: [["firmware-ab"]] }
    );

  const files = stagedQ.data?.files ?? [];
  const plan = report?.plan;
  return (
    <div className="space-y-3 rounded-xl border border-rule p-3">
      <div className="font-semibold text-ink">Flash the standby slot ({slot})</div>
      <QueryErrorBanner title="Uploaded packages unavailable" error={stagedQ.error} onRetry={() => void stagedQ.refetch()} />
      <label className="block space-y-1">
        <span className="text-muted">Upload a firmware ZIP</span>
        <input type="file" accept=".zip" disabled={blocked} onChange={(e) => void upload(e.target.files?.[0])} className="og-input" />
      </label>
      {uploadPct != null && <div role="status" className="tabular text-accent-ink">Uploading, {uploadPct}%</div>}
      <SelectField
        label="Package on the gateway"
        value={path}
        onChange={(v) => change(() => setPath(v), true)}
        options={[["", files.length ? "Choose a package" : "No packages found"], ...files.map((f) => [f.path, `${f.name} (${formatBinaryBytes(f.sizeBytes)}, ${formatDateTime(f.mtimeSecs)})`] as const)]}
      />
      {path.startsWith("/usrdata/cache/") && (
        <div className="flex flex-wrap items-center justify-between gap-2 text-muted">
          <span>Packages stay on the gateway until you delete them.</span>
          <ArmButton
            label="Delete package"
            confirmLabel="Delete it"
            disabled={blocked}
            onConfirm={() =>
              void act("delete", async () => {
                await deleteFirmwareAbStaged(path.slice("/usrdata/cache/".length));
                change(() => setPath(""), true);
              }, { ok: "Package deleted", fail: "The package was not deleted", keys: [["firmware-ab-staged"]] })
            }
          />
        </div>
      )}
      <SelectField label="What to write" value={scope} onChange={(v) => change(() => setScope(v as FirmwareAbScope), true)} options={SCOPES} />

      <Disclosure title="Advanced options" note={risks.length ? `${risks.length} risk${risks.length === 1 ? "" : "s"}` : undefined}>
        <Check label="Make the slot active when done" checked={o.activateSlot} onChange={(v) => change(() => setO((p) => ({ ...p, activateSlot: v, reboot: v && p.reboot })))} />
        <Check label="Then restart into it" hint="Needs the option above." disabled={!o.activateSlot} checked={o.reboot} onChange={flag("reboot")} />
        <div className="border-t border-rule pt-3 font-semibold text-ink">Safety checks</div>
        <Check label="Copy CellCore to the new slot" checked={o.preserveCellcore} onChange={flag("preserveCellcore")} />
        <Check label="Read back and verify what was written" checked={o.verifyReadback} onChange={flag("verifyReadback")} />
        <Check label="Allow firmware for another model" warn hint="Skips the project name check. Inspect the package again after changing this." checked={o.allowProjectMismatch} onChange={flag("allowProjectMismatch", true)} />
        <Check label="Allow images without a checksum" warn hint="Skips the md5.txt check. Inspect the package again after changing this." checked={o.allowNoManifest} onChange={flag("allowNoManifest", true)} />
      </Disclosure>

      {risks.length > 0 && (
        <Callout tone="bad" title="This flash is riskier than usual">
          <ul className="list-disc space-y-0.5 pl-4">{risks.map((r) => <li key={r}>{r}</li>)}</ul>
        </Callout>
      )}

      {report && plan && (
        <div className="space-y-2 rounded-xl border border-rule bg-fill/50 p-3">
          <div className="font-semibold text-ink">Package contents</div>
          <Info
            rows={[
              ["Writes to slot", slotName(plan.targetSlot)],
              ["Partitions", plan.partitions.length],
              ["Package project", plan.projectName],
              ["Device project", plan.deviceProjectName],
              ["Device revision", plan.deviceProjectRev],
              ["Checksums", report.md5Entries],
              ["Free in /tmp", report.tmpAvailMib == null ? null : `${report.tmpAvailMib} MiB`],
              ["Enough space", report.tmpSpaceOk ? "Yes" : "No"],
            ]}
          />
          {plan.warnings.map((w) => <Callout key={w} tone="warn" title={w} />)}
          <ul tabIndex={0} aria-label="Partitions to write" className="max-h-36 space-y-1 overflow-y-auto font-mono text-[11px]">
            {plan.partitions.map((p) => (
              <li key={p.targetPartition} className="flex justify-between gap-2">
                <span>{p.targetPartition}</span>
                <span className="tabular text-muted">mtd{p.mtdNum} · {formatBinaryBytes(p.fileSize)}</span>
              </li>
            ))}
          </ul>
          {report.packageSha256 && <div className="break-all font-mono text-[10px] text-muted">SHA-256 {report.packageSha256}</div>}
        </div>
      )}

      <div className="flex flex-wrap justify-end gap-2">
        <button
          type="button"
          disabled={blocked || !path}
          onClick={() => void act("inspect", async () => setReport(await inspectFirmwareAb({ path, scope, ...overrides })), { fail: "The package cannot be used" })}
          className="og-btn og-btn-sm"
        >
          {busy === "inspect" ? "Inspecting…" : "Inspect"}
        </button>
        <button type="button" disabled={blocked || !path} onClick={() => flash(true)} className="og-btn og-btn-sm">Dry run</button>
        <button type="button" disabled={blocked || !path || !report} onClick={() => flash(false)} className="og-btn og-btn-danger og-btn-sm">Flash slot {slot}</button>
      </div>
      {!report && path && <p className="text-right text-[11px] text-muted">Inspect the package before flashing it.</p>}
      <ServerConfirm action={action} forKey="flash" confirmLabel={`Flash slot ${slot}`} />
    </div>
  );
}
