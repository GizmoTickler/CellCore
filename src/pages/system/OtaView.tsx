import { useEffect, useRef, useState } from "react";
import { ArrowRight, Download, FileSearch, Loader2, Play, RefreshCw, RotateCcw, Upload, X } from "lucide-react";
import { cn } from "../../lib/utils";
import {
  Badge,
  Button,
  Callout,
  Card,
  CardHeader,
  Cols,
  DataTable,
  Field,
  Input,
  KV,
  KVGrid,
  Meter,
  Select,
  Skeleton,
  StateWord,
  Switch,
  Tag,
  type Column,
} from "../../components/ui";
import { FailoverWarning } from "../../components/obs";
import type { FirmwareAbPlannedPartition, FirmwareAbScope, FirmwareAbSlot, StagedFirmwareFile } from "../../types/cellcore";
import { ConfirmDialog, Mono, Pre } from "../admin/shared";
import { Step, Steps, relativeTime } from "./parts";
import { OTA_DOWNGRADE_PHRASE, OTA_UPGRADE_PHRASE, flashPhrase, type SystemController } from "./useSystemController";

/** Split "4.0.0-1" into [4,0,0] + release "1" (display only; ordering is decided by the daemon). */
function splitVersion(v: string): { nums: string[]; rel: string | null } {
  const [main, rel] = v.split("-", 2);
  return { nums: main.split("."), rel: rel ?? null };
}

function changeKind(from: string, to: string): string {
  const a = splitVersion(from);
  const b = splitVersion(to);
  const names = ["Major", "Minor", "Patch"];
  for (let i = 0; i < Math.max(a.nums.length, b.nums.length); i++) {
    if (a.nums[i] !== b.nums[i]) return `${names[i] ?? "Build"} update`;
  }
  if (a.rel !== b.rel) return "Package rebuild";
  return "Update";
}

/** "A" for `_a`: slots are named in sentences, the raw id is what the daemon's phrases use. */
const slotName = (s: FirmwareAbSlot | null | undefined) => (s === "_a" ? "A" : s === "_b" ? "B" : "?");

/** The two versions of an install, the old one muted and the new one in ink. */
function VersionChange({ from, to }: { from: string; to: string }) {
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
      <span className="qm-fig qm-fig-md text-muted">{from}</span>
      <ArrowRight className="h-5 w-5 shrink-0 text-muted" aria-label="to" />
      <span className="qm-fig qm-fig-lg text-ink">{to}</span>
    </div>
  );
}

export function OtaView({ ctl }: { ctl: SystemController }) {
  const q = ctl.pkgInfoQuery;
  const d = q.data;
  const pkg = d?.package ?? "sdxpinn-cellcore";
  const installed = d?.installedVersion ?? null;
  const available = d?.availableVersion ?? null;
  const state = d?.state ?? (d?.updateAvailable ? "updateAvailable" : "unknown");
  const upgrade = d?.upgrade;
  const installing = ctl.otaWatch != null || upgrade?.state === "running";
  const [confirm, setConfirm] = useState<"upgrade" | "downgrade" | null>(null);
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = window.setInterval(() => setNow(Date.now()), 30000);
    return () => window.clearInterval(t);
  }, []);
  const checking = ctl.busy === "ota-check";
  const checked = relativeTime(d?.lastChecked, now);
  const canInstall = state === "updateAvailable" && installed != null && available != null && !installing;
  const canDowngrade = state === "feedOlder" && installed != null && available != null && !installing;
  const lastFailed = upgrade?.state === "failed";
  const starting = ctl.busy === "ota-upgrade";

  return (
    <>
      <Cols first>
        <section aria-labelledby="qm-ota-cellcore">
          <div className="qm-sec-h">
            <h2 id="qm-ota-cellcore" className="qm-eyebrow">
              CellCore
            </h2>
            <div className="qm-meta">{d ? `Checked ${checked}` : ""}</div>
          </div>
          {q.isLoading ? (
            <div className="space-y-3">
              <Skeleton className="h-5 w-32" />
              <Skeleton className="h-9 w-48" />
              <Skeleton className="h-4 w-72 max-w-full" />
            </div>
          ) : installing ? (
            <InstallProgress
              from={upgrade?.from || installed || ""}
              target={upgrade?.target || ctl.otaWatch?.target || available || ""}
              log={d?.upgradeLog ?? []}
              reconnecting={q.isError}
            />
          ) : canInstall ? (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                <StateWord tone="info">Update available</StateWord>
                <span className="text-xs text-muted">{changeKind(installed, available)}</span>
              </div>
              <VersionChange from={installed} to={available} />
              {lastFailed && (
                <Callout tone="bad" title={`The last install of ${upgrade.target ?? available} did not finish`}>
                  {upgrade.message || "The installer stopped before the new version was running."}
                  {upgrade.exitCode != null ? ` (opkg exit ${upgrade.exitCode})` : ""} CellCore {installed} is still installed. You can try again.
                </Callout>
              )}
              <div>
                <div className="text-xs font-[550] text-ink-2">What happens when you install</div>
                <ol className="mt-1.5 max-w-prose list-decimal space-y-1 pl-5 text-ink-2 marker:font-mono marker:text-xs marker:text-muted">
                  <li>
                    The package <Mono className="text-ink">{pkg}</Mono> {available} is downloaded and checked against the signed feed.
                  </li>
                  <li>CellCore restarts. This console disconnects for about a minute, then reloads by itself.</li>
                  <li>If the new version does not stay healthy, {installed} is put back automatically.</li>
                </ol>
              </div>
              <Button variant="primary" onClick={() => setConfirm("upgrade")} loading={starting}>
                {!starting && <Download className="h-4 w-4" aria-hidden />}
                {starting ? "Starting…" : `Install ${available}`}
              </Button>
            </div>
          ) : state === "unknown" ? (
            <div className="space-y-3">
              <StateWord tone="warn">Update status unknown</StateWord>
              <div className="qm-fig qm-fig-lg break-all text-ink">{installed ?? "—"}</div>
              <p className="max-w-prose text-ink-2">
                {available == null ? "The signed feed has not been read yet. Check for updates to read it." : "The installed version could not be read."}
              </p>
              {(d?.errors ?? []).length > 0 && (
                <Callout tone="warn" title="The last check reported a problem">
                  <ul className="space-y-0.5">
                    {d!.errors!.map((e) => (
                      <li key={e} className="break-all font-mono">
                        {e}
                      </li>
                    ))}
                  </ul>
                </Callout>
              )}
              <Button onClick={ctl.checkOtaFeed} loading={checking}>
                {!checking && <RefreshCw className="h-4 w-4" aria-hidden />}
                {checking ? "Checking the feed…" : "Check for updates"}
              </Button>
            </div>
          ) : (
            <div className="space-y-3">
              <StateWord tone="good">Up to date</StateWord>
              <div className="qm-fig qm-fig-lg break-all text-ink">{installed}</div>
              <p className="max-w-prose text-ink-2">
                {state === "feedOlder" ? `The feed offers ${available}, which is older than the installed version.` : "There is no newer version on the signed feed."}
              </p>
              {lastFailed && (
                <Callout tone="bad" title={`The last install of ${upgrade.target ?? "an update"} did not finish`}>
                  {upgrade.message || "The installer stopped before the new version was running."} CellCore {installed} is still installed.
                </Callout>
              )}
              {canDowngrade && (
                <div className="pt-1">
                  <Button onClick={() => setConfirm("downgrade")} disabled={starting}>
                    <RotateCcw className="h-4 w-4" aria-hidden />
                    Go back to {available}
                  </Button>
                  <p className="mt-1.5 max-w-prose text-xs text-muted">Installs the older version from the feed. Settings saved by {installed} may not be understood by it.</p>
                </div>
              )}
            </div>
          )}
        </section>

        <section aria-labelledby="qm-ota-pkg">
          <div className="qm-sec-h">
            <h2 id="qm-ota-pkg" className="qm-eyebrow">
              Package
            </h2>
          </div>
          <KVGrid flush>
            <KV label="Name">{pkg}</KV>
            <KV label="Installed">{installed ?? "—"}</KV>
            <KV label="On the feed">{available ?? "—"}</KV>
            <KV label="Last checked" text>
              {d ? checked : "—"}
            </KV>
            <KV label="Feed signature" text>
              {d?.signatureVerified === true ? (
                <StateWord tone="good">Verified</StateWord>
              ) : d?.signatureVerified === false ? (
                <StateWord tone="bad">Check failed</StateWord>
              ) : (
                <span className="font-normal text-muted">Not checked yet</span>
              )}
            </KV>
          </KVGrid>
          <p className="mt-3 text-xs text-muted">Updates come only from the CellCore feed and are verified against the key built into this gateway before anything is installed.</p>
        </section>
      </Cols>

      <ConfirmDialog
        open={confirm === "upgrade"}
        onClose={() => setConfirm(null)}
        title={`Install CellCore ${available ?? ""}?`}
        phrase={OTA_UPGRADE_PHRASE}
        confirmLabel={`Install ${available ?? "update"}`}
        tone="primary"
        onConfirm={(typed) => {
          setConfirm(null);
          if (available) void ctl.upgradePackage(available, false, typed);
        }}
      >
        <FailoverWarning action="Installing" />
        <p>
          This replaces CellCore {installed} with {available}. CellCore restarts while it installs, so this console disconnects for about a minute and then reloads.
        </p>
        <p>If the new version does not stay healthy, {installed} is put back automatically.</p>
      </ConfirmDialog>

      <ConfirmDialog
        open={confirm === "downgrade"}
        onClose={() => setConfirm(null)}
        title={`Go back to CellCore ${available ?? ""}?`}
        phrase={OTA_DOWNGRADE_PHRASE}
        confirmLabel={`Install ${available ?? "older version"}`}
        onConfirm={(typed) => {
          setConfirm(null);
          if (available) void ctl.upgradePackage(available, true, typed);
        }}
      >
        <FailoverWarning action="Installing" />
        <p>
          This replaces CellCore {installed} with the older {available}. CellCore restarts while it installs, so this console disconnects for about a minute and then reloads.
        </p>
        <Callout tone="warn" title="Settings may not carry over">
          Settings written by {installed} may not be understood by {available}. Export a backup first if you have not.
        </Callout>
      </ConfirmDialog>

      <FirmwareAbSection ctl={ctl} />
    </>
  );
}

function InstallProgress({ from, target, log, reconnecting }: { from: string; target: string; log: string[]; reconnecting: boolean }) {
  const paneRef = useRef<HTMLPreElement | null>(null);
  useEffect(() => {
    const el = paneRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [log.length]);
  return (
    <div className="space-y-4" aria-live="polite">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <StateWord tone="info">Installing</StateWord>
        <Loader2 className="h-4 w-4 animate-spin text-muted" aria-hidden />
        <span className="text-xs text-muted">{reconnecting ? "CellCore is restarting. Waiting for it to come back." : "Keep this page open. It reloads when the new version is running."}</span>
      </div>
      <VersionChange from={from} to={target} />
      <div>
        <div className="mb-1.5 text-xs font-[550] text-ink-2">Installer log</div>
        <Pre ref={paneRef} className="max-h-56">
          {log.length ? log.join("\n") : "Starting the installer…"}
        </Pre>
      </div>
      <p className="max-w-prose text-xs text-muted">Do not restart or unplug the gateway. If the install fails, the previous version stays in place and this page says so.</p>
    </div>
  );
}

function formatMib(bytes: number | null | undefined): string {
  if (bytes == null || bytes <= 0) return "—";
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(0)} KiB`;
  return `${bytes} B`;
}

function formatSpeedBps(bps: number): string {
  if (!Number.isFinite(bps) || bps <= 0) return "—";
  if (bps >= 1024 * 1024) return `${(bps / (1024 * 1024)).toFixed(1)} MiB/s`;
  if (bps >= 1024) return `${(bps / 1024).toFixed(0)} KiB/s`;
  return `${Math.round(bps)} B/s`;
}

function dirOf(path: string): string {
  const idx = path.lastIndexOf("/");
  return idx > 0 ? path.slice(0, idx) : "/";
}

const SCOPE_TEXT: Record<FirmwareAbScope, string> = {
  rootfs: "System only (boot and root file system, 2 partitions)",
  baseband: "Radio only (modem, TrustZone and DSP, 15 partitions)",
  full: "Everything (all 22 partitions, boot loader last)",
};

function FirmwareAbSection({ ctl }: { ctl: SystemController }) {
  const q = ctl.firmwareAbQuery;
  const st = q.data;
  const job = st?.job;
  const running = Boolean(job?.running);
  const [switchTarget, setSwitchTarget] = useState<FirmwareAbSlot | null>(null);
  const [flashOpen, setFlashOpen] = useState(false);
  const [dragOver, setDragOver] = useState(false);
  const [rebootNow, setRebootNow] = useState(() => Date.now());
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const logPreRef = useRef<HTMLPreElement | null>(null);

  const watch = ctl.abRebootWatch;
  const rebooting = Boolean(watch && !watch.arrived);

  useEffect(() => {
    if (!rebooting) return;
    setRebootNow(Date.now());
    const t = window.setInterval(() => setRebootNow(Date.now()), 1000);
    return () => window.clearInterval(t);
  }, [rebooting]);

  const activeSlot = st?.activeSlot ?? null;
  const inactiveSlot = st?.inactiveSlot ?? null;
  const inactiveUnbootable = inactiveSlot === "_a" ? st?.slotAUnbootable === true : inactiveSlot === "_b" ? st?.slotBUnbootable === true : false;
  const canSwitch = Boolean(st?.supported && inactiveSlot && !inactiveUnbootable && !running && !rebooting);
  const needsConfirm = Boolean(
    st?.supported && (st.trialBootActive === true || (st.lastState?.targetSlot && st.lastState.targetSlot === activeSlot && !st.lastState.verifiedOnBoot))
  );
  const pct = job && job.total > 0 ? Math.round((job.completed / job.total) * 100) : 0;
  const displayLog = (job?.log?.length ? job.log : st?.lastState?.log) ?? [];
  const lastLogLine = displayLog.length > 0 ? displayLog[displayLog.length - 1] : "";

  useEffect(() => {
    const el = logPreRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [displayLog.length, lastLogLine]);

  const stagedFiles = ctl.abStagedQuery.data?.files ?? [];
  const busyLock = running || ctl.abUploading || rebooting;
  const path = ctl.abPath.trim();
  const inspect = ctl.abInspectCurrent ? ctl.abInspect : null;
  const spaceInsufficient = inspect?.tmpSpaceOk === false;
  const flashGatedReason = !path
    ? "Choose a firmware package first."
    : !inspect
      ? "Inspect the package with these options before flashing."
      : spaceInsufficient
        ? `Not enough staging space to unpack the package: ${inspect.tmpAvailMib ?? "?"} MiB free in /tmp, 128 MiB needed.`
        : null;
  const canFlash = Boolean(!busyLock && ctl.busy !== "ab-flash" && flashGatedReason === null);
  const targetSlot = inspect?.plan.targetSlot ?? inactiveSlot;

  const vendorScripts: string[] = [];
  if (st?.abUpdaterEnabled) vendorScripts.push("ab-updater");
  if (st?.mirrorCopyEnabled) vendorScripts.push("mirror_copy");

  const rebootElapsedSecs = watch ? Math.max(0, Math.floor((rebootNow - watch.startedAt) / 1000)) : 0;
  const uploadProg = ctl.abUploadProgress;

  function handleSelectedFiles(files: FileList | null) {
    const file = files?.[0];
    if (!file) return;
    void ctl.uploadFirmwareAb(file);
  }

  type SlotRow = { slot: FirmwareAbSlot; active: boolean; unbootable: boolean };
  const slotRows: SlotRow[] = st?.supported
    ? (["_a", "_b"] as const).map((slot) => ({ slot, active: slot === activeSlot, unbootable: slot === "_a" ? st.slotAUnbootable === true : st.slotBUnbootable === true }))
    : [];
  const slotCols: Array<Column<SlotRow>> = [
    {
      id: "slot",
      header: "Slot",
      cell: (r) => (
        <span className="font-[550] text-ink">
          Slot {slotName(r.slot)} <span className="qm-fig ml-1 text-xs font-normal text-muted">{r.slot}</span>
        </span>
      ),
    },
    {
      id: "role",
      header: "Role",
      cell: (r) => (
        <span className="inline-flex flex-wrap items-center gap-1.5">
          <Tag solid={r.active}>{r.active ? "Active" : "Standby"}</Tag>
          {r.active && needsConfirm && <Badge variant="warning">On trial</Badge>}
        </span>
      ),
    },
    {
      id: "boot",
      header: "Can start",
      cell: (r) => <StateWord tone={r.unbootable ? "bad" : "good"}>{r.unbootable ? "Marked unbootable" : "Bootable"}</StateWord>,
      priority: 2,
      foldText: (r) => (r.unbootable ? "marked unbootable" : "bootable"),
    },
    {
      id: "fw",
      header: "Firmware",
      num: true,
      priority: 2,
      wrap: true,
      cell: (r) => (r.active ? st?.projectRev || "—" : st?.lastState?.targetSlot === r.slot && st.lastState.sourceName ? st.lastState.sourceName : "—"),
    },
  ];

  const stagedCols: Array<Column<StagedFirmwareFile>> = [
    {
      id: "name",
      header: "Package",
      wrap: true,
      cell: (f) => <span className="qm-fig text-xs text-ink">{f.name}</span>,
    },
    { id: "size", header: "Size", num: true, align: "right", cell: (f) => formatMib(f.sizeBytes) },
    { id: "dir", header: "Folder", num: true, priority: 2, cell: (f) => dirOf(f.path) },
  ];

  const jobSection = st && (running || displayLog.length > 0 || job?.error) ? (
              <section aria-labelledby="qm-ota-job" className="border-t border-rule pt-6">
                <div className="qm-sec-h">
                  <h3 id="qm-ota-job" className="qm-eyebrow">
                    {running ? (job?.dryRun ? "Trial run in progress" : "Flashing") : "Last flash"}
                  </h3>
                  <div className="qm-meta">{job && job.total > 0 ? `${job.completed} of ${job.total} partitions` : ""}</div>
                </div>
                <div className="space-y-3" aria-live="polite">
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                    {running ? (
                      <>
                        <StateWord tone="info">{job?.dryRun ? "Checking" : "Writing"}</StateWord>
                        <Loader2 className="h-4 w-4 animate-spin text-muted" aria-hidden />
                        {job?.currentPartition && <span className="qm-fig text-xs text-ink-2">{job.currentPartition}</span>}
                        <span className="qm-fig ml-auto text-xs text-ink-2">{pct}%</span>
                      </>
                    ) : job?.ok === false ? (
                      <StateWord tone="bad">Failed</StateWord>
                    ) : st.lastState?.status ? (
                      <StateWord tone="good">{st.lastState.status}</StateWord>
                    ) : null}
                    {st.lastState?.message && !running && <span className="text-xs text-ink-2">{st.lastState.message}</span>}
                  </div>
                  {running && <Meter pct={pct} tone="accent" label="Flash progress" />}
                  {running && !job?.dryRun && <p className="text-xs text-muted">Do not unplug the gateway. Slot {slotName(activeSlot)} keeps running; if this fails, nothing you are using has changed.</p>}
                  {job?.error && (
                    <Callout tone="bad" title="The flash stopped">
                      {job.error} Slot {slotName(activeSlot)} is unchanged and still running.
                    </Callout>
                  )}
                  {displayLog.length > 0 && (
                    <Pre ref={logPreRef} className="max-h-56">
                      {displayLog.join("\n")}
                    </Pre>
                  )}
                </div>
              </section>
            ) : null;

  const planCols: Array<Column<FirmwareAbPlannedPartition>> = [
    { id: "part", header: "Partition", num: true, cell: (p) => <span className="text-ink">{p.targetPartition}</span> },
    { id: "mtd", header: "MTD", num: true, priority: 2, cell: (p) => `mtd${p.mtdNum}` },
    { id: "fmt", header: "Format", cell: (p) => <Tag>{p.isUbi ? "UBI" : "RAW"}</Tag>, foldText: (p) => (p.isUbi ? "UBI" : "RAW"), priority: 2 },
    { id: "size", header: "Image / space", num: true, align: "right", cell: (p) => `${formatMib(p.fileSize)} / ${formatMib(p.mtdSize)}` },
    {
      id: "md5",
      header: "Checksum",
      priority: 2,
      cell: (p) => (p.expectedMd5 ? <span className="qm-fig text-xs text-ink-2">{p.expectedMd5.slice(0, 10)}…</span> : <StateWord tone="warn">Missing</StateWord>),
      foldText: (p) => (p.expectedMd5 ? `${p.expectedMd5.slice(0, 10)}…` : "missing"),
    },
    { id: "src", header: "File in package", num: true, priority: 3, wrap: true, cell: (p) => <span className="text-muted">{p.zipRelpath}</span> },
  ];

  const stepPick = path ? "done" : "current";
  const stepInspect = !path ? "todo" : inspect ? "done" : "current";
  const stepFlash = inspect && !spaceInsufficient ? "current" : "todo";

  return (
    <>
      <Card aria-labelledby="qm-ota-fw">
        <CardHeader
          title={<span id="qm-ota-fw">Modem firmware</span>}
          subtitle="The modem keeps two copies of its firmware, slot A and slot B. New firmware is written to the slot that is not running; the modem then restarts into it, and the old slot stays as the way back."
          action={
            <Button variant="ghost" size="sm" onClick={() => void q.refetch()} disabled={q.isFetching || rebooting}>
              <RefreshCw className={cn("h-3.5 w-3.5", q.isFetching && "animate-spin")} aria-hidden />
              Refresh
            </Button>
          }
        />

        {q.isLoading ? (
          <div className="space-y-2">
            <Skeleton className="h-9" />
            <Skeleton className="h-9" />
            <Skeleton className="h-9 w-2/3" />
          </div>
        ) : !st ? null : !st.supported ? (
          <Callout tone="warn" title="This modem has a single firmware slot">
            {st.unsupportedReason ||
              "It is running older single-slot firmware (for example R01A04). Update it once over USB with QFirehose to R02A02 or newer; after that, firmware can be updated from here."}
            {st.projectRev && <span className="mt-1 block font-mono">Current build: {st.projectRev}</span>}
          </Callout>
        ) : (
          <div className="space-y-6">
            {watch && !watch.arrived && (
              <Callout
                tone="info"
                role="status"
                title={
                  <span className="inline-flex flex-wrap items-center gap-2">
                    <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden />
                    Restarting into slot {slotName(watch.targetSlot)}
                    <span className="qm-fig text-xs font-normal text-ink-2">{rebootElapsedSecs} s</span>
                  </span>
                }
              >
                {watch.seenDown
                  ? "The modem went offline as expected. This page checks every few seconds and continues when it is back. A restart usually takes one to two minutes."
                  : "Waiting for the modem to restart. Keep this page open; it reconnects by itself."}
              </Callout>
            )}

            {watch?.arrived && (
              <Callout
                tone={needsConfirm ? "warn" : "good"}
                title={`Now running on slot ${slotName(watch.targetSlot)}${st.projectRev ? `, ${st.projectRev}` : ""}`}
                action={
                  <button type="button" className="qm-iconbtn qm-touch" onClick={() => ctl.setAbRebootWatch(null)} aria-label="Dismiss">
                    <X className="h-4 w-4" aria-hidden />
                  </button>
                }
              >
                {needsConfirm
                  ? `Slot ${slotName(watch.targetSlot)} is on trial. Check that the link is healthy, then keep it, or go back to slot ${slotName(watch.fromSlot)}.`
                  : `Slot ${slotName(watch.targetSlot)} is confirmed. Slot ${slotName(watch.fromSlot)} is untouched if you need to go back.`}
              </Callout>
            )}

            {needsConfirm && !rebooting && (
              <Callout
                tone="warn"
                title={`Slot ${slotName(activeSlot)} is on trial`}
              >
                The modem started this firmware for the first time and has not been told it works.
                {st.rci?.trialBootFailedAttempts != null && ` Failed starts so far: ${st.rci.trialBootFailedAttempts} of ${st.rci.trialBootMaxAttempts ?? "?"}.`} Keep it once the
                connection looks right. If it is never confirmed, the modem returns to slot {slotName(inactiveSlot)} by itself.
                <span className="mt-3 flex flex-wrap gap-2">
                    <Button variant="primary" size="sm" onClick={() => void ctl.confirmAbSlot()} loading={ctl.busy === "ab-confirm"} disabled={running}>
                      Keep slot {slotName(activeSlot)}
                    </Button>
                    {canSwitch && inactiveSlot && (
                      <Button size="sm" onClick={() => setSwitchTarget(inactiveSlot)} disabled={ctl.busy === "ab-switch"}>
                        Go back to {slotName(inactiveSlot)}
                      </Button>
                    )}
                  </span>
              </Callout>
            )}

            <div>
              <DataTable
                caption="Firmware slots"
                columns={slotCols}
                rows={slotRows}
                rowKey={(r) => r.slot}
                rowActions={(r) =>
                  r.active ? null : (
                    <Button size="sm" onClick={() => setSwitchTarget(r.slot)} disabled={!canSwitch || ctl.busy === "ab-switch"} title={r.unbootable ? "This slot is marked unbootable" : undefined}>
                      Restart into {slotName(r.slot)}
                    </Button>
                  )
                }
              />
              <KVGrid cols={2} className="mt-2 border-t border-rule">
                <KV label="Modem model">{st.projectName || "—"}</KV>
                <KV label="Slot layout">
                  {st.abBaseCount} A/B pairs · {st.totalMtds} partitions
                </KV>
                <KV label="Trial start" text>
                  {st.trialBootActive ? <StateWord tone="warn">In progress</StateWord> : <span className="font-normal text-ink-2">Not in progress</span>}
                </KV>
                <KV label="Staging space, /tmp">{st.tmpAvailMib != null ? `${st.tmpAvailMib} MiB free` : "—"}</KV>
              </KVGrid>
            </div>

            {vendorScripts.length > 0 && (
              <Callout tone="info" title="The vendor's own updater is enabled">
                <Mono>{vendorScripts.join(", ")}</Mono> {vendorScripts.length > 1 ? "are" : "is"} enabled in <Mono>/etc/rc.d</Mono>. CellCore checks that it is idle before it flashes or switches
                slots, so the two cannot write at the same time.
              </Callout>
            )}

            {running && jobSection}

            <section aria-labelledby="qm-ota-flash">
              <div className="qm-sec-h border-t border-rule pt-6">
                <h3 id="qm-ota-flash" className="qm-eyebrow">
                  Write new firmware to slot {slotName(inactiveSlot)}
                </h3>
                <div className="qm-meta">The running slot {slotName(activeSlot)} is not touched</div>
              </div>

              <Steps label="Flash the standby slot">
                <Step
                  n={1}
                  state={stepPick}
                  title="Choose a firmware package"
                  hint={
                    <>
                      A stock Quectel firmware <Mono>.zip</Mono> for this modem. Upload it from this computer, pick one that is already on the gateway, or type its path.
                    </>
                  }
                >
                  <input
                    ref={fileInputRef}
                    type="file"
                    accept=".zip,application/zip,application/x-zip-compressed"
                    className="hidden"
                    disabled={busyLock}
                    onChange={(e) => {
                      handleSelectedFiles(e.target.files);
                      e.target.value = "";
                    }}
                  />
                  <div
                    onDragOver={(e) => {
                      if (busyLock) return;
                      e.preventDefault();
                      setDragOver(true);
                    }}
                    onDragLeave={() => setDragOver(false)}
                    onDrop={(e) => {
                      e.preventDefault();
                      setDragOver(false);
                      if (busyLock) return;
                      handleSelectedFiles(e.dataTransfer.files);
                    }}
                    className={cn("rounded-ctl border border-dashed p-3", dragOver ? "border-accent bg-accent-soft" : "border-rule-strong", busyLock && "opacity-60")}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <div className="min-w-0 text-xs text-muted">
                        <span className="font-[550] text-ink">{ctl.abUploading ? "Uploading the package…" : "Drop a firmware .zip here"}</span>
                        <span className="block">
                          Saved to <Mono>/usrdata/cache</Mono> on the gateway. Up to 250 MB.
                        </span>
                      </div>
                      <Button onClick={() => fileInputRef.current?.click()} disabled={busyLock} loading={ctl.abUploading}>
                        {!ctl.abUploading && <Upload className="h-4 w-4" aria-hidden />}
                        Upload a package
                      </Button>
                    </div>
                    {ctl.abUploading && uploadProg && (
                      <div className="mt-3 space-y-1.5">
                        <Meter pct={uploadProg.pct} tone="accent" label="Upload progress" />
                        <div className="qm-fig flex flex-wrap items-center justify-between gap-2 text-xs text-ink-2">
                          <span>
                            {uploadProg.pct}% · {formatMib(uploadProg.loaded)} of {formatMib(uploadProg.total)}
                          </span>
                          <span>{formatSpeedBps(uploadProg.speedBps)}</span>
                        </div>
                      </div>
                    )}
                  </div>

                  <div className="mt-4">
                    <div className="mb-1 flex items-center justify-between gap-2">
                      <span className="text-xs font-[550] text-ink-2">On the gateway</span>
                      <Button variant="ghost" size="sm" onClick={() => void ctl.abStagedQuery.refetch()} disabled={ctl.abStagedQuery.isFetching || rebooting}>
                        <RefreshCw className={cn("h-3.5 w-3.5", ctl.abStagedQuery.isFetching && "animate-spin")} aria-hidden />
                        Look again
                      </Button>
                    </div>
                    <DataTable
                      caption="Firmware packages on the gateway"
                      columns={stagedCols}
                      rows={stagedFiles}
                      rowKey={(f) => f.path}
                      empty={
                        <p className="text-xs text-muted">
                          No firmware packages found in <Mono>/tmp</Mono> or <Mono>/usrdata/cache</Mono>. Upload one above, or copy one over with <Mono>scp</Mono>.
                        </p>
                      }
                      rowActions={(f) =>
                        path === f.path ? (
                          <Badge variant="info">Chosen</Badge>
                        ) : (
                          <Button
                            size="sm"
                            disabled={busyLock}
                            onClick={() => {
                              ctl.setAbPath(f.path);
                              ctl.setAbInspect(null);
                              void ctl.inspectAbPackage(f.path);
                            }}
                          >
                            Use
                          </Button>
                        )
                      }
                    />
                  </div>

                  <div className="mt-4">
                    <label htmlFor="qm-ab-path" className="mb-1.5 block text-xs font-[550] text-ink-2">
                      Path on the gateway
                    </label>
                    <Input
                      id="qm-ab-path"
                      value={ctl.abPath}
                      onChange={(e) => {
                        ctl.setAbPath(e.target.value);
                        ctl.setAbInspect(null);
                      }}
                      placeholder="/usrdata/cache/RM551EGL00AAR02A02M8G.zip"
                      disabled={busyLock}
                      className="font-mono"
                      spellCheck={false}
                      autoCapitalize="off"
                      autoCorrect="off"
                    />
                  </div>
                </Step>

                <Step n={2} state={stepInspect} title="Set what to write, then inspect" hint="Inspecting reads the package and lists exactly which partitions would be written. Nothing is changed.">
                  <div className="border-t border-rule">
                    <Field label="What to write" htmlFor="qm-ab-scope" hint="System only is the safe choice for a routine update.">
                      <Select
                        id="qm-ab-scope"
                        className="!max-w-md"
                        value={ctl.abScope}
                        onChange={(e) => {
                          ctl.setAbScope(e.target.value as FirmwareAbScope);
                          ctl.setAbInspect(null);
                        }}
                        disabled={busyLock}
                      >
                        {(Object.keys(SCOPE_TEXT) as FirmwareAbScope[]).map((k) => (
                          <option key={k} value={k}>
                            {SCOPE_TEXT[k]}
                          </option>
                        ))}
                      </Select>
                    </Field>
                    <Field label="Keep CellCore installed" hint="Adds CellCore's start-up hooks to the new system image, so this console is still here after the restart.">
                      <Switch checked={ctl.abPreserveCellcore} onChange={ctl.setAbPreserveCellcore} disabled={busyLock} ariaLabel="Keep CellCore installed" />
                    </Field>
                    <Field label="Read back and compare" hint="After writing, reads each raw partition again and compares its SHA-256 with the package.">
                      <Switch checked={ctl.abVerifyReadback} onChange={ctl.setAbVerifyReadback} disabled={busyLock} ariaLabel="Read back and compare" />
                    </Field>
                    <Field label="Restart into the new slot when done" hint="Off: the firmware is written and the modem keeps running as it is. Switch slots later when it suits you.">
                      <Switch checked={ctl.abActivateReboot} onChange={ctl.setAbActivateReboot} disabled={busyLock} ariaLabel="Restart into the new slot when done" />
                    </Field>
                  </div>

                  <details className="group mt-3">
                    <summary className="qm-touch inline-flex cursor-pointer list-none items-center gap-2 rounded-tag text-xs font-[550] text-ink-2 hover:text-ink">
                      <span className="qm-fig w-3 text-muted group-open:hidden" aria-hidden>
                        +
                      </span>
                      <span className="qm-fig hidden w-3 text-muted group-open:inline" aria-hidden>
                        −
                      </span>
                      Safety checks you can turn off
                      {(ctl.abAllowProjectMismatch || ctl.abAllowNoManifest) && <Badge variant="warning">A check is off</Badge>}
                    </summary>
                    <div className="mt-2 border-t border-rule">
                      <Field label="Allow a package for another model" hint="Skips the check that the package was built for this modem. The wrong firmware can leave the standby slot unable to start.">
                        <Switch
                          checked={ctl.abAllowProjectMismatch}
                          onChange={(v) => {
                            ctl.setAbAllowProjectMismatch(v);
                            ctl.setAbInspect(null);
                          }}
                          disabled={busyLock}
                          ariaLabel="Allow a package for another model"
                        />
                      </Field>
                      <Field label="Allow a package without checksums" hint="Continues when the package has no md5.txt list, so its files cannot be checked before writing.">
                        <Switch
                          checked={ctl.abAllowNoManifest}
                          onChange={(v) => {
                            ctl.setAbAllowNoManifest(v);
                            ctl.setAbInspect(null);
                          }}
                          disabled={busyLock}
                          ariaLabel="Allow a package without checksums"
                        />
                      </Field>
                    </div>
                  </details>

                  <div className="mt-4 flex flex-wrap items-center gap-2">
                    <Button onClick={() => void ctl.inspectAbPackage()} disabled={busyLock || !path} loading={ctl.busy === "ab-inspect"}>
                      {ctl.busy !== "ab-inspect" && <FileSearch className="h-4 w-4" aria-hidden />}
                      {ctl.busy === "ab-inspect" ? "Inspecting…" : inspect ? "Inspect again" : "Inspect the package"}
                    </Button>
                    {ctl.abInspect && !inspect && <span className="text-xs text-warn-ink">The options changed since the last inspection.</span>}
                  </div>

                  {inspect && (
                    <div className="mt-4 space-y-3">
                      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
                        <span className="font-[550] text-ink">
                          {inspect.plan.partitions.length} partitions would be written to slot {slotName(inspect.plan.targetSlot)}
                        </span>
                        <span className="qm-fig text-xs text-muted">
                          {inspect.plan.projectName ? `${inspect.plan.projectName} · ` : ""}
                          {inspect.md5Entries} checksums · {inspect.sourceKind}
                        </span>
                      </div>
                      {!inspect.tmpSpaceOk && (
                        <Callout tone="bad" title="Not enough staging space to flash">
                          <Mono>/tmp</Mono> has {inspect.tmpAvailMib ?? "?"} MiB free and unpacking needs 128 MiB. Remove temporary files, or keep the package in <Mono>/usrdata/cache</Mono>, then
                          inspect again.
                        </Callout>
                      )}
                      {inspect.plan.warnings.length > 0 && (
                        <Callout tone="warn" title={inspect.plan.warnings.length === 1 ? "The inspection raised a warning" : `The inspection raised ${inspect.plan.warnings.length} warnings`}>
                          <ul className="list-disc space-y-0.5 pl-4">
                            {inspect.plan.warnings.map((w) => (
                              <li key={w}>{w}</li>
                            ))}
                          </ul>
                        </Callout>
                      )}
                      <DataTable caption="Partitions that would be written" columns={planCols} rows={inspect.plan.partitions} rowKey={(p) => p.targetPartition} dense />
                    </div>
                  )}
                </Step>

                <Step
                  n={3}
                  state={stepFlash}
                  title={`Write to slot ${slotName(inactiveSlot)}`}
                  hint="A trial run goes through every step without writing. Flashing takes several minutes; the connection stays up until the modem restarts."
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <Button onClick={() => void ctl.startAbFlash(true)} disabled={busyLock || !path} loading={ctl.busy === "ab-dryrun"}>
                      {ctl.busy !== "ab-dryrun" && <Play className="h-4 w-4" aria-hidden />}
                      Trial run
                    </Button>
                    <Button variant="primary" onClick={() => setFlashOpen(true)} disabled={!canFlash}>
                      <Download className="h-4 w-4" aria-hidden />
                      {running ? "Flashing…" : ctl.abActivateReboot ? `Flash slot ${slotName(inactiveSlot)} and restart` : `Flash slot ${slotName(inactiveSlot)}`}
                    </Button>
                  </div>
                  {flashGatedReason && !running && !rebooting && <p className={cn("mt-2 text-xs", spaceInsufficient ? "text-bad-ink" : "text-muted")}>{flashGatedReason}</p>}
                </Step>
              </Steps>
            </section>

            {!running && jobSection}
          </div>
        )}
      </Card>

      <ConfirmDialog
        open={switchTarget != null}
        onClose={() => setSwitchTarget(null)}
        title={`Restart into slot ${slotName(switchTarget)}?`}
        phrase={switchTarget ? `SWITCH ${switchTarget}` : null}
        confirmLabel={`Restart into slot ${slotName(switchTarget)}`}
        onConfirm={() => {
          const target = switchTarget;
          setSwitchTarget(null);
          if (target) void ctl.switchAbSlot(target, true);
        }}
      >
        <FailoverWarning action="Switching slots" />
        <p>
          The modem restarts and starts the firmware in slot {slotName(switchTarget)} instead of slot {slotName(activeSlot)}. The internet connection drops for one to two minutes.
        </p>
        <p>Slot {slotName(activeSlot)} is not changed. If the modem cannot start slot {slotName(switchTarget)}, it comes back on slot {slotName(activeSlot)} by itself.</p>
      </ConfirmDialog>

      <ConfirmDialog
        open={flashOpen}
        onClose={() => setFlashOpen(false)}
        title={`Flash slot ${slotName(targetSlot)}?`}
        phrase={flashPhrase(targetSlot ?? "", ctl.abHasOverrides)}
        phraseReason={ctl.abHasOverrides ? "A safety check is off or every partition is being written, so the longer phrase is required." : undefined}
        confirmLabel={ctl.abActivateReboot ? `Flash slot ${slotName(targetSlot)} and restart` : `Flash slot ${slotName(targetSlot)}`}
        tone="primary"
        onConfirm={(typed) => {
          setFlashOpen(false);
          void ctl.startAbFlash(false, typed);
        }}
      >
        {ctl.abActivateReboot && <FailoverWarning action="Flashing and restarting" />}
        <KVGrid flush>
          <KV label="Writes to">
            slot {slotName(targetSlot)} ({targetSlot})
          </KV>
          <KV label="What" text>
            {inspect ? `${inspect.plan.partitions.length} partitions · ` : ""}
            {ctl.abScope}
          </KV>
          <KV label="Package">{path.split("/").pop()}</KV>
          <KV label="Afterwards" text>
            {ctl.abActivateReboot ? "Restart into the new slot" : "Keep running as now"}
          </KV>
        </KVGrid>
        <p>
          Slot {slotName(activeSlot)}, which is running now, and the modem's calibration and user data (<Mono>efs2</Mono>, <Mono>usrdata</Mono>) are never written.
          {ctl.abActivateReboot ? " When every image has been verified the modem restarts, and the connection drops for one to two minutes." : " The connection stays up."}
        </p>
      </ConfirmDialog>

      {/* The daemon asked for a phrase this view did not expect (HTTP 428): typed, never filled in. */}
      <ConfirmDialog
        open={ctl.phraseAsk != null}
        onClose={() => ctl.setPhraseAsk(null)}
        title={ctl.phraseAsk?.title ?? ""}
        phrase={ctl.phraseAsk?.phrase ?? null}
        phraseReason={ctl.phraseAsk?.message}
        confirmLabel={ctl.phraseAsk?.confirmLabel ?? "Continue"}
        onConfirm={(typed) => {
          const ask = ctl.phraseAsk;
          ctl.setPhraseAsk(null);
          ask?.run(typed);
        }}
      >
        <p>The gateway asks for a typed confirmation before it goes ahead.</p>
      </ConfirmDialog>
    </>
  );
}
