import { useState } from "react";
import { RefreshCw } from "lucide-react";
import { runSystemOta, type SystemOtaStatus } from "@/lib/api";
import { formatDateTime, NO_DATA } from "@/lib/format";
import { Callout, CopyButton } from "@/components/ui";
import { StatusPill, type PillTone } from "@/components/shell/OrbitalPrimitives";
import { useReconnectStore } from "@/stores/reconnect-store";
import { Check, Disclosure, INLINE, Info, SelectField, ServerConfirm, num, rec, str, useAction } from "./form";
import { OtaBundleForm } from "./OtaBundleForm";
import { OTA_STATE } from "./firmware-words";

const RUN_TONE: Record<string, PillTone> = { running: "accent", succeeded: "good", failed: "bad" };
const ROLLBACK: Record<string, string> = {
  none: "Nothing was changed.",
  ok: "The previous version was restored and is healthy.",
  failed: "The previous version could not be brought back healthy.",
};

export function OtaPanel({ status }: { status: SystemOtaStatus }) {
  const action = useAction();
  const { act, busy } = action;
  const [version, setVersion] = useState("");
  const [allowDowngrade, setAllowDowngrade] = useState(false);

  const state = OTA_STATE[status.state] ?? { label: status.state, tone: "neutral" as const };
  const check = rec(status.lastCheck);
  const up = rec(status.upgrade);
  const upState = str(up.state, "idle");
  const running = upState === "running";
  const installed = status.installedVersion ?? status.daemonVersion;

  const install = () =>
    void act(
      "install",
      async (confirm) => {
        await runSystemOta({ action: "upgrade", ...(version ? { version } : {}), ...(allowDowngrade ? { allowDowngrade: true } : {}), ...(confirm ? { confirm } : {}) }, INLINE);
        useReconnectStore.getState().begin({ title: "Installing CellCore", detail: "The gateway verifies the package, installs it and restarts CellCore. It goes back to the current version if the new one is not healthy." });
      },
      { ok: "Installation started", fail: "Installation did not start", keys: [["system-ota"]] }
    );

  return (
    <div className="space-y-4 text-xs">
      <div className="space-y-3 rounded-xl border border-rule bg-fill/50 p-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="font-semibold text-ink">CellCore</span>
          <StatusPill tone={state.tone} dot>{state.label}</StatusPill>
        </div>
        <Info
          cols={1}
          rows={[
            ["Installed", installed],
            ["Newest in the feed", status.availableVersion],
            ["Last successful check", formatDateTime(status.lastChecked)],
            ["Signature", status.signatureVerified == null ? null : status.signatureVerified ? "Verified" : "Not verified"],
            ["Signing key", status.signerKeyId],
          ]}
        />
        {status.state === "feedOlder" && (
          <Callout tone="info" title="The feed only has older versions">Installing one of them is a downgrade. Choose it under Other versions.</Callout>
        )}
        {check.ok === false && (
          <Callout tone="bad" title={`The check on ${formatDateTime(num(check.checkedAt))} failed`}>{str(check.error, "No reason given.")}</Callout>
        )}
        {status.errors.map((e) => <Callout key={e} tone="warn" title={e} />)}
        <div className="flex flex-wrap gap-2">
          <button type="button" disabled={busy != null || running} onClick={() => void act("check", () => runSystemOta({ action: "check" }), { ok: "Feed checked", fail: "Feed check failed", keys: [["system-ota"]] })} className="og-btn og-btn-sm">
            {busy === "check" ? "Checking…" : "Check the feed"}
          </button>
          <button type="button" disabled={busy != null || running || (!version && !status.updateAvailable)} onClick={install} className="og-btn og-btn-primary og-btn-sm">
            {running ? "Installing…" : version ? `Install ${version}` : status.updateAvailable ? `Install ${status.availableVersion ?? "update"}` : "Install update"}
          </button>
        </div>
        <ServerConfirm
          action={action}
          forKey="install"
          confirmLabel="Install"
          label={
            allowDowngrade
              ? `Install ${version || "the feed version"} over ${installed ?? NO_DATA}, even if it is older? Settings written by a newer version may not be understood by an older one.`
              : `Install ${version || (status.availableVersion ?? "the newest version")}? CellCore restarts.`
          }
        />
      </div>

      <Disclosure title="Other versions" note={`${status.availableVersions.length} in the feed`}>
        <SelectField
          label="Version to install"
          value={version}
          onChange={(v) => { setVersion(v); action.cancelAsk(); }}
          options={[["", `Newest${status.availableVersion ? ` (${status.availableVersion})` : ""}`], ...status.availableVersions.map((v) => [v, v === installed ? `${v} (installed)` : v] as const)]}
          hint={status.availableVersions.length ? undefined : "Check the feed to list its versions."}
        />
        <Check
          label="Allow a downgrade"
          warn
          hint="Needed for a version older than the installed one. Older versions may not read newer settings; export a backup first."
          checked={allowDowngrade}
          onChange={(v) => { setAllowDowngrade(v); action.cancelAsk(); }}
        />
      </Disclosure>

      <OtaBundleForm running={running} />

      {(upState !== "idle" || status.upgradeLog.length > 0) && (
        <div className="space-y-2 rounded-xl border border-rule bg-fill/40 p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5 font-semibold text-ink">
              {running && <RefreshCw className="h-3.5 w-3.5 animate-spin text-accent" aria-hidden />}
              Last installation
            </span>
            <div className="flex items-center gap-1.5">
              <StatusPill tone={RUN_TONE[upState] ?? "neutral"}>{upState}</StatusPill>
              {status.upgradeLog.length > 0 && <CopyButton value={status.upgradeLog.join("\n")} label="Log" />}
            </div>
          </div>
          {Boolean(up.from || up.target) && <div className="font-mono text-[11px] text-muted">{str(up.from, NO_DATA)} → {str(up.target, NO_DATA)}</div>}
          {Boolean(up.message) && <div className="break-words text-ink-2">{str(up.message)}</div>}
          {Boolean(up.rollback) && <div className="text-ink-2">{ROLLBACK[str(up.rollback)] ?? str(up.rollback)}</div>}
          {status.upgradeLog.length > 0 && (
            <pre tabIndex={0} aria-label="Installation log" className="max-h-52 overflow-auto rounded-lg border border-rule bg-raised p-2 font-mono text-[10px] text-ink-2">{status.upgradeLog.join("\n")}</pre>
          )}
        </div>
      )}
    </div>
  );
}
