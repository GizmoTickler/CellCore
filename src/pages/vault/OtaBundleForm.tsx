import { useState } from "react";
import { runSystemOta, uploadOtaBundle } from "@/lib/api";
import { useReconnectStore } from "@/stores/reconnect-store";
import { Check, Disclosure, INLINE, Info, ServerConfirm, useAction } from "./form";

type Bundle = Awaited<ReturnType<typeof uploadOtaBundle>>["bundle"];

/** Update from a signed release file, for a gateway that cannot reach the feed. */
export function OtaBundleForm({ running }: { running: boolean }) {
  const action = useAction();
  const { act, busy } = action;
  const [bundle, setBundle] = useState<Bundle | null>(null);
  const [allowDowngrade, setAllowDowngrade] = useState(false);

  const upload = (file: File | undefined) => {
    if (!file) return;
    setBundle(null);
    action.cancelAsk();
    void act("upload", async () => setBundle((await uploadOtaBundle(file)).bundle), { ok: "The signature is valid", fail: "The file was not accepted" });
  };
  const install = () =>
    void act(
      "install-file",
      async (confirm) => {
        await runSystemOta({ action: "upgradeBundle", ...(allowDowngrade ? { allowDowngrade: true } : {}), ...(confirm ? { confirm } : {}) }, INLINE);
        useReconnectStore.getState().begin({ title: "Installing CellCore", detail: "The gateway installs the file and restarts CellCore. It goes back to the current version if the new one is not healthy." });
      },
      { ok: "Installation started", fail: "Installation did not start", keys: [["system-ota"]] }
    );

  return (
    <Disclosure title="Install from a file" note="Without internet">
      <label className="block space-y-1">
        <span className="text-muted">Signed release file (.tar.gz)</span>
        <input type="file" accept=".gz,.tgz" disabled={busy != null || running} onChange={(e) => upload(e.target.files?.[0])} className="og-input" />
      </label>
      {busy === "upload" && <div role="status" className="text-accent-ink">Checking the signature…</div>}
      {bundle && (
        <>
          <Info cols={1} rows={[["Version in the file", bundle.version], ["Installed", bundle.installedVersion], ["Signed with", bundle.signerKeyId]]} />
          <Check
            label="Allow a downgrade"
            warn
            hint="Needed for a version older than the installed one."
            checked={allowDowngrade}
            onChange={(v) => { setAllowDowngrade(v); action.cancelAsk(); }}
          />
          <div className="flex justify-end">
            <button type="button" disabled={busy != null || running} onClick={install} className="og-btn og-btn-primary og-btn-sm">Install {bundle.version}</button>
          </div>
          <ServerConfirm action={action} forKey="install-file" confirmLabel="Install" label={`Install ${bundle.version} from the file? CellCore restarts.`} />
        </>
      )}
    </Disclosure>
  );
}
