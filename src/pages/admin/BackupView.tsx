import { useReconnectStore } from "../../stores/reconnect-store";
import { useRef, useState } from "react";
import { Download, ExternalLink } from "lucide-react";
import { ApiError } from "../../lib/api";
import { disruptiveFetch, isCancelled } from "../../lib/disruptive";
import { FailoverWarning } from "../../components/obs";
import { useAuthStore } from "../../stores/auth-store";
import { formatBytes } from "../../lib/utils";
import { Button, Callout, CardHeader, Cols, Modal, Skeleton } from "../../components/ui";
import { Step, Steps } from "../system/parts";
import { useToastStore } from "../../stores/toast-store";
import { ADMIN, ConfirmDialog, DialogFooter, FilePick, LoadError, Mono, errText, useAdmin } from "./shared";

/** The phrase the gateway asks for before it replaces /etc. */
const RESTORE_PHRASE = "RESTORE";

interface Inspect {
  entries: number;
  files: string[];
  sensitive: string[];
  bytes: number;
}

function authHeaders(): Headers {
  const { csrfToken } = useAuthStore.getState();
  const h = new Headers();
  h.set("X-QM-CSRF", csrfToken || "1");
  return h;
}

async function postArchive<T>(path: string, file: File): Promise<T> {
  const h = authHeaders();
  h.set("Content-Type", "application/gzip");
  const res = await fetch(`${ADMIN}${path}`, { method: "POST", body: file, headers: h, credentials: "same-origin" });
  const text = await res.text();
  let body: Record<string, unknown> = {};
  try {
    body = JSON.parse(text);
  } catch {
    // non-JSON
  }
  if (!res.ok) throw new ApiError(res.status, (body.error as string) || text || `HTTP ${res.status}`, body);
  return body as T;
}

export function BackupView() {
  const q = useAdmin<{
    files: string[];
    count: number;
    luciAvailable?: boolean;
    luciInstalled?: boolean;
    luciProxyEnabled?: boolean;
  }>("/backup");
  const toast = useToastStore((s) => s.push);
  const [confirmOpen, setConfirmOpen] = useState(false);
  /** A phrase the gateway asked for that differs from the one this view shows (HTTP 428). */
  const [serverAsk, setServerAsk] = useState<{ phrase: string; message: string } | null>(null);
  const [restoring, setRestoring] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);
  const [downloading, setDownloading] = useState(false);
  const [file, setFile] = useState<File | null>(null);
  const [inspect, setInspect] = useState<Inspect | null>(null);
  const [checking, setChecking] = useState(false);
  const [rebootAsk, setRebootAsk] = useState(false);
  const [rebooting, setRebooting] = useState(false);

  async function download() {
    setDownloading(true);
    try {
      const res = await fetch(`${ADMIN}/backup/download`, { headers: authHeaders(), credentials: "same-origin", cache: "no-store" });
      if (!res.ok) throw new Error((await res.text()) || `HTTP ${res.status}`);
      const blob = await res.blob();
      const cd = res.headers.get("Content-Disposition") ?? "";
      const name = /filename="([^"]+)"/.exec(cd)?.[1] ?? "backup.tar.gz";
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = name;
      a.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 5000);
      toast("Backup downloaded", "success", `${name} · ${formatBytes(blob.size, 1)}`);
    } catch (e) {
      toast("Couldn't make the backup", "error", errText(e));
    } finally {
      setDownloading(false);
    }
  }

  async function choose(f: File | null) {
    setFile(f);
    setInspect(null);
    if (!f) return;
    if (f.size > 4 * 1024 * 1024) {
      toast("That file is too large", "error", "A backup of this gateway is smaller than 4 MB.");
      setFile(null);
      return;
    }
    setChecking(true);
    try {
      setInspect(await postArchive<Inspect>("/backup/inspect", f));
    } catch (e) {
      toast("That file is not a usable backup", "error", errText(e));
      setFile(null);
    } finally {
      setChecking(false);
    }
  }

  /** `confirm` is the phrase as the owner typed it; the gateway checks it. */
  async function restore(confirm: string) {
    if (!file || !inspect) return;
    setRestoring(true);
    try {
      await postArchive(`/backup/restore?confirm=${encodeURIComponent(confirm)}`, file);
      setConfirmOpen(false);
      setServerAsk(null);
      setFile(null);
      setInspect(null);
      if (fileRef.current) fileRef.current.value = "";
      setRebootAsk(true);
    } catch (e) {
      if (e instanceof ApiError && e.status === 428 && typeof e.data?.confirm === "string") {
        // The gateway wants a different phrase than this view knows: ask for it, typed.
        setServerAsk({ phrase: e.data.confirm, message: e.message });
        return;
      }
      setConfirmOpen(false);
      toast("Couldn't restore the backup", "error", errText(e));
    } finally {
      setRestoring(false);
    }
  }

  async function reboot() {
    setRebooting(true);
    try {
      await disruptiveFetch("reboot", "/api/v1/system/reboot", { method: "POST" }, { confirmed: true });
      useReconnectStore.getState().begin({
        title: "Restarting the gateway",
        detail: "The restored configuration takes effect after this restart, which takes about a minute.",
      });
      setRebootAsk(false);
    } catch (e) {
      if (!isCancelled(e)) toast("Couldn't restart the gateway", "error", errText(e));
    } finally {
      setRebooting(false);
    }
  }

  return (
    <section className="qm-section" aria-labelledby="cc-sys-backup">
      <CardHeader
        title={<span id="cc-sys-backup">Whole system</span>}
        subtitle="Everything the gateway's operating system (OpenWrt) keeps across upgrades: network, firewall, DHCP, the password and SSH keys, and the CellCore settings above. Take one before flashing firmware, or to clone a gateway."
      />
      <Cols ratio="even" first>
        <div>
          <h3 className="mb-1 font-semibold text-ink">Save to a file</h3>
          <p className="max-w-prose text-xs text-muted">
            Downloads a .tar.gz archive of the changed files under /etc. It contains the password hash, SSH keys and VPN secrets, so store it somewhere
            private.
          </p>
          <Button className="mt-3" variant="primary" onClick={download} loading={downloading}>
            {!downloading && <Download className="h-4 w-4" aria-hidden />}
            {downloading ? "Preparing…" : "Download the backup"}
          </Button>
          <details className="mt-4 border-t border-rule pt-2">
            <summary className="qm-hit cursor-pointer text-xs font-[550] text-ink-2">
              What is in it{q.data ? <span className="qm-fig ml-1.5 text-muted">{q.data.count} files</span> : ""}
            </summary>
            {q.isLoading ? (
              <Skeleton className="mt-2 h-24" />
            ) : q.error ? (
              <LoadError title="Couldn't load the file list" error={q.error} onRetry={() => void q.refetch()} />
            ) : (
              <ul className="qm-raw mt-2 max-h-64 overflow-auto" tabIndex={0}>
                {q.data?.files.map((f) => <li key={f}>{f}</li>)}
              </ul>
            )}
          </details>
        </div>

        <div>
          <h3 className="mb-3 font-semibold text-ink">Restore from a file</h3>
          <Steps label="Restore a system backup">
            <Step n={1} title="Choose the backup archive" state={inspect ? "done" : "current"} hint="A .tar.gz file made by this page or by sysupgrade -b. The gateway checks it before anything is written.">
              <FilePick inputRef={fileRef} accept=".tar.gz,.tgz,application/gzip" label="Choose a file" fileName={file?.name} busy={checking} onFile={(f) => void choose(f)} />
              {inspect && (
                <p className="mt-2 text-xs text-muted">
                  <span className="qm-fig text-ink-2">{inspect.entries}</span> files, <span className="qm-fig text-ink-2">{formatBytes(inspect.bytes, 1)}</span>, all under /etc.
                  {inspect.sensitive.length > 0 && (
                    <>
                      {" "}
                      <span className="qm-fig text-ink-2">{inspect.sensitive.length}</span> of them are sensitive (password, SSH keys, firewall, network).
                    </>
                  )}
                </p>
              )}
            </Step>
            <Step n={2} title="Restore, then restart" state={inspect ? "current" : "todo"} hint="Replaces the files under /etc with the archived copies. Nothing is merged and there is no undo. The settings take effect after a restart.">
              <Button variant="danger" onClick={() => setConfirmOpen(true)} disabled={!inspect || !file}>
                Restore this backup…
              </Button>
            </Step>
          </Steps>
          <p className="mt-4 border-t border-rule pt-3 text-xs text-muted">
            This page does not flash system images. To change the modem firmware use{" "}
            <a href="#/system/ota" className="qm-link">
              System, Updates
            </a>
            .
          </p>
        </div>
      </Cols>

      {q.data?.luciAvailable === true ? (
        <div className="mt-6 flex flex-wrap items-center gap-x-4 gap-y-2 border-t border-rule pt-3">
          <p className="min-w-0 flex-1 text-xs text-muted">
            <span className="font-[550] text-ink-2">LuCI, the older OpenWrt console,</span> still runs behind CellCore for anything not covered here. It has
            its own sign-in and edits the same configuration files.
          </p>
          <a href="/cgi-bin/luci" target="_blank" rel="noopener" className="qm-btn qm-btn-sm">
            Open LuCI <ExternalLink className="h-3.5 w-3.5" aria-hidden />
          </a>
        </div>
      ) : q.data?.luciInstalled && !q.data?.luciProxyEnabled ? (
        <p className="mt-6 border-t border-rule pt-3 text-xs text-muted">
          LuCI, the older OpenWrt console, is installed but not reachable through CellCore. To allow it, start the service with <Mono>CELLCORE_ENABLE_LUCI_PROXY=1</Mono>.
        </p>
      ) : null}

      <ConfirmDialog
        open={confirmOpen}
        onClose={() => {
          setConfirmOpen(false);
          setServerAsk(null);
        }}
        title="Restore this backup?"
        phrase={serverAsk?.phrase ?? RESTORE_PHRASE}
        phraseReason={serverAsk?.message}
        confirmLabel="Restore the backup"
        busy={restoring}
        onConfirm={(typed) => void restore(typed)}
      >
        <p>
          {inspect?.entries} files from <b className="break-all">{file?.name}</b> are written over /etc. This replaces the password, the SSH keys, and the firewall,
          network and CellCore settings with the archived copies. It cannot be undone.
        </p>
        {inspect && inspect.sensitive.length > 0 && (
          <p className="text-xs text-ink-2">
            Sensitive files in it: <Mono>{inspect.sensitive.slice(0, 8).join(", ")}</Mono>
            {inspect.sensitive.length > 8 ? ` and ${inspect.sensitive.length - 8} more` : ""}
          </p>
        )}
        <Callout tone="warn" title="You may be signed out">
          If the archive holds a different password, sign in with that one after the restart.
        </Callout>
      </ConfirmDialog>

      <Modal open={rebootAsk} onClose={() => !rebooting && setRebootAsk(false)} title="Backup restored. Restart now?">
        <FailoverWarning action="Restarting" />
        <p className="mt-3">Most restored settings take effect only after a restart. The cellular link is down for about a minute.</p>
        <DialogFooter>
          <Button onClick={() => setRebootAsk(false)} disabled={rebooting}>
            Later
          </Button>
          <Button variant="danger" onClick={reboot} loading={rebooting}>
            Restart now
          </Button>
        </DialogFooter>
      </Modal>
    </section>
  );
}
