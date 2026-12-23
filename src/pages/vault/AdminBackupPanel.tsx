import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Download } from "lucide-react";
import { ApiError, applyConfigBackup, exportConfigBackup, previewConfigBackup, type ConfigBackupApplyResponse, type ConfigBackupDiffItem, type ConfigBackupPreviewResponse } from "@/lib/api";
import { formatDateTime, NO_DATA } from "@/lib/format";
import { Callout } from "@/components/ui";
import { StatusPill } from "@/components/shell/OrbitalPrimitives";
import { useReconnectStore } from "@/stores/reconnect-store";
import { Check, INLINE, Info, ServerConfirm, errText, useAction } from "./form";

const MAX_BYTES = 128 * 1024;

const show = (v: unknown): string => {
  if (v == null || v === "") return NO_DATA;
  if (typeof v === "boolean") return v ? "on" : "off";
  if (Array.isArray(v) && v.every((x) => typeof x !== "object")) return v.length ? v.join(", ") : "none";
  return typeof v === "object" ? JSON.stringify(v) : String(v);
};

interface Loaded {
  text: string;
  preview: ConfigBackupPreviewResponse;
}

export function AdminBackupPanel() {
  const qc = useQueryClient();
  const action = useAction();
  const { act, busy } = action;
  const [identifiers, setIdentifiers] = useState(false);
  const [secrets, setSecrets] = useState(false);
  const [loaded, setLoaded] = useState<Loaded | null>(null);
  const [selected, setSelected] = useState<string[]>([]);
  const [problems, setProblems] = useState<{ title: string; list: string[] } | null>(null);
  const [outcome, setOutcome] = useState<ConfigBackupApplyResponse | null>(null);

  const download = () =>
    void act(
      "export",
      async () => {
        const url = URL.createObjectURL(await exportConfigBackup(identifiers, secrets));
        const a = document.createElement("a");
        a.href = url;
        a.download = `cellcore-config-${new Date().toISOString().slice(0, 10)}${secrets ? "-with-keys" : ""}.json`;
        a.click();
        URL.revokeObjectURL(url);
      },
      { ok: "Settings file saved", fail: "Export failed" }
    );

  const preview = async (text: string) => {
    clear();
    await act(
      "preview",
      async () => {
        try {
          JSON.parse(text);
        } catch {
          throw new Error("This is not a JSON settings file.");
        }
        try {
          const res = await previewConfigBackup(text);
          setLoaded({ text, preview: res });
          setSelected(res.items.filter((i) => i.applicable && i.defaultSelected).map((i) => i.id));
        } catch (e) {
          const list = e instanceof ApiError && Array.isArray(e.data?.errors) ? e.data.errors.map(String) : [];
          setProblems({ title: errText(e), list });
          throw e;
        }
      },
      { fail: "The settings file was rejected" }
    );
  };
  const clear = () => {
    setProblems(null);
    setOutcome(null);
    setLoaded(null);
    action.cancelAsk();
  };

  const pickFile = async (file: File | undefined) => {
    if (!file) return;
    if (file.size > MAX_BYTES) {
      clear();
      setProblems({ title: "This file is too large to be a settings file (128 KiB at most).", list: [] });
      return;
    }
    await preview(await file.text());
  };

  const items = loaded?.preview.items ?? [];
  const labelOf = (id: string) => items.find((i) => i.id === id)?.label ?? id;
  const radioSelected = items.some((i) => i.radio && selected.includes(i.id));
  const toggle = (id: string) => {
    action.cancelAsk();
    setSelected((p) => (p.includes(id) ? p.filter((x) => x !== id) : [...p, id]));
  };

  const restore = () =>
    void act(
      "restore",
      async (confirm) => {
        if (!loaded) return;
        try {
          const res = await applyConfigBackup({ bundle: JSON.parse(loaded.text) as unknown, items: selected, ...(confirm ? { confirm } : {}) }, INLINE);
          // 207 is a 2xx answer: some sections failed or were skipped, so read the results.
          setOutcome(res);
        } catch (e) {
          // Restoring the LAN or radio settings can take this connection down before the answer arrives.
          if (!(e instanceof ApiError) && (radioSelected || selected.includes("network"))) {
            useReconnectStore.getState().begin({ title: "Restoring settings", detail: "The connection dropped while the settings were applied. Open Backup and restore again to check the result.", alreadyDown: true });
            return;
          }
          throw e;
        }
        await qc.invalidateQueries();
      },
      { fail: "Nothing was restored" }
    );

  const failed = outcome?.results.filter((r) => !r.ok) ?? [];

  return (
    <div className="space-y-4 text-xs">
      <div className="space-y-3 rounded-xl border border-rule bg-fill/50 p-3">
        <div className="font-semibold text-ink">Save the settings to a file</div>
        <p className="text-ink-2">
          Never included: passwords, API tokens, two-step verification, SSH settings and keys, certificate settings, and Tailscale, WARP and Cloudflare Tunnel. Set these up again
          after a restore. Your home position from antenna aiming is included. The file is not encrypted.
        </p>
        <Check label="Include SIM identifiers (ICCID)" hint="Needed to match connection profiles on another device." checked={identifiers} onChange={setIdentifiers} />
        <Check label="Include WireGuard keys, alert receivers and the OpenCelliD key" hint="Receivers are the webhook and ntfy addresses with their tokens. Without this all of these stay as they are when you restore." checked={secrets} onChange={setSecrets} />
        {secrets && (
          <Callout tone="bad" title="The file will contain WireGuard keys and the addresses and tokens alerts go to">
            Anyone with the file can join your tunnels as this gateway. Store it encrypted and delete copies you do not need.
          </Callout>
        )}
        <div className="flex justify-end">
          <button type="button" disabled={busy != null} onClick={download} className={`og-btn og-btn-sm ${secrets ? "og-btn-danger" : "og-btn-primary"}`}>
            <Download className="h-3.5 w-3.5" aria-hidden /> {secrets ? "Export with keys" : "Export"}
          </button>
        </div>
      </div>

      <div className="space-y-3 rounded-xl border border-rule p-3">
        <div className="font-semibold text-ink">Restore from a file</div>
        <label className="block space-y-1">
          <span className="text-muted">Settings file</span>
          <input
            type="file"
            accept=".json,application/json"
            disabled={busy != null}
            onChange={(e) => {
              void pickFile(e.target.files?.[0]);
              e.target.value = "";
            }}
            className="og-input"
          />
        </label>
        {busy === "preview" && <p role="status" className="text-muted">Comparing with the current settings…</p>}
        {problems && (
          <Callout tone="bad" title={problems.title}>
            {problems.list.map((p) => <div key={p}>{p}</div>)}
          </Callout>
        )}

        {loaded && (
          <>
            <Info
              rows={[
                ["Saved", formatDateTime(loaded.preview.bundle.createdAt)],
                ["From version", loaded.preview.bundle.appVersion],
                ["Connection profiles", loaded.preview.bundle.profiles],
                ["SIM identifiers", loaded.preview.bundle.includesIdentifiers ? "Included" : "Not included"],
              ]}
            />
            {loaded.preview.failoverActive && (
              <Callout tone="warn" title="Restore is not possible right now" action={<button type="button" disabled={busy != null} onClick={() => void preview(loaded.text)} className="og-btn og-btn-sm">Check again</button>}>
                Your network is using this gateway as its backup connection. Restore after it switches back.
              </Callout>
            )}
            <ul className="space-y-1.5">
              {items.map((i) => <Section key={i.id} item={i} checked={selected.includes(i.id)} onToggle={() => toggle(i.id)} />)}
            </ul>
            {radioSelected && <Callout tone="warn" title="The cellular link may drop">Radio sections are applied last. If one fails, the remaining ones are skipped.</Callout>}
            <div className="flex justify-end">
              <button type="button" disabled={busy != null || selected.length === 0 || loaded.preview.failoverActive} onClick={restore} className="og-btn og-btn-danger og-btn-sm">
                {busy === "restore" ? "Restoring…" : `Restore ${selected.length} section${selected.length === 1 ? "" : "s"}`}
              </button>
            </div>
            <ServerConfirm action={action} forKey="restore" confirmLabel="Restore" />
          </>
        )}

        {outcome && (
          <div role="status" className="space-y-2">
            <Callout
              tone={failed.length === 0 ? "good" : failed.length === outcome.results.length ? "bad" : "warn"}
              title={failed.length === 0 ? "Everything was restored" : failed.length === outcome.results.length ? "Nothing was restored" : `${outcome.results.length - failed.length} of ${outcome.results.length} sections were restored`}
            />
            <ul className="space-y-1">
              {outcome.results.map((r) => (
                <li key={r.id} className="flex items-start justify-between gap-2 rounded-lg border border-rule px-2.5 py-1.5">
                  <div className="min-w-0">
                    <div className="font-medium text-ink">{labelOf(r.id)}</div>
                    <div className="break-words text-[11px] text-muted">{r.message}</div>
                  </div>
                  <StatusPill tone={r.ok ? "good" : r.message.startsWith("skipped") ? "warn" : "bad"}>{r.ok ? "Restored" : r.message.startsWith("skipped") ? "Skipped" : "Failed"}</StatusPill>
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>
    </div>
  );
}

function Section({ item, checked, onToggle }: { item: ConfigBackupDiffItem; checked: boolean; onToggle: () => void }) {
  const n = item.changes.length;
  return (
    <li className="rounded-lg border border-rule px-2.5 py-2">
      <div className="flex items-start justify-between gap-2">
        <Check label={item.label} checked={checked} disabled={!item.applicable} onChange={onToggle} hint={item.note ?? undefined} />
        <span className="flex shrink-0 flex-wrap justify-end gap-1">
          {item.radio && <StatusPill tone="warn">Radio</StatusPill>}
          <StatusPill tone={!item.applicable ? "neutral" : n ? "accent" : "neutral"}>
            {!item.applicable ? "Not in file" : n ? `${n >= 64 ? "64 or more" : n} change${n === 1 ? "" : "s"}` : "Same"}
          </StatusPill>
        </span>
      </div>
      {n > 0 && (
        <details className="mt-1.5 pl-6">
          <summary className="cursor-pointer text-[11px] text-muted">Show changes<span className="sr-only"> in {item.label}</span></summary>
          <dl className="mt-1 max-h-48 space-y-1 overflow-y-auto text-[11px]" tabIndex={0} aria-label={`Changes in ${item.label}`}>
            {item.changes.map((c) => (
              <div key={c.field}>
                <dt className="break-all font-mono text-ink-2">{c.field}</dt>
                <dd className="break-all font-mono text-muted">{show(c.from)} → <span className="text-ink">{show(c.to)}</span></dd>
              </div>
            ))}
          </dl>
        </details>
      )}
    </li>
  );
}
