import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, Download, Upload } from "lucide-react";
import {
  applyConfigBackup,
  exportConfigBackup,
  previewConfigBackup,
  type ConfigBackupPreviewResponse,
} from "@/lib/api";
import { StatusPill } from "@/components/shell/OrbitalPrimitives";
import { useReconnectStore } from "@/stores/reconnect-store";
import { useToastStore } from "@/stores/toast-store";

export function AdminBackupPanel() {
  const qc = useQueryClient();
  const push = useToastStore((st) => st.push);
  const [busy, setBusy] = useState<string | null>(null);
  const [includeIds, setIncludeIds] = useState(false);
  const [bundleJson, setBundleJson] = useState("");
  const [bundleParsed, setBundleParsed] = useState<unknown>(null);
  const [diffPreview, setDiffPreview] = useState<ConfigBackupPreviewResponse | null>(null);
  const [selItems, setSelItems] = useState<string[]>([]);

  async function onUploadBundle(file: File | undefined) {
    if (!file) return;
    setBusy("preview-bak");
    try {
      const text = await file.text();
      const parsed = JSON.parse(text) as unknown;
      const preview = await previewConfigBackup(text);
      setBundleJson(text);
      setBundleParsed(parsed);
      setDiffPreview(preview);
      setSelItems(preview.items.filter((i) => i.present && i.changed && !i.isRadio).map((i) => i.id));
      push("Bundle validated and diffed", "success");
    } catch (e) {
      push("Bundle preview failed", "error", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="space-y-4 text-xs">
      <div className="space-y-2 rounded-xl border border-rule bg-fill/50 p-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="font-semibold text-ink">Export Declarative JSON Bundle</span>
          <button
            type="button"
            disabled={busy != null}
            onClick={async () => {
              setBusy("dl-bak");
              try {
                const blob = await exportConfigBackup(includeIds);
                const url = URL.createObjectURL(blob);
                const a = document.createElement("a");
                a.href = url;
                a.download = `cellcore-config-${Date.now()}.json`;
                a.click();
                URL.revokeObjectURL(url);
                push("JSON config bundle exported", "success");
              } catch (e) {
                push("Export failed", "error", e instanceof Error ? e.message : String(e));
              } finally {
                setBusy(null);
              }
            }}
            className="og-btn og-btn-primary og-btn-sm"
          >
            <Download className="h-3.5 w-3.5" aria-hidden /> Export JSON
          </button>
        </div>
        <label className="flex items-center gap-2 text-ink-2">
          <input type="checkbox" checked={includeIds} onChange={(e) => setIncludeIds(e.target.checked)} />
          Include SIM ICCID/IMEI identifiers in profile export (credentials are never exported)
        </label>
      </div>

      <div className="space-y-2.5 rounded-xl border border-rule p-3">
        <div className="flex items-center gap-1.5 font-semibold text-ink">
          <Upload className="h-3.5 w-3.5 text-accent" aria-hidden /> Dry-Run Diff Preview &amp; Selective Restore
        </div>
        <input
          type="file"
          accept=".json,application/json"
          onChange={(e) => void onUploadBundle(e.target.files?.[0])}
          className="og-input"
        />
        {diffPreview && (
          <div className="space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-fill/60 px-2.5 py-1.5 font-mono text-[11px]">
              <span>
                v{diffPreview.bundle.appVersion} · {diffPreview.bundle.profiles} profiles
              </span>
              <StatusPill tone={diffPreview.failoverActive ? "warn" : "good"}>
                {diffPreview.failoverActive ? "Failover Active (Restore Blocked)" : "Ready"}
              </StatusPill>
            </div>
            {diffPreview.failoverActive && (
              <div className="flex items-center gap-2 rounded-lg border border-warn/50 bg-warn-soft p-2 text-warn-ink">
                <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden />
                Restore is refused while WAN failover is active.
              </div>
            )}
            <div className="max-h-56 space-y-1 overflow-y-auto">
              {diffPreview.items.map((item) => {
                const checked = selItems.includes(item.id);
                return (
                  <label key={item.id} className="flex items-start justify-between gap-2 rounded-lg border border-rule px-2.5 py-1.5">
                    <div className="flex items-start gap-2">
                      <input
                        type="checkbox"
                        disabled={!item.present}
                        checked={checked}
                        onChange={() =>
                          setSelItems((prev) => (prev.includes(item.id) ? prev.filter((x) => x !== item.id) : [...prev, item.id]))
                        }
                      />
                      <div>
                        <div className="font-medium text-ink">
                          {item.label} {item.isRadio && <StatusPill tone="warn" mono>Radio</StatusPill>}
                        </div>
                        <div className="text-[11px] text-muted">{item.summary}</div>
                      </div>
                    </div>
                    <StatusPill tone={item.changed ? "accent" : "neutral"}>{item.changed ? "Diff" : "Same"}</StatusPill>
                  </label>
                );
              })}
            </div>
            <div className="flex justify-end">
              <button
                type="button"
                disabled={busy != null || selItems.length === 0 || !bundleJson || diffPreview.failoverActive}
                onClick={async () => {
                  setBusy("apply-bak");
                  try {
                    await applyConfigBackup({ bundle: bundleParsed, items: selItems });
                    if (selItems.some((id) => id.startsWith("radio.") || id === "network" || id === "dataplane")) {
                      useReconnectStore.getState().begin({
                        title: "Applying restored configuration",
                        detail: "Reconciling restored network and radio sections.",
                      });
                    }
                    push(`Restored ${selItems.length} section(s)`, "success");
                    for (const k of [["sys-settings"], ["dataplane-firewall"], ["dataplane-lan"]]) {
                      void qc.invalidateQueries({ queryKey: k });
                    }
                  } catch (e) {
                    push("Restore failed", "error", e instanceof Error ? e.message : String(e));
                  } finally {
                    setBusy(null);
                  }
                }}
                className="og-btn og-btn-danger og-btn-sm"
              >
                Apply {selItems.length} Selected Section(s)
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
