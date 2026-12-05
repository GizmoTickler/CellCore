import { useRef, useState } from "react";
import { ArrowRight, Download } from "lucide-react";
import { ApiError, apiFetch } from "../../lib/api";
import { Badge, Button, Callout, CardHeader, Cols, Field, StateWord, Switch } from "../../components/ui";
import { useFailoverActive } from "../../components/obs";
import { useToastStore } from "../../stores/toast-store";
import { ConfirmDialog, FilePick, Mono, errText } from "../admin/shared";
import { Step, Steps } from "./parts";
import { formatDateTime } from "../../lib/format";

/** The phrase the gateway asks for before it restores anything. */
const RESTORE_PHRASE = "RESTORE";

const BASE = "/api/v1/system/config-backup";
const MAX_BYTES = 128 * 1024;

interface Change {
  field: string;
  from: unknown;
  to: unknown;
}

interface ItemPreview {
  id: string;
  label: string;
  radio: boolean;
  defaultSelected: boolean;
  applicable: boolean;
  changes: Change[];
  note: string | null;
}

interface Preview {
  bundle: { createdAt: number; appVersion: string; includesIdentifiers: boolean; hasRadio: boolean; hasDataplane?: boolean; profiles: number };
  failoverActive: boolean;
  items: ItemPreview[];
}

interface ItemResult {
  id: string;
  ok: boolean;
  message: string;
}

function show(v: unknown): string {
  if (v === null || v === undefined) return "—";
  if (typeof v === "string") return v === "" ? "(empty)" : v;
  return JSON.stringify(v);
}

function ItemRow({ item, checked, onToggle }: { item: ItemPreview; checked: boolean; onToggle: (v: boolean) => void }) {
  const [open, setOpen] = useState(false);
  const n = item.changes.length;
  return (
    <li className="border-b border-rule py-2.5">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-[550] text-ink">{item.label}</span>
            {!item.applicable ? (
              <Badge>Not in the file</Badge>
            ) : n === 0 ? (
              <Badge>Same as now</Badge>
            ) : (
              <Badge variant={item.radio ? "warning" : "info"}>
                {n} change{n === 1 ? "" : "s"}
              </Badge>
            )}
          </div>
          {item.note && <p className="mt-1 text-xs text-warn-ink">{item.note}</p>}
          {n > 0 && (
            <button type="button" className="qm-link qm-hit mt-1 text-xs" onClick={() => setOpen((x) => !x)} aria-expanded={open}>
              {open ? "Hide the changes" : "Show the changes"}
            </button>
          )}
        </div>
        <Switch checked={checked} onChange={onToggle} disabled={!item.applicable} ariaLabel={`Restore ${item.label}`} />
      </div>
      {open && n > 0 && (
        <ul className="mt-2 space-y-1.5 rounded-ctl bg-fill p-2.5">
          {item.changes.map((c) => (
            <li key={c.field} className="grid gap-x-3 gap-y-0.5 text-xs sm:grid-cols-[minmax(0,12rem)_1fr]">
              <Mono className="text-muted">{c.field}</Mono>
              <span className="flex min-w-0 flex-wrap items-center gap-1.5">
                <Mono className="text-muted line-through decoration-1">{show(c.from)}</Mono>
                <ArrowRight className="h-3 w-3 shrink-0 text-muted" aria-label="becomes" />
                <Mono className="text-ink">{show(c.to)}</Mono>
              </span>
            </li>
          ))}
        </ul>
      )}
    </li>
  );
}

export function ConfigBackupView() {
  const toast = useToastStore((s) => s.push);
  const [confirmOpen, setConfirmOpen] = useState(false);
  /** A phrase the gateway asked for that differs from the one this view shows (HTTP 428). */
  const [serverAsk, setServerAsk] = useState<{ phrase: string; message: string } | null>(null);
  const [applying, setApplying] = useState(false);
  const failoverLive = useFailoverActive();
  const fileRef = useRef<HTMLInputElement>(null);
  const [identifiers, setIdentifiers] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [bundle, setBundle] = useState<{ name: string; json: unknown } | null>(null);
  const [preview, setPreview] = useState<Preview | null>(null);
  const [checking, setChecking] = useState(false);
  const [selected, setSelected] = useState<Record<string, boolean>>({});
  const [results, setResults] = useState<ItemResult[] | null>(null);

  async function exportBundle() {
    setExporting(true);
    try {
      const b = await apiFetch<{ createdAt: number; radio?: unknown }>(`${BASE}/export${identifiers ? "?identifiers=1" : ""}`);
      const blob = new Blob([JSON.stringify(b, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `cellcore-config-${b.createdAt}.json`;
      a.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 5000);
      toast("Settings file downloaded", "success", b.radio ? "It includes the current radio settings." : "The modem did not answer, so the radio settings are not in it.");
    } catch (e) {
      toast("Couldn't make the settings file", "error", errText(e));
    } finally {
      setExporting(false);
    }
  }

  function reset() {
    setBundle(null);
    setPreview(null);
    setSelected({});
    if (fileRef.current) fileRef.current.value = "";
  }

  async function choose(f: File | null) {
    setPreview(null);
    setResults(null);
    setBundle(null);
    if (!f) return;
    if (f.size > MAX_BYTES) {
      toast("That file is too large", "error", "A settings file is smaller than 128 KB.");
      reset();
      return;
    }
    setChecking(true);
    try {
      const text = await f.text();
      let json: unknown;
      try {
        json = JSON.parse(text);
      } catch {
        throw new Error("This is not a settings file (it is not JSON).");
      }
      const p = await apiFetch<Preview>(`${BASE}/preview`, { method: "POST", body: text });
      setBundle({ name: f.name, json });
      setPreview(p);
      setSelected(Object.fromEntries(p.items.map((i) => [i.id, i.defaultSelected])));
    } catch (e) {
      const errs = e instanceof ApiError && Array.isArray(e.data?.errors) ? (e.data?.errors as string[]) : [];
      toast("Couldn't read that settings file", "error", errs.length ? errs.slice(0, 3).join("; ") : errText(e));
      reset();
    } finally {
      setChecking(false);
    }
  }

  const items = preview?.items ?? [];
  const chosen = items.filter((i) => selected[i.id] && i.applicable);
  const chosenRadio = chosen.filter((i) => i.radio);
  const blocked = failoverLive || Boolean(preview?.failoverActive);

  /** `confirm` is the phrase as the owner typed it; the gateway checks it. */
  async function apply(confirm: string) {
    if (!bundle || chosen.length === 0) return;
    setApplying(true);
    try {
      const res = await apiFetch<{ status: string; results: ItemResult[] }>(`${BASE}/apply`, {
        method: "POST",
        body: JSON.stringify({ bundle: bundle.json, items: chosen.map((i) => i.id), confirm }),
      });
      setConfirmOpen(false);
      setServerAsk(null);
      setResults(res.results);
      const failed = res.results.filter((r) => !r.ok).length;
      toast(failed ? "Restore finished, with errors" : "Settings restored", failed ? "error" : "success", failed ? `${failed} of ${res.results.length} items could not be restored. See the list.` : undefined);
      reset();
    } catch (e) {
      if (e instanceof ApiError && e.status === 428 && typeof e.data?.confirm === "string") {
        // The gateway wants a different phrase than this view knows: ask for it, typed.
        setServerAsk({ phrase: e.data.confirm, message: e.message });
        return;
      }
      setConfirmOpen(false);
      toast("Couldn't restore the settings", "error", errText(e));
    } finally {
      setApplying(false);
    }
  }

  const group = (radio: boolean) => items.filter((i) => i.radio === radio);
  const toggle = (id: string) => (v: boolean) => setSelected((s) => ({ ...s, [id]: v }));

  return (
    <section className="qm-section" aria-labelledby="cc-cfg-backup">
      <CardHeader
        title={<span id="cc-cfg-backup">CellCore settings</span>}
        subtitle="The settings of this console and the modem: units, alerts, the data plan, connection profiles, bands and locks. Use it to move a setup to another gateway or to go back after an experiment."
      />
      <Cols ratio="even" first>
        <div>
          <h3 className="mb-1 font-semibold text-ink">Save to a file</h3>
          <p className="max-w-prose text-xs text-muted">
            Downloads one JSON file with the settings as they are now, including the radio settings read from the modem. It never contains the email
            password, API tokens, sign-in sessions or the modem's factory calibration.
          </p>
          <div className="mt-2 border-t border-rule">
            <Field label="Include the SIM and device numbers" hint="ICCID and IMEI inside connection profiles. Needed to restore profiles on a different gateway. Keep such a file private.">
              <Switch checked={identifiers} onChange={setIdentifiers} ariaLabel="Include the SIM and device numbers" />
            </Field>
          </div>
          <Button className="mt-3" variant="primary" onClick={exportBundle} loading={exporting}>
            {!exporting && <Download className="h-4 w-4" aria-hidden />}
            {exporting ? "Reading the modem…" : "Download the settings file"}
          </Button>
        </div>

        <div>
          <h3 className="mb-3 font-semibold text-ink">Restore from a file</h3>
          <Steps label="Restore settings from a file">
            <Step n={1} title="Choose the settings file" state={preview ? "done" : "current"} hint="Nothing changes yet. The gateway only compares the file with the current settings.">
              <FilePick inputRef={fileRef} accept=".json,application/json" label="Choose a file" fileName={bundle?.name} busy={checking} onFile={(f) => void choose(f)} />
              {preview && (
                <p className="mt-2 text-xs text-muted">
                  Saved {formatDateTime(preview.bundle.createdAt)} by version <span className="qm-fig">{preview.bundle.appVersion}</span>.{" "}
                  {preview.bundle.profiles} connection profile{preview.bundle.profiles === 1 ? "" : "s"}
                  {preview.bundle.includesIdentifiers ? " with SIM numbers" : " without SIM numbers"}
                  {preview.bundle.hasRadio ? ", radio settings included." : ", no radio settings."}
                </p>
              )}
            </Step>
            <Step n={2} title="Pick what to restore" state={preview ? "current" : "todo"} hint={preview ? undefined : "The list of differences appears here once a file is chosen."}>
              {preview && (
                <>
                  <h4 className="qm-eyebrow">Settings</h4>
                  <ul className="mt-1 border-t border-rule">
                    {group(false).map((i) => (
                      <ItemRow key={i.id} item={i} checked={Boolean(selected[i.id])} onToggle={toggle(i.id)} />
                    ))}
                  </ul>
                  {group(true).length > 0 && (
                    <>
                      <h4 className="qm-eyebrow mt-4">Radio</h4>
                      <p className="mt-1 text-xs text-muted">Off unless you turn them on. They change how the modem connects, are applied last, and the cellular link can drop while they apply.</p>
                      <ul className="mt-1 border-t border-rule">
                        {group(true).map((i) => (
                          <ItemRow key={i.id} item={i} checked={Boolean(selected[i.id])} onToggle={toggle(i.id)} />
                        ))}
                      </ul>
                    </>
                  )}
                </>
              )}
            </Step>
            <Step n={3} title="Restore" state={preview ? "current" : "todo"} hint={preview ? "The chosen items replace the current settings. There is no undo, so save the current settings to a file first if you are unsure." : undefined}>
              {preview && (
                <>
                  {blocked && (
                    <Callout tone="warn" className="mb-3" title="The internet is running on this modem right now">
                      Restoring is refused while the connection depends on the cellular link. Try again once the main connection is back.
                    </Callout>
                  )}
                  <div className="flex flex-wrap gap-2">
                    <Button variant={chosenRadio.length ? "danger" : "primary"} onClick={() => setConfirmOpen(true)} disabled={chosen.length === 0 || blocked}>
                      Restore {chosen.length} item{chosen.length === 1 ? "" : "s"}…
                    </Button>
                    <Button variant="ghost" onClick={reset}>
                      Cancel
                    </Button>
                  </div>
                </>
              )}
            </Step>
          </Steps>

          {results && (
            <div className="mt-4" aria-live="polite">
              <h4 className="qm-eyebrow">Result of the last restore</h4>
              <ul className="mt-1 border-t border-rule">
                {results.map((r) => (
                  <li key={r.id} className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5 border-b border-rule py-2 text-xs">
                    <StateWord tone={r.ok ? "good" : "bad"}>{r.ok ? "Restored" : "Failed"}</StateWord>
                    <Mono className="text-ink">{r.id}</Mono>
                    <span className="min-w-0 text-muted">{r.message}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      </Cols>

      <ConfirmDialog
        open={confirmOpen}
        onClose={() => {
          setConfirmOpen(false);
          setServerAsk(null);
        }}
        title="Restore these settings?"
        phrase={serverAsk?.phrase ?? RESTORE_PHRASE}
        phraseReason={serverAsk?.message}
        confirmLabel={`Restore ${chosen.length} item${chosen.length === 1 ? "" : "s"}`}
        busy={applying}
        onConfirm={(typed) => void apply(typed)}
      >
        <p>
          {chosen.length} item{chosen.length === 1 ? "" : "s"} from <b className="break-all">{bundle?.name}</b> replace the current settings. This cannot be undone.
        </p>
        <ul className="list-disc pl-5 text-xs text-ink-2">
          {chosen.map((i) => (
            <li key={i.id}>{i.label}</li>
          ))}
        </ul>
        {chosenRadio.length > 0 && (
          <Callout tone="warn" title="The cellular link can drop">
            {chosenRadio.map((i) => i.label).join(", ")} change how the modem connects. It reconnects by itself, usually within a minute.
          </Callout>
        )}
      </ConfirmDialog>
    </section>
  );
}
