import { RefreshCw } from "lucide-react";
import { formatBinaryBytes } from "../../lib/utils";
import { Button, Callout, Card, CardHeader, Cols, EmptyState, Field, KV, KVGrid, Meter, Skeleton, StateWord, Switch, type Tone } from "../../components/ui";
import type { SystemController } from "./useSystemController";

function loadTone(pct: number): Tone {
  return pct >= 85 ? "bad" : pct >= 60 ? "warn" : "muted";
}

function ago(ts: number | undefined): string | null {
  if (!ts) return null;
  const ms = ts < 1e12 ? ts * 1000 : ts;
  const s = Math.max(0, Math.round((Date.now() - ms) / 1000));
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return new Date(ms).toLocaleString();
}

/** A share of a limit: the figure, what it is out of, a bar and one line of context. */
function Gauge({ label, value, of, pct, sub }: { label: string; value: string; of: string; pct: number; sub: string }) {
  return (
    <div className="min-w-0">
      <div className="text-xs text-muted">{label}</div>
      <div className="mt-1.5 flex flex-wrap items-baseline gap-x-2">
        <span className="qm-fig qm-fig-md text-ink">{value}</span>
        <span className="qm-fig text-xs text-muted">of {of}</span>
      </div>
      <Meter className="mt-3" pct={pct} tone={loadTone(pct)} label={`${label}: ${Math.round(pct)}% used`} />
      <div className="mt-2 text-xs text-muted">{sub}</div>
    </div>
  );
}

export function InternalsView({ ctl }: { ctl: SystemController }) {
  const it = ctl.internals;
  const loading = !it && ctl.internalsQuery.isLoading;

  const ctCount = it?.conntrackCount ?? 0;
  const ctMax = it?.conntrackMax ?? 32768;
  const ctPct = ctMax > 0 ? (ctCount / ctMax) * 100 : 0;

  const flashTotal = it?.usrdataTotalBytes ?? 0;
  const flashUsed = it?.usrdataUsedBytes ?? 0;
  const flashPct = flashTotal > 0 ? (flashUsed / flashTotal) * 100 : 0;

  const aspm = it?.pcieAspm?.includes("[performance]") ? "performance" : it?.pcieAspm || "—";
  const usbBound = Boolean(it?.usbUdc && it.usbUdc !== "none");
  const report = ctl.activeReport;
  const running = ctl.busy === "reconcile";

  return (
    <>
      <Cols first>
        <section aria-labelledby="qm-int-res">
          <div className="qm-sec-h">
            <h2 id="qm-int-res" className="qm-eyebrow">
              Resources
            </h2>
            <div className="qm-meta">Updated every 5 s</div>
          </div>
          {loading ? (
            <div className="grid gap-8 sm:grid-cols-2">
              <Skeleton className="h-24" />
              <Skeleton className="h-24" />
            </div>
          ) : (
            <div className="grid gap-x-8 gap-y-6 sm:grid-cols-2">
              <Gauge
                label="Connections being tracked"
                value={ctCount.toLocaleString()}
                of={ctMax.toLocaleString()}
                pct={ctPct}
                sub={`${ctPct.toFixed(1)}% of the table · ${it?.conntrackHashsize ?? "—"} hash buckets`}
              />
              {flashTotal > 0 ? (
                <Gauge
                  label="Storage, /usrdata"
                  value={formatBinaryBytes(flashUsed)}
                  of={formatBinaryBytes(flashTotal)}
                  pct={flashPct}
                  sub={`${flashPct.toFixed(0)}% used · ${formatBinaryBytes(it?.usrdataAvailBytes ?? flashTotal - flashUsed)} free`}
                />
              ) : (
                <div>
                  <div className="text-xs text-muted">Storage, /usrdata</div>
                  <div className="mt-1.5 font-[550] text-ink">Mounted</div>
                  <div className="mt-1 text-xs text-muted">The size was not reported.</div>
                </div>
              )}
            </div>
          )}

          <KVGrid cols={2} flush className="mt-6 border-t border-rule">
            <KV label="Multi-WAN routing" text>
              <StateWord tone={it?.mwan3Running ? "good" : "muted"}>{it?.mwan3Running ? "Running" : "Not running"}</StateWord>
            </KV>
            <KV label="Ethernet link">{it?.ethSpeed ?? "—"}</KV>
            <KV label="PCIe power saving">{aspm}</KV>
            <KV label="Auto-sleep">{it?.autosleep || "—"}</KV>
            <KV label="Firmware slot">{it?.bootSlot === "_b" ? "B" : "A"}</KV>
            <KV label="USB controller">{it?.usbController || "—"}</KV>
          </KVGrid>
        </section>

        <section aria-labelledby="qm-int-rec">
          <div className="qm-sec-h">
            <h2 id="qm-int-rec" className="qm-eyebrow">
              Start-up settings
            </h2>
            <div className="qm-meta">{report && ago(report.timestamp) ? `Last run ${ago(report.timestamp)}` : ""}</div>
          </div>
          <p className="max-w-prose text-xs text-muted">
            At every start CellCore re-applies the kernel, power and USB settings the gateway needs. Run it again after changing something by hand to put those settings back.
          </p>
          <Button className="mt-3" onClick={ctl.triggerReconcile} loading={running}>
            {!running && <RefreshCw className="h-4 w-4" aria-hidden />}
            {running ? "Applying…" : "Apply again now"}
          </Button>

          {report ? (
            <div className="mt-4 space-y-3">
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                <StateWord tone={report.warnings.length > 0 ? "warn" : "good"}>
                  {report.warnings.length > 0 ? `${report.warnings.length} ${report.warnings.length === 1 ? "warning" : "warnings"}` : "Applied without warnings"}
                </StateWord>
                <span className="text-xs text-muted">
                  {report.actions.length} {report.actions.length === 1 ? "setting" : "settings"} applied
                </span>
              </div>
              {report.warnings.length > 0 && (
                <Callout tone="warn" title="Some settings could not be applied">
                  <ul className="list-disc space-y-0.5 pl-4">
                    {report.warnings.map((w, i) => (
                      <li key={i} className="break-words">
                        {w}
                      </li>
                    ))}
                  </ul>
                </Callout>
              )}
              {report.actions.length > 0 ? (
                <ul className="qm-raw max-h-80 overflow-auto !py-1" tabIndex={0} aria-label="Settings applied">
                  {report.actions.map((a, i) => (
                    <li key={i} className="border-b border-rule py-1 last:border-b-0">
                      {a}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-xs text-muted">Everything was already set; nothing had to change.</p>
              )}
            </div>
          ) : (
            <EmptyState className="!pb-0" title="No report since the last start" hint="Apply the settings again to see what is set and whether anything failed." />
          )}
        </section>
      </Cols>

      <Card>
        <CardHeader title="Controls" meta="Take effect immediately" />
        <div className="border-t border-rule">
          <Field
            label="Keep carrier aggregation awake"
            hint="Sends one small probe a second so the network does not drop the extra 5G carriers while traffic is light. Uses a little data."
          >
            <Switch checked={Boolean(it?.keepAliveEnabled)} onChange={ctl.toggleKeepAlive} disabled={ctl.busy === "ka" || !it} ariaLabel="Keep carrier aggregation awake" />
          </Field>
          <Field
            label="USB port for bench work"
            hint={`Lets a computer on the USB port see the modem's diagnostic interface. Leave it off in normal use. ADB is ${it?.usbAdbPresent ? "present but blocked" : "not included"}.`}
          >
            <div className="flex items-center gap-3">
              <Switch checked={usbBound} onChange={ctl.toggleUsbGadget} disabled={ctl.busy === "usb" || !it} ariaLabel="USB port for bench work" />
              <span className="text-xs text-muted">{usbBound ? "Connected" : "Disconnected"}</span>
            </div>
          </Field>
        </div>
      </Card>
    </>
  );
}
