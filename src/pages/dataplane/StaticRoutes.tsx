import { useState } from "react";
import { Plus } from "lucide-react";
import { deleteLanStaticRoute, upsertLanStaticRoute, type StaticRouteEntry } from "@/lib/api";
import { EntryFormActions, EntryRow, orNull } from "./EntryRow";
import { CheckField, Panel, TextField } from "./form";
import { answerNotes, intIn, useAction } from "./use-form";

const REFRESH = ["dataplane-lan", "net-rt"];
type Draft = Omit<StaticRouteEntry, "metric"> & { metric: string };
const EMPTY: Draft = { id: "", name: "", target: "", gateway: "", interface: "br-lan", metric: "", enabled: true };
const MAX_METRIC = 4_294_967_295;
const DEFAULT_ROUTE = /^(default|[0-9a-f.:]+\/0)$/i;

export function StaticRoutes({ routes }: { routes: StaticRouteEntry[] }) {
  const { busy, run } = useAction("Static route not saved");
  const [d, setD] = useState<Draft | null>(null);
  const set = (p: Partial<Draft>) => setD((cur) => (cur ? { ...cur, ...p } : cur));
  const save = (r: StaticRouteEntry, done: string, close: boolean) =>
    void run("save", () => upsertLanStaticRoute(r), (res) => {
      const problems = answerNotes(res, "notes").filter((n) => n.startsWith("warning: ")).map((n) => n.slice(9));
      return problems.length ? { title: `${done}, but not everything is in use`, detail: problems.join(". "), tone: "info" } : { title: done };
    }, REFRESH, close ? () => setD(null) : undefined);
  const metricError = d?.metric.trim() && intIn(d.metric, 0, MAX_METRIC) == null ? "A whole number, or empty" : undefined;
  const noPath = !d?.gateway?.trim() && !d?.interface?.trim();

  return (
    <Panel
      title={`Static routes (${routes.length})`}
      aside={!d && <button type="button" onClick={() => setD(EMPTY)} className="og-btn og-btn-sm"><Plus className="h-3.5 w-3.5" aria-hidden />Add route</button>}
    >
      {d && (
        <div className="space-y-2.5 rounded-xl border border-accent/40 bg-raised/60 p-2.5">
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
            <TextField label="Route name" value={d.name} onChange={(name) => set({ name })} mono={false} />
            <TextField label="Destination network" value={d.target} onChange={(target) => set({ target })} placeholder="10.20.0.0/16" />
            <TextField label="Gateway" value={d.gateway ?? ""} onChange={(gateway) => set({ gateway })} placeholder="192.168.1.2" error={noPath ? "Give a gateway or an interface" : undefined} />
            <TextField label="Interface" value={d.interface ?? ""} onChange={(x) => set({ interface: x })} placeholder="br-lan" />
            <TextField label="Metric" value={d.metric} onChange={(metric) => set({ metric })} error={metricError} hint="Lower wins; empty for the default" numeric />
          </div>
          {DEFAULT_ROUTE.test(d.target.trim()) && (
            <p className="rounded-lg border border-warn/40 bg-warn-soft px-2.5 py-1.5 text-warn-ink">This covers every address: internet traffic can leave through this route and no longer over cellular.</p>
          )}
          <CheckField label="Route is on" checked={d.enabled} onChange={(enabled) => set({ enabled })} />
          <EntryFormActions
            busy={busy != null}
            disabled={!d.target.trim() || noPath || Boolean(metricError)}
            saveLabel={d.id ? "Save route" : "Add route"}
            onCancel={() => setD(null)}
            onSave={() =>
              save(
                {
                  id: d.id || `rt-${Date.now()}`,
                  name: d.name.trim() || d.target.trim(),
                  target: d.target.trim(),
                  gateway: orNull(d.gateway),
                  interface: orNull(d.interface),
                  metric: d.metric.trim() ? intIn(d.metric, 0, MAX_METRIC) : null,
                  enabled: d.enabled,
                },
                "Static route saved",
                true
              )
            }
          />
        </div>
      )}
      {routes.length === 0 ? (
        <p className="text-muted">None yet.</p>
      ) : (
        <ul className="space-y-1.5">
          {routes.map((r) => (
            <EntryRow
              key={r.id}
              name={r.name || r.id}
              enabled={r.enabled}
              busy={busy != null}
              detail={`${r.target}${r.gateway ? ` via ${r.gateway}` : ""}${r.interface ? ` on ${r.interface}` : ""}${r.metric != null ? `, metric ${r.metric}` : ""}`}
              onToggle={() => save({ ...r, enabled: !r.enabled }, r.enabled ? "Static route turned off" : "Static route turned on", false)}
              onEdit={() => setD({ ...r, gateway: r.gateway ?? "", interface: r.interface ?? "", metric: r.metric != null ? String(r.metric) : "" })}
              onDelete={() => void run("delete", () => deleteLanStaticRoute(r.id), "Static route deleted", REFRESH, () => setD((cur) => (cur?.id === r.id ? null : cur)))}
            />
          ))}
        </ul>
      )}
    </Panel>
  );
}
