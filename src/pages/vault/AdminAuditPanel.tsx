import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Search } from "lucide-react";
import { getAuditLog, getDiagnosticsSnapshot, getMetricsText } from "@/lib/api";
import { CopyButton, QueryErrorBanner } from "@/components/ui";
import { StatusPill } from "@/components/shell/OrbitalPrimitives";
import { useToastStore } from "@/stores/toast-store";

type Rec = Record<string, unknown>;
const arr = (v: unknown): Rec[] => (Array.isArray(v) ? (v as Rec[]) : []);
const s = (v: unknown, fb = ""): string => (typeof v === "string" ? v : v != null ? String(v) : fb);

export function AdminAuditPanel({ open }: { open: boolean }) {
  const push = useToastStore((st) => st.push);
  const [busy, setBusy] = useState<string | null>(null);
  const [metricsText, setMetricsText] = useState("");
  const [metricsQuery, setMetricsQuery] = useState("");
  const [diagText, setDiagText] = useState("");
  const [diagQuery, setDiagQuery] = useState("");
  const [auditQuery, setAuditQuery] = useState("");

  const audQ = useQuery({
    queryKey: ["audit-log"],
    queryFn: () => getAuditLog<Rec>("?limit=200"),
    enabled: open,
  });

  const allEntries = arr(audQ.data?.entries);

  const filteredEntries = useMemo(() => {
    const q = auditQuery.trim().toLowerCase();
    if (!q) return allEntries;
    return allEntries.filter((e) =>
      [s(e.method), s(e.route), s(e.peer), s(e.summary), s(e.status), s(e.tokenName)]
        .join(" ")
        .toLowerCase()
        .includes(q)
    );
  }, [allEntries, auditQuery]);

  const filteredMetrics = useMemo(() => {
    if (!metricsText) return "";
    const q = metricsQuery.trim().toLowerCase();
    if (!q) return metricsText;
    return metricsText
      .split("\n")
      .filter((line) => line.toLowerCase().includes(q))
      .join("\n");
  }, [metricsText, metricsQuery]);

  const filteredDiag = useMemo(() => {
    if (!diagText) return "";
    const q = diagQuery.trim().toLowerCase();
    if (!q) return diagText;
    return diagText
      .split("\n")
      .filter((line) => line.toLowerCase().includes(q))
      .join("\n");
  }, [diagText, diagQuery]);

  const auditCopyAll = useMemo(
    () =>
      filteredEntries
        .map((e) => `${s(e.status, "200")} ${s(e.method)} ${s(e.route)} [${s(e.peer)}] ${s(e.summary)}`.trim())
        .join("\n"),
    [filteredEntries]
  );

  return (
    <div className="space-y-4 text-xs">
      <QueryErrorBanner title="Audit log unavailable" error={audQ.error} onRetry={() => void audQ.refetch()} />

      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          disabled={busy != null}
          onClick={async () => {
            setBusy("metrics");
            try {
              setMetricsText(await getMetricsText());
              push("Prometheus metrics fetched", "success");
            } catch (e) {
              push("Metrics fetch failed", "error", e instanceof Error ? e.message : String(e));
            } finally {
              setBusy(null);
            }
          }}
          className="og-btn og-btn-sm"
        >
          {busy === "metrics" ? "Fetching…" : "Preview /metrics"}
        </button>
        <button
          type="button"
          disabled={busy != null}
          onClick={async () => {
            setBusy("diag");
            try {
              setDiagText(JSON.stringify(await getDiagnosticsSnapshot<Rec>(), null, 2));
              push("Diagnostics snapshot captured", "success");
            } catch (e) {
              push("Snapshot failed", "error", e instanceof Error ? e.message : String(e));
            } finally {
              setBusy(null);
            }
          }}
          className="og-btn og-btn-sm"
        >
          {busy === "diag" ? "Capturing…" : "Diagnostics Snapshot"}
        </button>
      </div>

      {metricsText && (
        <div className="space-y-1.5 rounded-xl border border-rule bg-fill/40 p-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-semibold text-ink">Prometheus /metrics</span>
            <CopyButton value={filteredMetrics || metricsText} label="Copy Metrics" />
          </div>
          <div className="relative flex items-center">
            <Search className="pointer-events-none absolute left-2.5 h-3.5 w-3.5 text-muted" aria-hidden />
            <input
              value={metricsQuery}
              onChange={(e) => setMetricsQuery(e.target.value)}
              placeholder="Filter metric lines (e.g. rsrp, bearer, failover)…"
              className="og-input pl-8 font-mono text-[11px]"
            />
          </div>
          <pre className="max-h-48 overflow-auto rounded-lg border border-rule bg-raised p-2 font-mono text-[11px] text-ink-2">
            {filteredMetrics || "(no matching metric lines)"}
          </pre>
        </div>
      )}

      {diagText && (
        <div className="space-y-1.5 rounded-xl border border-rule bg-fill/40 p-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-semibold text-ink">Diagnostics Snapshot</span>
            <CopyButton value={filteredDiag || diagText} label="Copy Snapshot" />
          </div>
          <div className="relative flex items-center">
            <Search className="pointer-events-none absolute left-2.5 h-3.5 w-3.5 text-muted" aria-hidden />
            <input
              value={diagQuery}
              onChange={(e) => setDiagQuery(e.target.value)}
              placeholder="Filter diagnostics JSON lines…"
              className="og-input pl-8 font-mono text-[11px]"
            />
          </div>
          <pre className="max-h-48 overflow-auto rounded-lg border border-rule bg-raised p-2 font-mono text-[11px] text-ink-2">
            {filteredDiag || "(no matching diagnostics lines)"}
          </pre>
        </div>
      )}

      <div className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="font-semibold text-ink">
            Audit Entries (<span className="tabular">{filteredEntries.length}</span> / <span className="tabular">{allEntries.length}</span>)
          </span>
          {auditCopyAll && <CopyButton value={auditCopyAll} label="Copy Filtered" />}
        </div>
        <div className="relative flex items-center">
          <Search className="pointer-events-none absolute left-2.5 h-3.5 w-3.5 text-muted" aria-hidden />
          <input
            value={auditQuery}
            onChange={(e) => setAuditQuery(e.target.value)}
            placeholder="Filter by method, route, peer, status, summary…"
            className="og-input pl-8 font-mono text-xs"
          />
        </div>
        <div className="max-h-80 space-y-1 overflow-y-auto">
          {filteredEntries.map((e, idx) => {
            const line = `${s(e.status, "200")} ${s(e.method)} ${s(e.route)} [${s(e.peer)}] ${s(e.summary)}`.trim();
            return (
              <div key={idx} className="rounded-lg border border-rule px-2.5 py-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="truncate font-mono text-ink">
                    {s(e.method)} {s(e.route)}
                  </span>
                  <div className="flex shrink-0 items-center gap-1">
                    <StatusPill tone={Number(e.status) >= 400 ? "bad" : "good"} mono>
                      {s(e.status, "200")}
                    </StatusPill>
                    <CopyButton value={line} label="Copy" />
                  </div>
                </div>
                <div className="text-[11px] text-muted">
                  <span className="font-mono">{s(e.peer)}</span> · {s(e.summary)}
                </div>
              </div>
            );
          })}
          {filteredEntries.length === 0 && (
            <div className="rounded-lg border border-rule bg-fill/40 p-3 text-center text-muted">
              No matching audit entries.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
