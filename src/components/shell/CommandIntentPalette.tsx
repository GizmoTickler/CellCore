import { useMemo, useState } from "react";
import { ArrowRight, Gauge, Radio, Search, Terminal, Zap } from "lucide-react";
import { InspectorSheet } from "@/components/ui";
import { sendAtCommand, startSpeedtest, triggerRrcWake } from "@/lib/api";
import { NAV } from "@/lib/nav";
import { useDockStore, type DockTab } from "@/stores/dock-store";
import { navigate } from "@/stores/route-store";
import { useToastStore } from "@/stores/toast-store";

interface IntentAction {
  id: string;
  label: string;
  hint: string;
  keywords: string;
  kind: "route" | "intent";
  run: () => void | Promise<void>;
}

const DOCK_TOOLS: Array<{ tab: DockTab; label: string; hint: string; keywords: string }> = [
  { tab: "at", label: "Open AT console", hint: "Send AT commands to the modem", keywords: "console at qmi terminal" },
  { tab: "events", label: "Open events", hint: "Handovers, bearer changes, alerts", keywords: "console events handover alerts history" },
  { tab: "logs", label: "Open logs", hint: "CellCore and system logs with search", keywords: "console logs syslog logread" },
  { tab: "speedtest", label: "Open speedtest", hint: "Past runs and engine choice", keywords: "console speedtest history mlab" },
  { tab: "diag", label: "Open ping, traceroute and DNS", hint: "Run diagnostics from the gateway", keywords: "console ping traceroute dns nslookup" },
  { tab: "monitors", label: "Open link monitors", hint: "Latency monitor and LinkWatch status", keywords: "console latency linkwatch keepalive" },
];

const VAULT_PAGES = [
  ["acme", "HTTPS certificate", "tls acme letsencrypt certificate"],
  ["totp", "Two-step verification", "totp mfa 2fa authenticator"],
  ["tokens", "API tokens", "token api access"],
  ["identity", "Password and modem identity", "password imei"],
  ["linkwatch", "LinkWatch recovery", "watchdog recovery sim failover"],
  ["alerts", "Alerts", "notifications webhook ntfy email"],
  ["sms", "Text messages", "sms inbox"],
  ["ssh", "SSH", "ssh keys shell dropbear"],
  ["admin", "Name and time", "host name time zone ntp clock"],
  ["processes", "Processes", "process cpu memory kill"],
  ["os", "Maintenance and restart", "reboot restart usb schedule units preferences"],
  ["backup", "Backup and restore", "export import settings"],
  ["audit", "Audit log and diagnostics", "audit metrics snapshot"],
  ["ota", "CellCore updates", "update upgrade version"],
  ["ab", "Modem firmware", "firmware flash slot"],
] as const;

/**
 * `⌘K` Command Intent Palette rendered inside the right-hand InspectorSheet
 * (zero centered modals). Supports instant tab jumps plus safe read-only AT,
 * RRC 5G Wake, and inline Speedtest intents.
 */
export function CommandIntentPalette({
  open,
  onClose,
}: {
  open: boolean;
  onClose: () => void;
}) {
  const [query, setQuery] = useState("");
  const [atOut, setAtOut] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const pushToast = useToastStore((s) => s.push);

  const actions = useMemo<IntentAction[]>(() => {
    const routeActions: IntentAction[] = NAV.map((n) => ({
      id: `route-${n.route}`,
      label: n.label,
      hint: n.hint,
      keywords: `${n.label} ${n.keywords} ${n.route}`,
      kind: "route",
      run: () => {
        navigate(n.route);
        onClose();
      },
    }));

    const intents: IntentAction[] = [
      {
        id: "intent-rrc-wake",
        label: "Wake 5G Carriers (RRC Wake)",
        hint: "POST /api/v1/dataplane/rrc-wake — non-disruptive 12B UDP wake probe",
        keywords: "rrc wake 5g nr carriers idle lte anchor",
        kind: "intent",
        run: async () => {
          setBusyId("intent-rrc-wake");
          try {
            await triggerRrcWake();
            pushToast("5G RRC wake probe sent", "success");
            onClose();
          } catch (e) {
            pushToast("RRC wake failed", "error", e instanceof Error ? e.message : String(e));
          } finally {
            setBusyId(null);
          }
        },
      },
      {
        id: "intent-speedtest",
        label: "Run 5G Speedtest (Cloudflare HTTPS)",
        hint: "Starts built-in speedtest and opens the Speedtest console",
        keywords: "speedtest throughput cloudflare ndt7 bufferbloat",
        kind: "intent",
        run: async () => {
          setBusyId("intent-speedtest");
          try {
            await startSpeedtest({ engine: "cloudflare" });
            useDockStore.getState().show("speedtest");
            onClose();
          } catch (e) {
            pushToast("Speedtest failed to start", "error", e instanceof Error ? e.message : String(e));
          } finally {
            setBusyId(null);
          }
        },
      },
      {
        id: "intent-at-serving",
        label: 'Read-Only AT: AT+QENG="servingcell"',
        hint: "Safe read-only serving cell diagnostic query",
        keywords: "at servingcell qeng radio read only",
        kind: "intent",
        run: async () => {
          setBusyId("intent-at-serving");
          try {
            const res = await sendAtCommand('AT+QENG="servingcell"', 8, false);
            setAtOut(res.response || res.status);
          } catch (e) {
            setAtOut(e instanceof Error ? e.message : String(e));
          } finally {
            setBusyId(null);
          }
        },
      },
      ...DOCK_TOOLS.map((t) => ({
        id: `intent-console-${t.tab}`,
        label: t.label,
        hint: t.hint,
        keywords: t.keywords,
        kind: "intent" as const,
        run: () => {
          useDockStore.getState().show(t.tab);
          onClose();
        },
      })),
    ];

    const vault: IntentAction[] = VAULT_PAGES.map(([sub, label, keywords]) => ({
      id: `vault-${sub}`,
      label,
      hint: "Vault and OS",
      keywords,
      kind: "route",
      run: () => {
        navigate("/appliance", sub);
        onClose();
      },
    }));
    return [...intents, ...routeActions, ...vault];
  }, [onClose, pushToast]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return actions;
    // Whoever types a command wants to send it: the console is where that is done.
    if (/^at[+&^]?/.test(q) && q.length > 2) return actions.filter((a) => a.id === "intent-console-at");
    const words = q.split(/\s+/);
    return actions.filter((a) => {
      const text = `${a.label} ${a.hint} ${a.keywords}`.toLowerCase();
      return words.every((w) => text.includes(w));
    });
  }, [actions, query]);

  return (
    <InspectorSheet
      open={open}
      onClose={() => {
        setQuery("");
        setAtOut(null);
        onClose();
      }}
      title="Command & Intent Palette"
      subtitle="Jump to any studio tab or run safe RF & dataplane intents (⌘K)"
    >
      <div className="space-y-3">
        <div className="relative">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted" aria-hidden />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Page, tool or setting"
            aria-label="Search commands and tabs"
            className="og-input pl-9"
          />
        </div>

        <div className="space-y-1.5">
          {filtered.length === 0 && <p className="px-1 py-2 text-xs text-muted">Nothing found for "{query.trim()}".</p>}
          {filtered.map((a) => (
            <button
              key={a.id}
              type="button"
              disabled={busyId !== null}
              onClick={() => void a.run()}
              className="flex w-full items-center justify-between gap-3 rounded-xl border border-rule bg-raised/70 px-3 py-2.5 text-left transition hover:bg-fill"
            >
              <div className="flex min-w-0 items-center gap-2.5">
                {a.id.includes("rrc") ? (
                  <Zap className="h-4 w-4 shrink-0 text-accent" aria-hidden />
                ) : a.id.includes("speedtest") ? (
                  <Gauge className="h-4 w-4 shrink-0 text-good" aria-hidden />
                ) : a.id.includes("at") ? (
                  <Terminal className="h-4 w-4 shrink-0 text-warn" aria-hidden />
                ) : (
                  <Radio className="h-4 w-4 shrink-0 text-muted" aria-hidden />
                )}
                <div className="min-w-0">
                  <div className="truncate text-xs font-semibold text-ink">{a.label}</div>
                  <div className="truncate text-[11px] text-muted">{a.hint}</div>
                </div>
              </div>
              <ArrowRight className="h-3.5 w-3.5 shrink-0 text-muted" aria-hidden />
            </button>
          ))}
        </div>

        {atOut && (
          <pre className="max-h-40 overflow-auto rounded-xl border border-rule bg-paper p-3 font-mono text-[11px] text-ink-2">
            {atOut}
          </pre>
        )}
      </div>
    </InspectorSheet>
  );
}
