import React, { useEffect, useRef, useState } from "react";
import { ShieldAlert, Trash2 } from "lucide-react";
import { CopyButton } from "@/components/ui";
import { ApiError, classifyAtCommand, sendAtCommand, type AtClass, type AtClassification } from "@/lib/api";
import { StatusPill, type PillTone } from "../OrbitalPrimitives";
import type { DockPanelProps } from "./ConsoleDock";

const PRESETS = [
  { label: "Serving cell", cmd: 'AT+QENG="servingcell"' },
  { label: "Neighbours", cmd: 'AT+QENG="neighbourcell"' },
  { label: "Carriers", cmd: "AT+QCAINFO" },
  { label: "RSRP per port", cmd: "AT+QRSRP" },
  { label: "Temperatures", cmd: "AT+QTEMP" },
  { label: "Firmware", cmd: "AT+QGMR" },
];

const VERDICT: Record<AtClass, { tone: PillTone; label: string }> = {
  read: { tone: "good", label: "Read-only" },
  caution: { tone: "warn", label: "Changes a setting" },
  dangerous: { tone: "bad", label: "Dangerous" },
  blocked: { tone: "bad", label: "Blocked" },
};

interface LogEntry {
  id: number;
  cmd: string;
  text: string;
  ok: boolean;
  latencyMs?: number;
}

const KEEP = 50;

export function AtPanel({ active }: DockPanelProps) {
  const [cmd, setCmd] = useState('AT+QENG="servingcell"');
  const [timeout, setTimeoutSecs] = useState("");
  const [verdict, setVerdict] = useState<{ cmd: string; v: AtClassification } | null>(null);
  /** Set when a command needs a second, explicit go-ahead. */
  const [confirm, setConfirm] = useState<{ cmd: string; reason: string } | null>(null);
  const [log, setLog] = useState<LogEntry[]>([]);
  const [busy, setBusy] = useState(false);
  const [recall, setRecall] = useState(-1);
  const nextId = useRef(1);

  const trimmed = cmd.trim();
  const current = verdict?.cmd === trimmed ? verdict.v : null;
  const blocked = current?.class === "blocked";

  useEffect(() => {
    if (!active || !trimmed) return;
    let stale = false;
    const t = window.setTimeout(() => {
      classifyAtCommand(trimmed)
        .then((v) => !stale && setVerdict({ cmd: trimmed, v }))
        .catch(() => !stale && setVerdict(null));
    }, 250);
    return () => {
      stale = true;
      window.clearTimeout(t);
    };
  }, [active, trimmed]);

  function record(entry: Omit<LogEntry, "id">) {
    setLog((prev) => [{ id: nextId.current++, ...entry }, ...prev].slice(0, KEEP));
  }

  async function run(command: string, confirmed: boolean) {
    setConfirm(null);
    setRecall(-1);
    setBusy(true);
    try {
      const res = await sendAtCommand(command, timeout ? Number(timeout) : undefined, confirmed);
      record({ cmd: command, text: res.response || res.status, ok: res.status === "success", latencyMs: res.latencyMs });
    } catch (err) {
      // The daemon decides what needs confirming; long scans do even though they are not "dangerous".
      if (err instanceof ApiError && err.status === 428) setConfirm({ cmd: command, reason: err.message });
      else record({ cmd: command, text: err instanceof Error ? err.message : String(err), ok: false });
    } finally {
      setBusy(false);
    }
  }

  function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!trimmed || busy || blocked) return;
    if (current?.class === "dangerous") setConfirm({ cmd: trimmed, reason: current.reason });
    else void run(trimmed, false);
  }

  function onKeyDown(e: React.KeyboardEvent<HTMLInputElement>) {
    if (e.key !== "ArrowUp" && e.key !== "ArrowDown") return;
    const history = log.map((l) => l.cmd).filter((c, i, a) => a.indexOf(c) === i);
    if (history.length === 0) return;
    e.preventDefault();
    const next = Math.max(0, Math.min(history.length - 1, recall + (e.key === "ArrowUp" ? 1 : -1)));
    setRecall(next);
    setCmd(history[next]);
    setConfirm(null);
  }

  return (
    <div className="space-y-2.5">
      <form onSubmit={onSubmit} className="flex flex-wrap items-center gap-2">
        <input
          type="text"
          value={cmd}
          onChange={(e) => {
            setCmd(e.target.value);
            setConfirm(null);
          }}
          onKeyDown={onKeyDown}
          aria-label="AT command"
          autoCapitalize="characters"
          autoCorrect="off"
          autoComplete="off"
          spellCheck={false}
          className="og-input min-w-0 basis-full font-mono sm:flex-1 sm:basis-64"
        />
        <select aria-label="Response timeout" value={timeout} onChange={(e) => setTimeoutSecs(e.target.value)} className="og-input !w-auto">
          <option value="">Auto timeout</option>
          <option value="5">5 s</option>
          <option value="30">30 s</option>
          <option value="60">60 s (scans)</option>
        </select>
        <button type="submit" disabled={busy || !trimmed || blocked} className="og-btn og-btn-primary">
          {busy ? "Sending…" : "Send"}
        </button>
        {log.length > 0 && (
          <button type="button" onClick={() => setLog([])} aria-label="Clear AT history" title="Clear AT history" className="og-btn og-btn-ghost !px-2.5">
            <Trash2 className="h-4 w-4" aria-hidden />
          </button>
        )}
        {current && (
          <span className="flex basis-full flex-wrap items-center gap-2 text-muted">
            <StatusPill tone={VERDICT[current.class].tone}>{VERDICT[current.class].label}</StatusPill>
            {current.reason}
          </span>
        )}
      </form>

      {confirm && (
        <div role="alert" className="flex flex-wrap items-center gap-2 rounded-xl border border-bad/40 bg-bad-soft px-3 py-2.5">
          <ShieldAlert className="h-4 w-4 shrink-0 text-bad-ink" aria-hidden />
          <div className="min-w-0 flex-1 basis-56">
            <div className="break-all font-mono font-semibold text-ink">{confirm.cmd}</div>
            <div className="text-bad-ink">{confirm.reason}</div>
          </div>
          <button type="button" onClick={() => setConfirm(null)} className="og-btn og-btn-sm">
            Cancel
          </button>
          <button type="button" disabled={busy} onClick={() => void run(confirm.cmd, true)} className="og-btn og-btn-danger og-btn-sm">
            Run anyway
          </button>
        </div>
      )}

      <div className="flex flex-wrap gap-1.5" role="group" aria-label="Read-only presets">
        {PRESETS.map((p) => (
          <button
            key={p.cmd}
            type="button"
            title={p.cmd}
            disabled={busy}
            onClick={() => {
              setCmd(p.cmd);
              void run(p.cmd, false);
            }}
            className="og-btn og-btn-sm"
          >
            {p.label}
          </button>
        ))}
      </div>

      {log.length === 0 ? (
        <p className="text-muted">Replies appear here, newest first. Use the up and down arrows to recall earlier commands.</p>
      ) : (
        <ul className="space-y-1.5" aria-label="AT replies">
          {log.map((l) => (
            <li key={l.id} className="rounded-lg border border-rule bg-paper p-2 font-mono text-[11px]">
              <div className="flex items-center gap-2">
                <span className="min-w-0 flex-1 break-all text-accent-ink">&gt; {l.cmd}</span>
                {l.latencyMs != null && <span className="shrink-0 text-muted">{l.latencyMs} ms</span>}
                <CopyButton value={l.text} label="reply" />
              </div>
              <pre className={`mt-1 whitespace-pre-wrap break-words ${l.ok ? "text-ink-2" : "text-bad-ink"}`}>{l.text}</pre>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
