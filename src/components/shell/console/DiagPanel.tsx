import React, { useEffect, useRef, useState } from "react";
import { CopyButton } from "@/components/ui";
import { cancelDiagJob, getDiagJob, startDiagJob, type DiagJob, type DiagTool } from "@/lib/api";
import { StatusPill } from "../OrbitalPrimitives";

const POLL_MS = 600;

interface Run {
  id: string;
  argv: string;
  output: string;
  last: DiagJob | null;
  cancelled: boolean;
}

function verdict(run: Run): { tone: "accent" | "good" | "warn" | "bad"; text: string } {
  if (run.cancelled || run.last?.cancelled) return { tone: "warn", text: "Cancelled" };
  if (!run.last?.done) return { tone: "accent", text: "Running" };
  if (run.last.timedOut) return { tone: "bad", text: "Timed out" };
  return run.last.exitCode === 0 ? { tone: "good", text: "Finished" } : { tone: "bad", text: `Failed (exit ${run.last.exitCode ?? "unknown"})` };
}

/** Jobs run on the gateway and keep going while another tool is showing, so polling is not tied to `active`. */
export function DiagPanel() {
  const [tool, setTool] = useState<DiagTool>("ping");
  const [host, setHost] = useState("1.1.1.1");
  const [family, setFamily] = useState<"auto" | "ipv4" | "ipv6">("auto");
  const [count, setCount] = useState("4");
  const [server, setServer] = useState("");
  const [run, setRun] = useState<Run | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const timer = useRef<number | null>(null);
  const token = useRef(0);

  useEffect(
    () => () => {
      token.current++;
      if (timer.current != null) window.clearTimeout(timer.current);
    },
    []
  );

  function poll(id: string, offset: number, mine: number) {
    getDiagJob(id, offset)
      .then((j) => {
        if (token.current !== mine) return;
        setRun((r) => (r && r.id === id ? { ...r, output: r.output + j.chunk, last: j } : r));
        if (!j.done) timer.current = window.setTimeout(() => poll(id, j.offset, mine), POLL_MS);
        else setBusy(false);
      })
      .catch((e: unknown) => {
        if (token.current !== mine) return;
        setError(e instanceof Error ? e.message : String(e));
        setBusy(false);
      });
  }

  async function start(e: React.FormEvent) {
    e.preventDefault();
    if (busy || !host.trim()) return;
    const mine = ++token.current;
    setBusy(true);
    setError(null);
    setRun(null);
    try {
      const res = await startDiagJob({
        tool,
        host: host.trim(),
        ...(tool === "nslookup" ? (server.trim() ? { server: server.trim() } : {}) : { family }),
        ...(tool === "ping" ? { count: Number(count) } : {}),
      });
      if (token.current !== mine) return;
      const id = String(res.id);
      setRun({ id, argv: res.argv.join(" "), output: "", last: null, cancelled: false });
      poll(id, 0, mine);
    } catch (err) {
      if (token.current !== mine) return;
      setError(err instanceof Error ? err.message : String(err));
      setBusy(false);
    }
  }

  async function cancel() {
    if (!run) return;
    try {
      await cancelDiagJob(run.id);
      token.current++;
      if (timer.current != null) window.clearTimeout(timer.current);
      setRun((r) => (r ? { ...r, cancelled: true } : r));
      setBusy(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  const v = run ? verdict(run) : null;
  return (
    <div className="space-y-2.5">
      <form onSubmit={(e) => void start(e)} className="flex flex-wrap items-center gap-2">
        <select aria-label="Diagnostic tool" value={tool} onChange={(e) => setTool(e.target.value as DiagTool)} className="og-input !w-auto">
          <option value="ping">Ping</option>
          <option value="traceroute">Traceroute</option>
          <option value="nslookup">DNS lookup</option>
        </select>
        <input
          type="text"
          value={host}
          onChange={(e) => setHost(e.target.value)}
          aria-label="Host name or IP address"
          placeholder="Host or IP address"
          autoCapitalize="none"
          autoCorrect="off"
          spellCheck={false}
          className="og-input min-w-0 flex-1 basis-40 font-mono"
        />
        {tool === "nslookup" ? (
          <input
            type="text"
            value={server}
            onChange={(e) => setServer(e.target.value)}
            aria-label="DNS server"
            placeholder="DNS server (optional)"
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            className="og-input min-w-0 flex-1 basis-40 font-mono"
          />
        ) : (
          <select aria-label="Address family" value={family} onChange={(e) => setFamily(e.target.value as typeof family)} className="og-input !w-auto">
            <option value="auto">Auto IPv4/IPv6</option>
            <option value="ipv4">IPv4</option>
            <option value="ipv6">IPv6</option>
          </select>
        )}
        {tool === "ping" && (
          <select aria-label="Number of pings" value={count} onChange={(e) => setCount(e.target.value)} className="og-input !w-auto">
            {["1", "4", "10"].map((n) => (
              <option key={n} value={n}>
                {n} {n === "1" ? "ping" : "pings"}
              </option>
            ))}
          </select>
        )}
        {busy && run ? (
          <button type="button" onClick={() => void cancel()} className="og-btn og-btn-danger">
            Cancel
          </button>
        ) : (
          <button type="submit" disabled={busy || !host.trim()} className="og-btn og-btn-primary">
            {busy ? "Starting…" : "Run"}
          </button>
        )}
      </form>

      {error && (
        <div role="alert" className="rounded-xl border border-bad/40 bg-bad-soft px-3 py-2 text-bad-ink">
          {error}
        </div>
      )}

      {run && v ? (
        <div className="rounded-lg border border-rule bg-paper p-2">
          <div className="flex flex-wrap items-center gap-2">
            <StatusPill tone={v.tone} dot>
              {v.text}
            </StatusPill>
            <code className="min-w-0 flex-1 break-all text-[11px] text-muted">{run.argv}</code>
            {run.last && <span className="tabular text-muted">{(run.last.elapsedMs / 1000).toFixed(1)} s</span>}
            <CopyButton value={run.output} label="output" />
          </div>
          <pre data-testid="diag-output" className="mt-1.5 whitespace-pre-wrap break-words font-mono text-[11px] text-ink-2">
            {run.output || "Waiting for output…"}
          </pre>
          {run.last?.truncated && <p className="mt-1 text-warn-ink">Output was cut at 64 KiB.</p>}
        </div>
      ) : (
        !error && <p className="text-muted">Runs on the gateway itself, over its own WAN. Limited to 45 seconds and two at a time.</p>
      )}
    </div>
  );
}
