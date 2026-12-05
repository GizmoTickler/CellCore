import { useEffect, useRef, useState } from "react";
import { apiFetch } from "../../lib/api";
import { Button, Card, CardHeader, Input, SegmentedTabs, Select, StateWord } from "../../components/ui";
import { useToastStore } from "../../stores/toast-store";
import { ADMIN, Pre, StackField, adminSend, errText } from "./shared";

const TOOL_HINT: Record<Tool, string> = {
  ping: "Sends a few small packets and reports how long each answer takes and how many are lost.",
  traceroute: "Lists every router on the way to the target, with the delay to each.",
  nslookup: "Asks a DNS server for the addresses behind a name.",
};

type Tool = "ping" | "traceroute" | "nslookup";
interface JobChunk {
  chunk: string;
  offset: number;
  done: boolean;
  exitCode: number | null;
  timedOut: boolean;
  truncated: boolean;
  elapsedMs: number;
}

const HOST_RE = /^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$|^[0-9a-fA-F:.]+$/;

export function ToolsView() {
  const toast = useToastStore((s) => s.push);
  const [tool, setTool] = useState<Tool>("ping");
  const [host, setHost] = useState("1.1.1.1");
  const [family, setFamily] = useState("auto");
  const [count, setCount] = useState("4");
  const [server, setServer] = useState("");
  const [out, setOut] = useState("");
  const [job, setJob] = useState<{ id: number; argv: string[] } | null>(null);
  const [status, setStatus] = useState<JobChunk | null>(null);
  const offset = useRef(0);
  const pre = useRef<HTMLPreElement>(null);

  // Poll the running job for new output.
  useEffect(() => {
    if (!job) return;
    let alive = true;
    const tick = async () => {
      try {
        const r = await apiFetch<JobChunk>(`${ADMIN}/diag/jobs/${job.id}?offset=${offset.current}`);
        if (!alive) return;
        offset.current = r.offset;
        if (r.chunk) setOut((o) => o + r.chunk);
        setStatus(r);
        if (!r.done) window.setTimeout(tick, 700);
      } catch (e) {
        if (alive) setStatus((s) => (s ? { ...s, done: true } : s));
        toast("Lost contact with the running test", "error", errText(e));
      }
    };
    void tick();
    return () => {
      alive = false;
    };
  }, [job, toast]);

  useEffect(() => {
    pre.current?.scrollTo({ top: 1e9 });
  }, [out]);

  const valid = HOST_RE.test(host.trim()) && !host.trim().startsWith("-");
  const running = !!job && !status?.done;

  async function run() {
    setOut("");
    setStatus(null);
    offset.current = 0;
    try {
      const r = await adminSend<{ id: number; argv: string[] }>("POST", "/diag/run", {
        tool,
        host: host.trim(),
        family,
        count: Number(count) || 4,
        server: server.trim() || undefined,
      });
      setJob(r);
    } catch (e) {
      toast("Couldn't start the test", "error", errText(e));
    }
  }

  return (
    <Card>
      <CardHeader title="Network test" subtitle="Runs on the gateway itself, so it tests the gateway's own connection, not your computer's." />
      <SegmentedTabs
        ariaLabel="Test"
        stretch
        value={tool}
        onChange={setTool}
        options={[
          { id: "ping", label: "Ping" },
          { id: "traceroute", label: "Trace route" },
          { id: "nslookup", label: "DNS lookup" },
        ]}
      />
      <p className="mt-2 text-xs text-muted">{TOOL_HINT[tool]}</p>
      <form
        className="mt-4 grid gap-3 sm:grid-cols-[minmax(0,20rem)_9rem_6rem_auto] sm:items-end"
        onSubmit={(e) => {
          e.preventDefault();
          if (valid && !running) void run();
        }}
      >
        <StackField label="Target" htmlFor="tool-host" error={!valid && host.trim() ? "Enter a host name or an IP address." : undefined}>
          <Input id="tool-host" className="w-full font-mono" value={host} onChange={(e) => setHost(e.target.value)} autoCapitalize="off" spellCheck={false} aria-invalid={!valid || undefined} placeholder="example.com or 1.1.1.1" />
        </StackField>
        {tool !== "nslookup" ? (
          <StackField label="Protocol" htmlFor="tool-fam">
            <Select id="tool-fam" className="w-full" value={family} onChange={(e) => setFamily(e.target.value)}>
              <option value="auto">Automatic</option>
              <option value="ipv4">IPv4</option>
              <option value="ipv6">IPv6</option>
            </Select>
          </StackField>
        ) : (
          <StackField label="DNS server" htmlFor="tool-srv">
            <Input id="tool-srv" className="w-full font-mono" value={server} onChange={(e) => setServer(e.target.value)} placeholder="Gateway's own" autoCapitalize="off" spellCheck={false} />
          </StackField>
        )}
        {tool === "ping" ? (
          <StackField label="Packets" htmlFor="tool-count">
            <Select id="tool-count" className="w-full" value={count} onChange={(e) => setCount(e.target.value)}>
              {["1", "4", "10"].map((c) => (
                <option key={c} value={c}>
                  {c}
                </option>
              ))}
            </Select>
          </StackField>
        ) : (
          <span className="hidden sm:block" />
        )}
        <Button type="submit" variant="primary" className="sm:justify-self-start sm:px-6" disabled={!valid} loading={running}>
          {running ? "Running…" : "Run"}
        </Button>
      </form>
      <div className="mt-5" aria-live="polite">
        <div className="mb-1.5 flex min-h-5 flex-wrap items-center gap-x-3 gap-y-1 text-xs">
          <h3 className="qm-eyebrow">Output</h3>
          {job && <span className="qm-fig text-muted">{job.argv.join(" ")}</span>}
          <span className="ml-auto flex flex-wrap items-center gap-3">
            {status?.truncated && <StateWord tone="warn">Output cut short</StateWord>}
            {running ? (
              <StateWord tone="muted" hollow>
                Running
              </StateWord>
            ) : status?.done ? (
              status.timedOut ? (
                <StateWord tone="warn">Stopped at the time limit</StateWord>
              ) : status.exitCode === 0 ? (
                <StateWord tone="good">Finished</StateWord>
              ) : (
                <StateWord tone="bad">Failed, exit code {status.exitCode ?? "unknown"}</StateWord>
              )
            ) : null}
          </span>
        </div>
        <Pre ref={pre} className="min-h-40">
          {out || <span className="text-muted">{running ? "Waiting for the first line…" : "Nothing run yet. Pick a test and a target, then Run."}</span>}
        </Pre>
      </div>
    </Card>
  );
}
