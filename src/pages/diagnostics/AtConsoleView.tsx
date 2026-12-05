import { useEffect, useRef, useState } from "react";
import { Loader2 } from "lucide-react";
import { ApiError, apiFetch, classifyAtCommand, type AtClass, type AtClassification } from "../../lib/api";
import type { AtCommandItem } from "../../types/cellcore";
import { cn } from "../../lib/utils";
import { Button, Callout, CardHeader, Cols, CopyButton, Input, Kbd, Modal, StateWord } from "../../components/ui";
import { useLiveness } from "../../stores/ws-store";
import { PresetChip } from "../network/shared";
import { useDiagSession, type HeaderFn } from "./shared";
import { formatClock } from "../../lib/format";

const AT_PRESETS: Array<{ group: string; items: Array<{ label: string; cmd: string }> }> = [
  {
    group: "Radio",
    items: [
      { label: "Serving cell", cmd: 'AT+QENG="servingcell"' },
      { label: "Carrier aggregation", cmd: "AT+QCAINFO" },
      { label: "Signal levels", cmd: "AT+QRSRP;+QSINR" },
      { label: "Timing advance", cmd: 'AT+QNWCFG="nr5g_time_advance"' },
    ],
  },
  {
    group: "Device",
    items: [
      { label: "Firmware", cmd: "AT+QGMR" },
      { label: "Maker and model", cmd: "AT+CGMI;+CGMM" },
      { label: "Temperatures", cmd: "AT+QTEMP" },
      { label: "3GPP release", cmd: 'AT+QNWCFG="3gpp_rel"' },
    ],
  },
  {
    group: "Data session and locks",
    items: [
      { label: "Data session", cmd: "AT+CGCONTRDP" },
      { label: "WAN address map", cmd: 'AT+QMAP="WWAN"' },
      { label: "Cell locks", cmd: 'AT+QNWLOCK="common/4g";+QNWLOCK="common/5g"' },
      { label: "Carrier profiles", cmd: 'AT+QMBNCFG="List"' },
    ],
  },
];

type ExtendedAtClass = AtClass | "blocked";

const CLASS_WORD: Record<ExtendedAtClass, { label: string; tone: "good" | "warn" | "bad" }> = {
  read: { label: "Read only", tone: "good" },
  caution: { label: "Changes a setting", tone: "warn" },
  dangerous: { label: "Dangerous", tone: "bad" },
  blocked: { label: "Blocked", tone: "bad" },
};

function wordForClass(cls: string) {
  return CLASS_WORD[cls as ExtendedAtClass] ?? { label: cls, tone: "bad" as const };
}

const CONFIRM_WORD = "SEND";
const STANDARD_TIMEOUT_SECS = 30;
const SCAN_TIMEOUT_SECS = 60;
const STANDARD_CLIENT_TIMEOUT_MS = 35_000;
const SCAN_CLIENT_TIMEOUT_MS = 65_000;

function isLongBlockingScan(cmd: string, v?: AtClassification | null): boolean {
  if (
    v?.parts?.some(
      (p) => (p.name === "+COPS" && p.text.endsWith("=?")) || (p.name === "+QSCAN" && p.class === "caution")
    )
  ) {
    return true;
  }
  const compact = cmd.toUpperCase().replace(/\s+/g, "");
  return /\+COPS=\?(?:$|;)/.test(compact) || /\+QSCAN(?:$|;|=(?!\?))/.test(compact);
}

async function execAtCommand(
  command: string,
  timeoutSecs: number,
  clientTimeoutMs: number,
  confirm: boolean
): Promise<AtCommandItem> {
  const ac = new AbortController();
  const timer = window.setTimeout(() => ac.abort(), clientTimeoutMs);
  try {
    return await apiFetch<AtCommandItem>("/api/v1/modem/at", {
      method: "POST",
      body: JSON.stringify(confirm ? { command, timeoutSecs, confirm: true } : { command, timeoutSecs }),
      signal: ac.signal,
    });
  } catch (e) {
    if (e instanceof DOMException && e.name === "AbortError") {
      throw new Error(`AT request timed out after ${Math.round(clientTimeoutMs / 1000)} s`);
    }
    throw e;
  } finally {
    window.clearTimeout(timer);
  }
}

/** The modem's reply, line by line: `+TAG:` prefixes in ink, the final result code as a word. */
function ResponseLines({ text, failed }: { text: string; failed: boolean }) {
  const lines = text.replace(/\r/g, "").split("\n");
  return (
    <>
      {lines.map((line, i) => {
        const t = line.trim();
        if (t === "OK")
          return (
            <div key={i} className="font-semibold text-good-ink">
              OK
            </div>
          );
        if (/^(\+CM[ES] )?ERROR/.test(t))
          return (
            <div key={i} className="font-semibold text-bad-ink">
              {line}
            </div>
          );
        const m = line.match(/^(\s*\+[A-Z0-9]+:)(.*)$/);
        if (m)
          return (
            <div key={i}>
              <span className="text-ink">{m[1]}</span>
              {m[2]}
            </div>
          );
        return (
          <div key={i} className={cn(failed && "text-bad-ink", !line && "h-[1.6em]")}>
            {line}
          </div>
        );
      })}
    </>
  );
}

export function AtConsoleView({ header }: { header: HeaderFn }) {
  const atLog = useDiagSession((s) => s.atLog);
  const recall = useDiagSession((s) => s.atRecall);
  const atInput = useDiagSession((s) => s.atDraft);
  const setAtInput = useDiagSession((s) => s.setAtDraft);
  const addAt = useDiagSession((s) => s.addAt);
  const clearAt = useDiagSession((s) => s.clearAt);
  const liveness = useLiveness();

  const [running, setRunning] = useState<string | null>(null);
  const [recallIdx, setRecallIdx] = useState(-1);
  const [verdict, setVerdict] = useState<{ cmd: string; v: AtClassification | null; error?: string } | null>(null);
  const [pending, setPending] = useState<{ cmd: string; v: AtClassification | null } | null>(null);
  const [typed, setTyped] = useState("");
  const inputRef = useRef<HTMLInputElement>(null);
  const scrollRef = useRef<HTMLDivElement>(null);

  const entries = [...atLog].reverse(); // oldest at top, like a real scrollback

  useEffect(() => {
    const el = scrollRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [atLog.length, running]);

  // Classify the line as it is typed (debounced): the daemon's AT guard is the single source of truth.
  useEffect(() => {
    const cmd = atInput.trim();
    if (!cmd) {
      setVerdict(null);
      return;
    }
    let alive = true;
    const t = window.setTimeout(() => {
      classifyAtCommand(cmd)
        .then((v) => alive && setVerdict({ cmd, v }))
        .catch((e) => alive && setVerdict({ cmd, v: null, error: e instanceof Error ? e.message : "Invalid command" }));
    }, 250);
    return () => {
      alive = false;
      window.clearTimeout(t);
    };
  }, [atInput]);

  useEffect(() => {
    // Keyboard-first on desktop; don't pop the soft keyboard on phones.
    if (window.matchMedia("(min-width: 1024px)").matches && !document.querySelector('[role="dialog"]')) inputRef.current?.focus();
  }, []);

  async function runAtCommand(cmdToRun?: string, confirmed = false) {
    const cmd = (cmdToRun ?? atInput).trim();
    if (!cmd || running) return;
    const ts = () => formatClock(new Date(), true);
    let v: AtClassification | null = verdict?.cmd === cmd ? verdict.v : null;
    if (!confirmed) {
      // Ask before anything dangerous or long-blocking leaves the browser; the daemon enforces it again (HTTP 428).
      if (!v) {
        try {
          v = await classifyAtCommand(cmd);
        } catch (e) {
          if (e instanceof ApiError && (e.status === 400 || e.status === 403)) {
            addAt({ cmd, resp: e.message, ok: false, latencyMs: 0, ts: ts() });
            return;
          }
        }
      }
      if ((v?.class as string) === "blocked") {
        addAt({ cmd, resp: `Blocked AT command: ${v!.reason}`, ok: false, latencyMs: 0, ts: ts() });
        return;
      }
      if (v?.class === "dangerous" || isLongBlockingScan(cmd, v)) {
        setTyped("");
        setPending({ cmd, v });
        return;
      }
    }
    const scan = isLongBlockingScan(cmd, v);
    const timeoutSecs = scan ? SCAN_TIMEOUT_SECS : STANDARD_TIMEOUT_SECS;
    const clientTimeoutMs = scan ? SCAN_CLIENT_TIMEOUT_MS : STANDARD_CLIENT_TIMEOUT_MS;
    setAtInput("");
    setRecallIdx(-1);
    setRunning(cmd);
    try {
      const res = await execAtCommand(cmd, timeoutSecs, clientTimeoutMs, confirmed);
      addAt({
        cmd,
        resp: res.response || res.status || "OK",
        ok: res.status === "success",
        latencyMs: res.latencyMs ?? 0,
        ts: ts(),
      });
    } catch (e) {
      if (e instanceof ApiError && e.status === 428 && !confirmed) {
        setTyped("");
        setPending({ cmd, v: (e.data?.classification as AtClassification | undefined) ?? null });
        return;
      }
      if (e instanceof ApiError && (e.status === 400 || e.status === 403)) {
        addAt({ cmd, resp: e.message, ok: false, latencyMs: 0, ts: ts() });
        return;
      }
      addAt({ cmd, resp: e instanceof Error ? e.message : "Error", ok: false, latencyMs: 0, ts: ts() });
    } finally {
      setRunning(null);
      if (!document.querySelector('[role="dialog"]')) inputRef.current?.focus();
    }
  }

  function onKeyDown(e: React.KeyboardEvent<HTMLInputElement>) {
    if (e.key === "ArrowUp") {
      if (recall.length === 0) return;
      e.preventDefault();
      const next = Math.min(recall.length - 1, recallIdx + 1);
      setRecallIdx(next);
      setAtInput(recall[next]);
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      const next = recallIdx - 1;
      setRecallIdx(Math.max(-1, next));
      setAtInput(next >= 0 ? recall[next] : "");
    } else if (e.key === "Escape") {
      setAtInput("");
      setRecallIdx(-1);
    } else if (e.key.toLowerCase() === "l" && e.ctrlKey) {
      e.preventDefault();
      clearAt();
    }
  }

  const transcript = entries.map((x) => `> ${x.cmd}\n${x.resp}`).join("\n\n");
  const classified = verdict && verdict.cmd === atInput.trim() ? verdict : null;

  const presetChips = AT_PRESETS.flatMap((grp) => grp.items).map((p) => (
    <PresetChip key={p.cmd} onClick={() => !running && void runAtCommand(p.cmd)}>
      {p.label}
    </PresetChip>
  ));

  return (
    <>
      {header(
        <Button variant="secondary" size="sm" className="max-lg:!flex-none" onClick={clearAt} disabled={atLog.length === 0} aria-label="Clear console">
          Clear
        </Button>
      )}

      <Cols first>
        <section>
          <div className="qm-sec-h flex-wrap">
            <h2 className="qm-eyebrow">Modem console</h2>
            {running ? (
              <span className="inline-flex items-center gap-1.5 text-xs text-muted" aria-live="polite">
                <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden />
                Waiting for the modem
              </span>
            ) : (
              !liveness.live && <StateWord tone="warn">{liveness.label.split(" ·")[0]}</StateWord>
            )}
            <span className="qm-meta">{entries.length > 0 && <CopyButton value={transcript} label="Copy all" />}</span>
          </div>

          {/* Quick commands scroll sideways on small screens; the right column lists them on wide ones. */}
          <div className="mb-3 overflow-x-auto lg:hidden" role="group" aria-label="Quick commands">
            <div className="flex w-max gap-2">{presetChips}</div>
          </div>

          <div
            className="flex flex-col overflow-hidden rounded-ctl border border-rule bg-fill"
            onClick={(e) => {
              if ((e.target as HTMLElement).closest("button,a,pre")) return;
              if (!window.getSelection()?.toString()) inputRef.current?.focus();
            }}
          >
            {/* Scrollback: oldest at the top, the prompt pinned underneath. */}
            <div
              ref={scrollRef}
              tabIndex={0}
              role="log"
              aria-label="Console output"
              className="h-[46vh] min-h-[260px] overflow-y-auto px-3 py-2 font-mono text-xs leading-[1.6] text-ink-2 lg:h-[480px]"
            >
              {entries.length === 0 && !running && (
                <div className="font-sans text-sm text-muted">
                  <p className="font-[550] text-ink">Nothing sent yet</p>
                  <p className="mt-1 text-xs">Type an AT command below and press Enter, or pick a quick command. Replies appear here, oldest first.</p>
                </div>
              )}
              {entries.map((item) => (
                <div key={item.id} className="border-b border-rule py-2 first:pt-0 last:border-0">
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0 break-all text-ink">
                      <span className="select-none text-muted">&gt; </span>
                      {item.cmd}
                    </div>
                    <div className="flex shrink-0 items-center gap-2 text-2xs text-muted">
                      {!item.ok && <span className="font-sans font-[550] text-bad-ink">Failed</span>}
                      <span>{item.latencyMs} ms</span>
                      <span className="max-sm:hidden">{item.ts}</span>
                      <CopyButton value={item.resp} />
                    </div>
                  </div>
                  <pre className="mt-0.5 whitespace-pre-wrap break-words pl-[2ch] font-mono">
                    <ResponseLines text={item.resp} failed={!item.ok} />
                  </pre>
                </div>
              ))}
              {running && (
                <div className="py-2 text-ink">
                  <span className="select-none text-muted">&gt; </span>
                  {running}
                </div>
              )}
            </div>

            {/* Prompt */}
            <form
              onSubmit={(e) => {
                e.preventDefault();
                void runAtCommand();
              }}
              className="flex items-center gap-2 border-t border-rule-strong bg-paper px-3 py-2"
            >
              <span className="select-none font-mono text-sm text-muted" aria-hidden>
                &gt;
              </span>
              <input
                ref={inputRef}
                value={atInput}
                onChange={(e) => {
                  setAtInput(e.target.value);
                  setRecallIdx(-1);
                }}
                onKeyDown={onKeyDown}
                placeholder={'AT+QENG="servingcell"'}
                aria-label="AT command"
                aria-describedby="at-class"
                spellCheck={false}
                autoCapitalize="characters"
                autoComplete="off"
                className="h-11 min-w-0 flex-1 bg-transparent font-mono text-base text-ink placeholder:text-muted focus:outline-none lg:h-9 lg:text-sm"
              />
              <Button type="submit" variant="primary" size="sm" disabled={Boolean(running) || !atInput.trim()} loading={Boolean(running)}>
                Send
              </Button>
            </form>
            <div id="at-class" className="flex min-h-9 min-w-0 items-center gap-2 border-t border-rule bg-paper px-3 text-xs" aria-live="polite">
              {!classified ? (
                <span className="text-muted">The gateway checks each command before it is sent.</span>
              ) : classified.v ? (
                <>
                  <StateWord tone={wordForClass(classified.v.class).tone}>{wordForClass(classified.v.class).label}</StateWord>
                  <span className="min-w-0 truncate text-muted">
                    {classified.v.parts.length > 1 ? `${classified.v.parts.length} commands. ` : ""}
                    {classified.v.reason}
                  </span>
                </>
              ) : (
                <>
                  <StateWord tone="bad">Refused</StateWord>
                  <span className="min-w-0 truncate text-muted">{classified.error}</span>
                </>
              )}
            </div>
          </div>

          <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted max-lg:hidden">
            <span className="flex items-center gap-1">
              <Kbd>↵</Kbd> send
            </span>
            <span className="flex items-center gap-1">
              <Kbd>↑</Kbd>
              <Kbd>↓</Kbd> earlier commands
            </span>
            <span className="flex items-center gap-1">
              <Kbd>Esc</Kbd> clear the line
            </span>
            <span className="flex items-center gap-1">
              <Kbd>Ctrl</Kbd>
              <Kbd>L</Kbd> clear the console
            </span>
          </div>
          <p className="mt-2 text-xs text-muted">Keeps the last 15 replies. Commands time out after 30 s, network scans after 60 s.</p>
        </section>

        <section className="max-lg:hidden">
          <CardHeader title="Quick commands" meta="Sent as soon as you pick one" />
          {AT_PRESETS.map((grp) => (
            <div key={grp.group} className="border-b border-rule py-3 first:pt-0 last:border-0">
              <div className="mb-2 text-xs text-muted">{grp.group}</div>
              <div className="flex flex-wrap gap-2">
                {grp.items.map((p) => (
                  <span key={p.cmd} title={p.cmd}>
                    <PresetChip onClick={() => !running && void runAtCommand(p.cmd)}>{p.label}</PresetChip>
                  </span>
                ))}
              </div>
            </div>
          ))}
          {recall.length > 0 && (
            <div className="mt-5 border-t border-rule pt-4">
              <div className="qm-sec-h">
                <h3 className="qm-eyebrow">Sent this session</h3>
                <span className="qm-meta">Pick one to edit it</span>
              </div>
              <ul>
                {recall.slice(0, 6).map((c) => (
                  <li key={c}>
                    <button
                      type="button"
                      onClick={() => {
                        setAtInput(c);
                        if (!document.querySelector('[role="dialog"]')) inputRef.current?.focus();
                      }}
                      className="block h-8 w-full truncate rounded-ctl px-2 text-left font-mono text-xs text-ink-2 hover:bg-fill hover:text-ink"
                    >
                      {c}
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </section>
      </Cols>

      <Modal open={pending !== null} onClose={() => setPending(null)} title={pending?.v?.class === "caution" ? "Run a long network scan?" : "Send this command?"}>
        {pending && (
          <>
            <div className="qm-raw break-all text-ink">{pending.cmd}</div>
            {pending.v && pending.v.parts.some((p) => p.class !== "read") && (
              <ul className="mt-3 border-t border-rule">
                {pending.v.parts
                  .filter((p) => p.class !== "read")
                  .map((p, i) => (
                    <li key={i} className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5 border-b border-rule py-2 text-sm last:border-0">
                      <span className="font-mono text-ink">{p.name}</span>
                      <StateWord tone={wordForClass(p.class).tone}>{wordForClass(p.class).label}</StateWord>
                      <span className="basis-full text-xs text-muted">{p.reason}</span>
                    </li>
                  ))}
              </ul>
            )}
            <Callout tone={pending.v?.class === "caution" ? "warn" : "bad"} className="mt-3" title={pending.v?.class === "caution" ? "The modem stops answering while it scans" : "This can take the connection down"}>
              {pending.v?.class === "caution"
                ? "A scan can take up to a minute. Data may pause until it finishes."
                : "The command can drop the cellular link or change how the modem identifies itself, and it stays that way until you undo it. It is recorded in the audit log."}
            </Callout>
            <label className="mt-4 block text-xs font-[550] text-ink-2">
              Type <span className="font-mono text-ink">{CONFIRM_WORD}</span> to continue
              <Input autoFocus className="mt-1.5 font-mono" value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" spellCheck={false} aria-label={`Type ${CONFIRM_WORD} to confirm`} />
            </label>
            <div className="mt-5 flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">
              <Button variant="secondary" onClick={() => setPending(null)}>
                Cancel
              </Button>
              <Button
                variant="danger"
                disabled={typed.trim() !== CONFIRM_WORD}
                onClick={() => {
                  const cmd = pending.cmd;
                  setPending(null);
                  void runAtCommand(cmd, true);
                }}
              >
                Send command
              </Button>
            </div>
          </>
        )}
      </Modal>
    </>
  );
}
