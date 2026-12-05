import { useEffect, useMemo, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Plus } from "lucide-react";
import { Button, Callout, Card, CardHeader, DataTable, EmptyState, Input, Modal, SaveBar, Skeleton, StateWord, type Column } from "../../components/ui";
import { useToastStore } from "../../stores/toast-store";
import { ApiError } from "../../lib/api";
import { DialogFooter, LoadError, Mono, StackField, TextArea, adminSend, errText, useAdmin } from "./shared";

interface CronLine {
  line: number;
  kind: "blank" | "comment" | "env" | "job" | "invalid";
  schedule: string | null;
  command: string | null;
  error: string | null;
}
interface CronResp {
  content: string;
  lines: CronLine[];
  cronRunning: boolean;
  cronEnabled: boolean;
}

const EXAMPLES: [string, string][] = [
  ["0 4 * * *", "Every day at 04:00"],
  ["*/15 * * * *", "Every 15 minutes"],
  ["30 2 * * 1-5", "02:30, Monday to Friday"],
  ["0 3 1 * *", "03:00 on day 1 of each month"],
];

const DAYS = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
const two = (n: string) => n.padStart(2, "0");
const isNum = (s: string) => /^\d+$/.test(s);

/** A cron schedule in words, for the common shapes. Null when it is not one of them. */
export function describeCron(schedule: string | null): string | null {
  if (!schedule) return null;
  const f = schedule.trim().split(/\s+/);
  if (f.length !== 5) return null;
  const [min, hour, dom, mon, dow] = f;
  if (mon !== "*") return null;
  const step = /^\*\/(\d+)$/;
  if (hour === "*" && dom === "*" && dow === "*") {
    if (min === "*") return "Every minute";
    const m = step.exec(min);
    if (m) return `Every ${m[1]} minutes`;
    if (isNum(min)) return `Every hour, at ${Number(min)} minutes past`;
    return null;
  }
  if (!isNum(min)) return null;
  const h = step.exec(hour);
  if (h && dom === "*" && dow === "*") return `Every ${h[1]} hours, at ${Number(min)} minutes past`;
  if (!isNum(hour)) return null;
  const at = `${two(hour)}:${two(min)}`;
  if (dom === "*" && dow === "*") return `Every day at ${at}`;
  if (dom === "*") {
    if (isNum(dow) && Number(dow) <= 7) return `Every ${DAYS[Number(dow)]} at ${at}`;
    if (dow === "1-5") return `${at}, Monday to Friday`;
    if (dow === "0,6" || dow === "6,0" || dow === "6,7") return `${at}, Saturday and Sunday`;
    if (/^\d(,\d)+$/.test(dow)) return `${at} on ${dow.split(",").map((d) => DAYS[Number(d)] ?? d).join(", ")}`;
    return null;
  }
  if (dow === "*" && isNum(dom)) return `${at} on day ${Number(dom)} of each month`;
  return null;
}

const SCHEDULE_RE = /^(\S+\s+){4}\S+$/;

export function CronView() {
  const q = useAdmin<CronResp>("/cron");
  const qc = useQueryClient();
  const toast = useToastStore((s) => s.push);
  const [text, setText] = useState("");
  const [dirty, setDirty] = useState(false);
  const [problems, setProblems] = useState<CronLine[]>([]);
  const [saving, setSaving] = useState(false);
  /** The task being edited in the dialog: a file line number, or 0 for a new one. */
  const [edit, setEdit] = useState<{ line: number; schedule: string; command: string } | null>(null);

  useEffect(() => {
    if (q.data && !dirty) setText(q.data.content);
  }, [q.data, dirty]);

  // Server-side validation as you type (debounced).
  useEffect(() => {
    if (!dirty) {
      setProblems([]);
      return;
    }
    const t = window.setTimeout(() => {
      adminSend<{ valid: boolean; lines: CronLine[] }>("POST", "/cron/validate", { content: text })
        .then((r) => setProblems(r.valid ? [] : r.lines))
        .catch(() => undefined);
    }, 400);
    return () => window.clearTimeout(t);
  }, [text, dirty]);

  const jobs = useMemo(() => (q.data?.lines ?? []).filter((l) => l.kind === "job"), [q.data]);

  if (q.isLoading) return <Skeleton className="mt-6 h-80" />;
  if (q.error || !q.data) return <LoadError title="Couldn't load the scheduled tasks" error={q.error} onRetry={() => q.refetch()} />;
  const d = q.data;

  async function put(content: string): Promise<boolean> {
    setSaving(true);
    try {
      const r = await adminSend<{ jobs: number }>("PUT", "/cron", { content });
      toast("Scheduled tasks saved", "success", `${r.jobs} task${r.jobs === 1 ? "" : "s"} scheduled.`);
      setDirty(false);
      await qc.invalidateQueries({ queryKey: ["admin", "/cron"] });
      return true;
    } catch (e) {
      if (e instanceof ApiError && Array.isArray(e.data?.lines)) setProblems(e.data.lines as CronLine[]);
      toast("Couldn't save the scheduled tasks", "error", errText(e));
      return false;
    } finally {
      setSaving(false);
    }
  }

  /** Rewrites one line of the saved file (or appends, or removes it) and saves. */
  async function saveLine(line: number, replacement: string | null) {
    const rows = d.content.replace(/\n$/, "").split("\n");
    if (line > 0) {
      if (replacement === null) rows.splice(line - 1, 1);
      else rows[line - 1] = replacement;
    } else if (replacement !== null) {
      if (rows.length === 1 && rows[0] === "") rows.length = 0;
      rows.push(replacement);
    }
    if (await put(rows.join("\n") + "\n")) setEdit(null);
  }

  const scheduleOk = edit ? SCHEDULE_RE.test(edit.schedule.trim()) : false;
  const preview = edit ? describeCron(edit.schedule) : null;

  const columns: Array<Column<CronLine>> = [
    {
      id: "when",
      header: "When",
      wrap: true,
      cell: (j) => <span className="font-[550] text-ink">{describeCron(j.schedule) ?? "Custom schedule"}</span>,
    },
    { id: "schedule", header: "Schedule", num: true, priority: 2, cell: (j) => j.schedule },
    { id: "command", header: "Command", wrap: true, priority: 2, cell: (j) => <Mono className="text-ink-2">{j.command}</Mono>, foldText: (j) => j.command },
  ];

  return (
    <>
      <Card>
        <CardHeader
          title="Scheduled tasks"
          subtitle="Commands the gateway runs by itself at set times, as root. This is the cron table of the root user."
          meta={<StateWord tone={d.cronRunning ? "good" : "warn"}>{d.cronRunning ? "Scheduler running" : "Scheduler stopped"}</StateWord>}
          action={
            <Button size="sm" onClick={() => setEdit({ line: 0, schedule: "0 4 * * *", command: "" })} disabled={dirty} title={dirty ? "Save or discard the text changes first." : undefined}>
              <Plus className="h-3.5 w-3.5" aria-hidden /> Add a task
            </Button>
          }
        />
        {!d.cronRunning && jobs.length > 0 && (
          <Callout tone="warn" className="mb-3" title="These tasks will not run">
            The scheduler (cron) is stopped. Start it, and turn on start at boot, under Services.
          </Callout>
        )}
        <DataTable
          caption="Scheduled tasks"
          columns={columns}
          rows={jobs}
          rowKey={(j) => j.line}
          empty={<EmptyState title="Nothing is scheduled" hint="Add a task to run a command every day, every few minutes, or on a day of the week." />}
          rowActions={(j) => (
            <Button variant="ghost" size="sm" disabled={dirty} aria-label={`Edit the task on line ${j.line}`} onClick={() => setEdit({ line: j.line, schedule: j.schedule ?? "", command: j.command ?? "" })}>
              Edit
            </Button>
          )}
        />
      </Card>

      <Card>
        <CardHeader title="Edit as text" subtitle="The whole file, for comments, variables and anything the table does not show. It is checked as you type." meta="/etc/crontabs/root" />
        <TextArea
          rows={10}
          className="font-mono text-xs leading-relaxed"
          value={text}
          spellCheck={false}
          autoCapitalize="off"
          placeholder={"# minute hour day month weekday command\n0 4 * * * /sbin/reboot"}
          onChange={(e) => {
            setText(e.target.value);
            setDirty(true);
          }}
          aria-label="Scheduled tasks file"
          aria-invalid={problems.length > 0 || undefined}
        />
        {problems.length > 0 && (
          <Callout tone="bad" className="mt-3" title="Fix these lines before saving">
            <ul>
              {problems.map((p) => (
                <li key={p.line}>{p.line > 0 ? `Line ${p.line}: ${p.error}` : p.error}</li>
              ))}
            </ul>
          </Callout>
        )}
        <div className="mt-4 text-xs text-muted">
          <p>
            Each line is five fields and a command: <Mono className="text-ink-2">minute hour day month weekday command</Mono>. Shortcuts such as @reboot and
            @daily do not work on this gateway.
          </p>
          <dl className="mt-2 grid max-w-md grid-cols-[auto_1fr] gap-x-4 gap-y-1">
            {EXAMPLES.map(([s, t]) => (
              <div key={s} className="contents">
                <dt className="qm-fig text-ink-2">{s}</dt>
                <dd>{t}</dd>
              </div>
            ))}
          </dl>
        </div>
      </Card>

      <SaveBar open={dirty} message="The task file has unsaved changes" saving={saving} disabled={problems.length > 0} onSave={() => void put(text)} onDiscard={() => setDirty(false)} />

      <Modal open={edit !== null} onClose={() => !saving && setEdit(null)} title={edit?.line ? "Edit the task" : "Add a task"}>
        {edit && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (scheduleOk && edit.command.trim() && !saving) void saveLine(edit.line, `${edit.schedule.trim()} ${edit.command.trim()}`);
            }}
          >
            <div className="space-y-4">
              <StackField
                label="Schedule"
                htmlFor="adm-cron-s"
                hint={
                  scheduleOk ? (
                    <>
                      Runs: <span className="font-[550] text-ink">{preview ?? "on a custom schedule"}</span>
                    </>
                  ) : (
                    "Five fields: minute, hour, day of month, month, day of week. * means every."
                  )
                }
              >
                <Input id="adm-cron-s" className="w-full font-mono" value={edit.schedule} onChange={(e) => setEdit({ ...edit, schedule: e.target.value })} spellCheck={false} autoComplete="off" autoFocus />
              </StackField>
              <div className="flex flex-wrap gap-1.5">
                {EXAMPLES.map(([s, t]) => (
                  <button key={s} type="button" className="qm-btn qm-btn-sm" onClick={() => setEdit({ ...edit, schedule: s })}>
                    {t}
                  </button>
                ))}
              </div>
              <StackField label="Command" htmlFor="adm-cron-c" hint="Runs as root. Use full paths, for example /sbin/reboot.">
                <Input id="adm-cron-c" className="w-full font-mono" value={edit.command} onChange={(e) => setEdit({ ...edit, command: e.target.value })} spellCheck={false} autoCapitalize="off" autoComplete="off" />
              </StackField>
            </div>
            <DialogFooter className={edit.line ? "lg:justify-between" : undefined}>
              {edit.line > 0 && (
                <Button variant="danger" onClick={() => void saveLine(edit.line, null)} disabled={saving}>
                  Delete the task
                </Button>
              )}
              <div className="flex flex-col-reverse gap-2 lg:flex-row [&>.qm-btn]:max-lg:w-full">
                <Button onClick={() => setEdit(null)} disabled={saving}>
                  Cancel
                </Button>
                <Button type="submit" variant="primary" disabled={!scheduleOk || !edit.command.trim()} loading={saving}>
                  {edit.line ? "Save the task" : "Add the task"}
                </Button>
              </div>
            </DialogFooter>
          </form>
        )}
      </Modal>
    </>
  );
}
