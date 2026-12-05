import React, { useCallback, useId, useState } from "react";
import { useQuery, type UseQueryOptions } from "@tanstack/react-query";
import { ApiError, apiFetch } from "../../lib/api";
import { isCancelled } from "../../lib/disruptive";
import { cn } from "../../lib/utils";
import { Button, Callout, Input, LoadError as UiLoadError, Modal, Textarea } from "../../components/ui";
import { useToastStore } from "../../stores/toast-store";

export const ADMIN = "/api/v1/admin";

export function errText(e: unknown, fallback = "Request failed"): string {
  if (e instanceof Error && e.message) return e.message;
  return fallback;
}

/** GET an admin endpoint through react-query. */
export function useAdmin<T>(path: string, opts: Partial<UseQueryOptions<T>> = {}) {
  return useQuery<T>({
    queryKey: ["admin", path],
    queryFn: () => apiFetch<T>(`${ADMIN}${path}`),
    staleTime: 15_000,
    ...opts,
  });
}

export function adminSend<T = Record<string, unknown>>(method: "POST" | "PUT" | "DELETE", path: string, body?: unknown): Promise<T> {
  return apiFetch<T>(`${ADMIN}${path}`, { method, body: body === undefined ? undefined : JSON.stringify(body) });
}

/* ───────────────────────── Dialog pieces ───────────────────────── */

/** Dialog buttons: right-aligned on a desktop dialog, full width and stacked (primary on top) on a sheet. */
export function DialogFooter({ children, className }: { children: React.ReactNode; className?: string }) {
  return <div className={cn("mt-5 flex flex-col-reverse gap-2 lg:flex-row lg:justify-end [&>.qm-btn]:max-lg:w-full", className)}>{children}</div>;
}

/**
 * "Type PHRASE to continue", matched exactly (the daemon compares the phrase as written).
 * The caller keeps the typed text and enables its confirm button when it equals `phrase`.
 */
export function PhraseInput({
  phrase,
  value,
  onChange,
  reason,
  autoFocus = true,
  className,
}: {
  phrase: string;
  value: string;
  onChange: (v: string) => void;
  /** Why the phrase is asked for, in the daemon's or the view's words. */
  reason?: React.ReactNode;
  autoFocus?: boolean;
  className?: string;
}) {
  const id = useId();
  const wrongCase = value.trim() !== phrase && value.trim().toUpperCase() === phrase.toUpperCase();
  return (
    <div className={cn("border-t border-rule pt-3", className)}>
      {reason && <p className="mb-2 text-xs text-ink-2">{reason}</p>}
      <label htmlFor={id} className="block text-xs font-[550] text-ink">
        Type <span className="qm-fig rounded-[3px] bg-fill px-1 py-0.5 text-ink">{phrase}</span> to continue
      </label>
      <Input
        id={id}
        autoFocus={autoFocus}
        className="mt-1.5 w-full font-mono"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        autoComplete="off"
        autoCapitalize="characters"
        autoCorrect="off"
        spellCheck={false}
        aria-describedby={wrongCase ? `${id}-h` : undefined}
      />
      {wrongCase && (
        <p id={`${id}-h`} className="mt-1 text-xs text-muted">
          Capital letters, exactly as shown.
        </p>
      )}
    </div>
  );
}

/**
 * The confirmation dialog for an action that cannot be undone or that drops the link. States
 * the effect, optionally asks for a typed phrase, and keeps Cancel next to the confirm button.
 */
export function ConfirmDialog({
  open,
  onClose,
  title,
  children,
  phrase,
  phraseReason,
  confirmLabel,
  tone = "danger",
  busy = false,
  disabled = false,
  onConfirm,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  children: React.ReactNode;
  /** When set, the confirm button stays disabled until this exact phrase is typed. */
  phrase?: string | null;
  phraseReason?: React.ReactNode;
  confirmLabel: string;
  tone?: "danger" | "primary";
  busy?: boolean;
  disabled?: boolean;
  onConfirm: () => void;
}) {
  return (
    <Modal open={open} onClose={() => !busy && onClose()} title={title}>
      {open && (
        <ConfirmBody phrase={phrase ?? null} phraseReason={phraseReason} confirmLabel={confirmLabel} tone={tone} busy={busy} disabled={disabled} onConfirm={onConfirm} onClose={onClose}>
          {children}
        </ConfirmBody>
      )}
    </Modal>
  );
}

/** Mounted with the dialog, so the typed phrase starts empty each time it opens. */
function ConfirmBody({
  children,
  phrase,
  phraseReason,
  confirmLabel,
  tone,
  busy,
  disabled,
  onConfirm,
  onClose,
}: {
  children: React.ReactNode;
  phrase: string | null;
  phraseReason?: React.ReactNode;
  confirmLabel: string;
  tone: "danger" | "primary";
  busy: boolean;
  disabled: boolean;
  onConfirm: () => void;
  onClose: () => void;
}) {
  const [typed, setTyped] = useState("");
  const matched = phrase == null || typed.trim() === phrase;
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (matched && !busy && !disabled) onConfirm();
      }}
    >
      <div className="space-y-3">{children}</div>
      {phrase != null && <PhraseInput className="mt-4" phrase={phrase} value={typed} onChange={setTyped} reason={phraseReason} />}
      <DialogFooter>
        <Button onClick={onClose} disabled={busy}>
          Cancel
        </Button>
        <Button type="submit" variant={tone} disabled={!matched || disabled} loading={busy}>
          {confirmLabel}
        </Button>
      </DialogFooter>
    </form>
  );
}

/** A label above its control, for forms inside a dialog (the page form row is `Field`). */
export function StackField({
  label,
  htmlFor,
  hint,
  error,
  children,
  className,
}: {
  label: React.ReactNode;
  htmlFor?: string;
  hint?: React.ReactNode;
  error?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
}) {
  const Label = htmlFor ? "label" : "div";
  return (
    <div className={cn("min-w-0", className)}>
      <Label {...(htmlFor ? { htmlFor } : {})} className="mb-1.5 block text-xs font-[550] text-ink">
        {label}
      </Label>
      {children}
      {hint && !error && <p className="qm-field-hint !max-w-none">{hint}</p>}
      {error && (
        <p className="qm-field-error" role="alert">
          {error}
        </p>
      )}
    </div>
  );
}

/* ───────────────────────── Guarded actions ───────────────────────── */

interface GuardSpec<T> {
  title: string;
  /** What happens, in plain words. Shown before anything runs. */
  body: React.ReactNode;
  confirmLabel?: string;
  tone?: "danger" | "primary";
  /** Runs the action. `confirm` is the typed phrase once the server asked for one (HTTP 428). */
  action: (confirm?: string) => Promise<T>;
  onDone?: (res: T) => void;
  success?: string;
}

interface GuardState {
  spec: GuardSpec<unknown>;
  phrase: string | null;
  serverMsg: string | null;
}

/**
 * Confirm-then-run flow shared by every risky admin action: a dialog states what
 * will happen; if the daemon answers 428 it switches to "type X to continue".
 */
export function useGuarded() {
  const toast = useToastStore((s) => s.push);
  const [state, setState] = useState<GuardState | null>(null);
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);

  const run = useCallback(<T,>(spec: GuardSpec<T>) => {
    setTyped("");
    setState({ spec: spec as GuardSpec<unknown>, phrase: null, serverMsg: null });
  }, []);

  const close = useCallback(() => {
    if (!busy) setState(null);
  }, [busy]);

  const go = useCallback(async () => {
    if (!state) return;
    setBusy(true);
    try {
      const res = await state.spec.action(state.phrase ? typed.trim() : undefined);
      setState(null);
      if (state.spec.success) toast(state.spec.success, "success");
      state.spec.onDone?.(res);
    } catch (e) {
      if (isCancelled(e)) {
        setState(null);
        return;
      }
      if (e instanceof ApiError && e.status === 428 && typeof e.data?.confirm === "string") {
        setTyped("");
        setState({ ...state, phrase: e.data.confirm as string, serverMsg: e.message });
      } else {
        setState(null);
        toast(state.spec.title.replace(/\?$/, "") + " failed", "error", errText(e));
      }
    } finally {
      setBusy(false);
    }
  }, [state, typed, toast]);

  const modal = state ? (
    <Modal open onClose={close} title={state.spec.title}>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (!busy && (state.phrase === null || typed.trim() === state.phrase)) void go();
        }}
      >
        <div className="space-y-3">{state.spec.body}</div>
        {state.phrase && (
          <div className="mt-4 space-y-3">
            <Callout tone="warn" title="This needs a typed confirmation">
              {state.serverMsg}
            </Callout>
            <PhraseInput className="!border-t-0 !pt-0" phrase={state.phrase} value={typed} onChange={setTyped} />
          </div>
        )}
        <DialogFooter>
          <Button onClick={close} disabled={busy}>
            Cancel
          </Button>
          <Button type="submit" variant={state.spec.tone === "primary" ? "primary" : "danger"} loading={busy} disabled={state.phrase !== null && typed.trim() !== state.phrase}>
            {busy ? "Working…" : (state.spec.confirmLabel ?? "Continue")}
          </Button>
        </DialogFooter>
      </form>
    </Modal>
  ) : null;

  return { run, modal, busy };
}

/* ───────────────────────── Small parts ───────────────────────── */

/** A message in flow. Kept under this name for the views that import it; it is a `Callout`. */
export function Notice({
  tone = "info",
  title,
  children,
  className,
}: {
  tone?: "info" | "warn" | "danger";
  title?: React.ReactNode;
  children?: React.ReactNode;
  className?: string;
}) {
  return (
    <Callout tone={tone === "danger" ? "bad" : tone} title={title} className={className}>
      {children}
    </Callout>
  );
}

export function LoadError({ error, onRetry, title = "Couldn't load this view" }: { error: unknown; onRetry?: () => void; title?: string }) {
  return <UiLoadError title={title} error={error} onRetry={onRetry} />;
}

/** An identifier or a path inside a sentence: mono, breaks anywhere. */
export function Mono({ children, className }: { children: React.ReactNode; className?: string }) {
  return <span className={cn("qm-fig break-all text-xs", className)}>{children}</span>;
}

/** Raw command or log output: a sunken mono pane with its own scroll. */
export function Pre({ children, className, ...rest }: React.ComponentProps<"pre">) {
  return (
    <pre className={cn("qm-raw max-h-80 overflow-auto whitespace-pre-wrap", className)} tabIndex={0} {...rest}>
      {children}
    </pre>
  );
}

export function TextArea(props: React.TextareaHTMLAttributes<HTMLTextAreaElement>) {
  const { className, ...rest } = props;
  return <Textarea className={cn("h-auto w-full py-2 leading-5", className)} {...rest} />;
}

export function formatAgo(secs: number | null | undefined): string {
  if (secs == null) return "never";
  if (secs < 90) return "just now";
  if (secs < 5400) return `${Math.round(secs / 60)} min ago`;
  if (secs < 172800) return `${Math.round(secs / 3600)} h ago`;
  return `${Math.round(secs / 86400)} days ago`;
}

/** A short numeric input with its unit written after it. */
export function NumberUnit({ unit, className, ...rest }: React.InputHTMLAttributes<HTMLInputElement> & { unit: string }) {
  return (
    <span className="inline-flex items-center gap-2">
      <Input type="number" inputMode="decimal" className={cn("!w-24 text-right font-mono", className)} {...rest} />
      <span className="text-xs text-muted">{unit}</span>
    </span>
  );
}

/** A password or token field with a show/hide button. */
export function SecretInput({ className, ...rest }: Omit<React.InputHTMLAttributes<HTMLInputElement>, "type">) {
  const [show, setShow] = useState(false);
  return (
    <span className="relative block lg:[.qm-field_&]:max-w-[280px]">
      <Input type={show ? "text" : "password"} className={cn("w-full !max-w-none pr-16", className)} {...rest} />
      <button
        type="button"
        onClick={() => setShow((v) => !v)}
        aria-pressed={show}
        aria-label={show ? "Hide the value" : "Show the value"}
        className="qm-hit !absolute right-1.5 top-1/2 -translate-y-1/2 rounded-[3px] px-1.5 py-1 text-xs font-medium text-muted hover:bg-fill hover:text-ink"
      >
        {show ? "Hide" : "Show"}
      </button>
    </span>
  );
}

/** A file input drawn as a button with the chosen file's name beside it. */
export function FilePick({
  inputRef,
  accept,
  label,
  fileName,
  busy = false,
  onFile,
}: {
  inputRef: React.RefObject<HTMLInputElement | null>;
  accept: string;
  /** Read by screen readers and shown on the button. */
  label: string;
  fileName?: string | null;
  busy?: boolean;
  onFile: (f: File | null) => void;
}) {
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
      <input ref={inputRef} type="file" accept={accept} className="qm-sr-only" tabIndex={-1} aria-hidden onChange={(e) => onFile(e.target.files?.[0] ?? null)} />
      <Button onClick={() => inputRef.current?.click()} loading={busy}>
        {label}
      </Button>
      <span className={cn("min-w-0 break-all text-xs", fileName ? "qm-fig text-ink" : "text-muted")}>{fileName || "No file chosen"}</span>
    </div>
  );
}
