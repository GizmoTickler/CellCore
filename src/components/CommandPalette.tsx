import React, { useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { Search } from "lucide-react";
import { NAV } from "../lib/nav";
import { cn } from "../lib/utils";
import { navigate } from "../stores/route-store";
import { Kbd } from "./ui";
import { NavIcon } from "./NavIcon";

export interface PaletteAction {
  id: string;
  label: string;
  hint?: string;
  keywords?: string;
  icon: React.ReactNode;
  tone?: "danger";
  run: () => void;
}

interface Entry {
  id: string;
  group: "Go to" | "Actions";
  label: string;
  hint: string;
  haystack: string;
  icon: React.ReactNode;
  tone?: "danger";
  run: () => void;
}

/**
 * Lower-case and drop the separators used in labels ("Diagnostics › Latency", "TTL · MTU · DNS",
 * "Profiles & MBN") so a label typed or pasted in full matches its entry.
 */
export function normalize(s: string): string {
  return s
    .toLowerCase()
    .replace(/[›»>·•&|/,:;()]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

/**
 * Filter (every term must appear) and rank: the exact label first, then labels that start
 * with the query, then labels that contain every term, then the rest. Ties keep NAV order.
 */
export function rankEntries<E extends { label: string; haystack: string }>(entries: E[], query: string): E[] {
  const qn = normalize(query);
  const terms = qn.split(" ").filter(Boolean);
  if (!terms.length) return entries;
  const score = (e: E) => {
    const label = normalize(e.label);
    if (label === qn) return 1000;
    // the sub-view label alone ("Latency" for "Diagnostics › Latency")
    if (label.endsWith(` ${qn}`)) return 800;
    if (label.startsWith(qn)) return 600;
    if (terms.every((t) => label.split(" ").includes(t))) return 400;
    if (terms.every((t) => label.includes(t))) return 300;
    if (label.startsWith(terms[0])) return 100;
    return 0;
  };
  return entries
    .filter((e) => terms.every((t) => e.haystack.includes(t)))
    .map((e, i) => ({ e, i, s: score(e) }))
    .sort((a, b) => b.s - a.s || a.i - b.i)
    .map((x) => x.e);
}

export function CommandPalette({
  open,
  onClose,
  actions,
}: {
  open: boolean;
  onClose: () => void;
  actions: PaletteAction[];
}) {
  if (!open) return null;
  return <CommandPaletteDialog onClose={onClose} actions={actions} />;
}

function CommandPaletteDialog({
  onClose,
  actions,
}: {
  onClose: () => void;
  actions: PaletteAction[];
}) {
  const [q, setQ] = useState("");
  const [cursor, setCursor] = useState(0);
  const dialogRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLDivElement>(null);

  const entries = useMemo<Entry[]>(() => {
    const out: Entry[] = [];
    for (const sec of NAV) {
      out.push({
        id: `go:${sec.route}`,
        group: "Go to",
        label: sec.label,
        hint: sec.hint,
        haystack: normalize(`${sec.label} ${sec.hint}`),
        icon: <NavIcon name={sec.icon} className="h-4 w-4" />,
        run: () => navigate(sec.route),
      });
      for (const sub of sec.subs) {
        out.push({
          id: `go:${sec.route}/${sub.id}`,
          group: "Go to",
          label: `${sec.label} › ${sub.label}`,
          hint: sub.hint,
          haystack: normalize(`${sec.label} ${sub.label} ${sub.hint} ${sub.keywords ?? ""}`),
          icon: <NavIcon name={sec.icon} className="h-4 w-4" />,
          run: () => navigate(sec.route, sub.id),
        });
      }
    }
    for (const a of actions) {
      out.push({
        id: `act:${a.id}`,
        group: "Actions",
        label: a.label,
        hint: a.hint ?? "",
        haystack: normalize(`${a.label} ${a.hint ?? ""} ${a.keywords ?? ""}`),
        icon: a.icon,
        tone: a.tone,
        run: a.run,
      });
    }
    return out;
  }, [actions]);

  const results = useMemo(() => rankEntries(entries, q), [entries, q]);

  useEffect(() => {
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    inputRef.current?.focus();
    const raf = window.requestAnimationFrame(() => inputRef.current?.focus());
    const keepFocus = (ev: FocusEvent) => {
      const t = ev.target as Node | null;
      if (t && dialogRef.current && !dialogRef.current.contains(t)) {
        inputRef.current?.focus();
      }
    };
    document.addEventListener("focusin", keepFocus, true);
    return () => {
      document.body.style.overflow = prevOverflow;
      window.cancelAnimationFrame(raf);
      document.removeEventListener("focusin", keepFocus, true);
    };
  }, []);

  useEffect(() => setCursor(0), [q]);

  useEffect(() => {
    listRef.current?.querySelector(`[data-idx="${cursor}"]`)?.scrollIntoView({ block: "nearest" });
  }, [cursor]);

  const choose = (e?: Entry) => {
    if (!e) return;
    onClose();
    e.run();
  };

  const onKey = (ev: React.KeyboardEvent) => {
    if (ev.key === "ArrowDown") {
      ev.preventDefault();
      setCursor((c) => Math.min(results.length - 1, c + 1));
    } else if (ev.key === "ArrowUp") {
      ev.preventDefault();
      setCursor((c) => Math.max(0, c - 1));
    } else if (ev.key === "Enter") {
      ev.preventDefault();
      choose(results[cursor]);
    } else if (ev.key === "Escape") {
      onClose();
    }
  };

  let lastGroup = "";
  const dialog = (
    <div
      ref={dialogRef}
      className="qm-scrim fixed inset-0 z-[80] flex items-start justify-center lg:p-4 lg:pt-[15vh]"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="Search and commands"
    >
      <div
        className="qm-sheet flex h-full w-full flex-col overflow-hidden bg-raised shadow-lg lg:h-auto lg:max-h-[60vh] lg:w-[560px] lg:rounded-[12px]"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex shrink-0 items-center gap-2.5 border-b border-rule pl-4 pr-2 pt-[env(safe-area-inset-top)]">
          <Search className="h-4 w-4 shrink-0 text-muted" aria-hidden />
          <input
            ref={inputRef}
            autoFocus
            value={q}
            onChange={(e) => setQ(e.target.value)}
            onKeyDown={onKey}
            placeholder="Search views, settings and actions"
            className="h-12 w-full bg-transparent text-[16px] text-ink placeholder:text-muted focus:outline-none lg:text-[14px]"
            aria-label="Search views, settings and actions"
            role="combobox"
            aria-expanded="true"
            aria-controls="qm-palette-list"
            aria-autocomplete="list"
            aria-activedescendant={results[cursor] ? `qm-palette-opt-${cursor}` : undefined}
          />
          <button type="button" onClick={onClose} className="qm-btn qm-btn-ghost qm-btn-sm lg:hidden">
            Cancel
          </button>
          <span className="pr-2 max-lg:hidden">
            <Kbd>esc</Kbd>
          </span>
        </div>
        <div ref={listRef} id="qm-palette-list" role="listbox" aria-label="Results" className="min-h-0 flex-1 overflow-y-auto p-1.5 pb-[calc(0.375rem+env(safe-area-inset-bottom))]">
          {results.length === 0 && (
            <div role="status" className="px-3 py-8 text-muted">
              Nothing matches “{q}”.
            </div>
          )}
          {results.map((e, i) => {
            const header = e.group !== lastGroup ? e.group : null;
            lastGroup = e.group;
            return (
              <React.Fragment key={e.id}>
                {header && (
                  <div role="presentation" className="qm-eyebrow px-2.5 pb-1 pt-3">
                    {header}
                  </div>
                )}
                <button
                  type="button"
                  role="option"
                  id={`qm-palette-opt-${i}`}
                  aria-selected={i === cursor}
                  tabIndex={-1}
                  data-idx={i}
                  onMouseMove={() => setCursor(i)}
                  onClick={() => choose(e)}
                  className={cn(
                    "relative flex h-10 w-full items-center gap-3 rounded-[4px] px-2.5 text-left max-lg:h-12",
                    i === cursor && "bg-fill before:absolute before:bottom-2 before:left-0 before:top-2 before:w-0.5 before:bg-accent"
                  )}
                >
                  <span className={cn("shrink-0", e.tone === "danger" ? "text-bad-ink" : "text-ink-2")}>{e.icon}</span>
                  <span className={cn("shrink-0 font-[550]", e.tone === "danger" ? "text-bad-ink" : "text-ink")}>{e.label}</span>
                  {e.hint && <span className="min-w-0 flex-1 truncate text-xs text-muted">{e.hint}</span>}
                </button>
              </React.Fragment>
            );
          })}
        </div>
      </div>
    </div>
  );
  return typeof document !== "undefined" ? createPortal(dialog, document.body) : dialog;
}
