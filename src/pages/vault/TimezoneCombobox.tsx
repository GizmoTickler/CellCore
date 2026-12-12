import { useEffect, useId, useMemo, useRef, useState } from "react";
import { Check, ChevronDown, Search, X } from "lucide-react";

export function TimezoneCombobox({
  value,
  zones,
  onChange,
}: {
  value: string;
  zones: string[];
  onChange: (zone: string) => void;
}) {
  const listId = useId();
  const containerRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [activeIdx, setActiveIdx] = useState(0);

  const allZones = useMemo(() => {
    const list = zones.length > 0 ? zones : ["UTC"];
    return value && !list.includes(value) ? [value, ...list] : list;
  }, [zones, value]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return allZones;
    return allZones.filter((z) => z.toLowerCase().includes(q));
  }, [allZones, query]);

  useEffect(() => {
    setActiveIdx(0);
  }, [query, open]);

  useEffect(() => {
    if (!open) return;
    const onOutside = (ev: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(ev.target as Node)) {
        setOpen(false);
      }
    };
    document.addEventListener("mousedown", onOutside);
    return () => document.removeEventListener("mousedown", onOutside);
  }, [open]);

  const selectZone = (zone: string) => {
    onChange(zone);
    setOpen(false);
    setQuery("");
  };

  const onKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setActiveIdx((i) => Math.min(filtered.length - 1, i + 1));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setActiveIdx((i) => Math.max(0, i - 1));
    } else if (e.key === "Enter" && filtered[activeIdx]) {
      e.preventDefault();
      selectZone(filtered[activeIdx]);
    } else if (e.key === "Escape") {
      e.preventDefault();
      setOpen(false);
    }
  };

  return (
    <div ref={containerRef} className="relative text-xs">
      <button
        type="button"
        role="combobox"
        aria-expanded={open}
        aria-controls={listId}
        aria-label="Select timezone"
        onClick={() => {
          setOpen((v) => !v);
          window.setTimeout(() => inputRef.current?.focus(), 0);
        }}
        className="og-input flex w-full items-center justify-between gap-2 text-left font-mono"
      >
        <span className="truncate text-ink">{value || "UTC"}</span>
        <span className="inline-flex shrink-0 items-center gap-1 text-[10px] text-muted">
          <span className="tabular">{allZones.length} zones</span>
          <ChevronDown className="h-3.5 w-3.5" aria-hidden />
        </span>
      </button>

      {open && (
        <div className="mt-1.5 rounded-xl border border-rule-strong bg-raised p-2 shadow-lg">
          <div className="relative mb-1.5 flex items-center">
            <Search className="pointer-events-none absolute left-2.5 h-3.5 w-3.5 text-muted" aria-hidden />
            <input
              ref={inputRef}
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={onKeyDown}
              placeholder={`Filter all ${allZones.length} IANA timezones (e.g. America/New_York)…`}
              aria-label="Filter timezones"
              className="og-input pl-8 pr-7 font-mono text-xs"
            />
            {query && (
              <button
                type="button"
                onClick={() => setQuery("")}
                aria-label="Clear timezone filter"
                className="absolute right-2 text-muted hover:text-ink"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            )}
          </div>
          <div className="mb-1 flex items-center justify-between px-1 text-[10px] text-muted">
            <span className="tabular">
              Showing {filtered.length} of {allZones.length} timezones
            </span>
            <span>↑/↓ Enter</span>
          </div>
          <div id={listId} role="listbox" className="max-h-56 space-y-0.5 overflow-y-auto">
            {filtered.length === 0 ? (
              <div className="px-2 py-3 text-center text-muted">No matching timezone</div>
            ) : (
              filtered.map((zone, idx) => {
                const selected = zone === value;
                const active = idx === activeIdx;
                return (
                  <button
                    key={zone}
                    type="button"
                    role="option"
                    aria-selected={selected}
                    onMouseEnter={() => setActiveIdx(idx)}
                    onClick={() => selectZone(zone)}
                    className={`flex w-full items-center justify-between rounded-lg px-2 py-1.5 text-left font-mono text-[11px] ${
                      selected
                        ? "bg-accent-soft text-accent-ink"
                        : active
                          ? "bg-fill text-ink"
                          : "text-ink-2 hover:bg-fill/70"
                    }`}
                  >
                    <span className="truncate">{zone}</span>
                    {selected && <Check className="h-3.5 w-3.5 shrink-0" aria-hidden />}
                  </button>
                );
              })
            )}
          </div>
        </div>
      )}
    </div>
  );
}
