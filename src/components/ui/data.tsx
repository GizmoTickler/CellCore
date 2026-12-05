import React from "react";
import { ChevronDown, ChevronUp } from "lucide-react";
import { cn } from "../../lib/utils";
import { withUnitMark } from "./layout";

export interface Column<T> {
  id: string;
  header: React.ReactNode;
  /** Cell content. */
  cell: (row: T, index: number) => React.ReactNode;
  align?: "left" | "right";
  /** A mono, tabular figure column. */
  num?: boolean;
  /**
   * 1 (default) always shows. 2 and 3 leave the row below 640 px; their values then appear on
   * the row's detail line as "header value", in column order.
   */
  priority?: 1 | 2 | 3;
  /** Fixed column width, any CSS length. */
  width?: string;
  /** Makes the header a sort button. The caller owns the order. */
  sortable?: boolean;
  /** Text for the folded detail line when `cell` is not plain text (a bar, an icon). */
  foldText?: (row: T) => React.ReactNode;
  /** Never repeat this column on the folded detail line. */
  noFold?: boolean;
  wrap?: boolean;
}

/**
 * The table. Real `<table>` semantics, column headers with scope, optional sorting state, a
 * footer and an empty state. On phones low-priority columns fold into a second line per row
 * instead of forcing a horizontal scroll.
 */
export function DataTable<T>({
  columns,
  rows,
  rowKey,
  caption,
  empty,
  footer,
  sort,
  onSort,
  rowActions,
  onRowClick,
  className,
  dense = false,
}: {
  columns: Array<Column<T>>;
  rows: readonly T[];
  rowKey: (row: T, index: number) => string | number;
  /** Read by screen readers; not shown. */
  caption: string;
  empty?: React.ReactNode;
  footer?: React.ReactNode;
  sort?: { id: string; dir: "asc" | "desc" } | null;
  onSort?: (id: string) => void;
  rowActions?: (row: T) => React.ReactNode;
  onRowClick?: (row: T) => void;
  className?: string;
  dense?: boolean;
}) {
  const folded = columns.filter((c) => (c.priority ?? 1) > 1 && !c.noFold);
  const span = columns.length + (rowActions ? 1 : 0);
  // On a phone a table left with one column needs no header row.
  const solo = columns.filter((c) => (c.priority ?? 1) === 1).length <= 1;
  if (rows.length === 0 && empty) return <>{empty}</>;
  return (
    <table className={cn("qm-tbl", className)} style={dense ? ({ "--qm-row-h": "32px" } as React.CSSProperties) : undefined}>
      <caption className="qm-sr-only">{caption}</caption>
      <thead data-solo={solo ? "" : undefined}>
        <tr>
          {columns.map((c) => {
            const active = sort?.id === c.id;
            return (
              <th
                key={c.id}
                scope="col"
                data-align={c.align}
                data-priority={c.priority}
                style={c.width ? { width: c.width } : undefined}
                aria-sort={c.sortable ? (active ? (sort!.dir === "asc" ? "ascending" : "descending") : "none") : undefined}
              >
                {c.sortable && onSort ? (
                  <button type="button" onClick={() => onSort(c.id)}>
                    {c.header}
                    {active && (sort!.dir === "asc" ? <ChevronUp className="h-3 w-3" aria-hidden /> : <ChevronDown className="h-3 w-3" aria-hidden />)}
                  </button>
                ) : (
                  c.header
                )}
              </th>
            );
          })}
          {rowActions && (
            <th scope="col" data-align="right">
              <span className="qm-sr-only">Actions</span>
            </th>
          )}
        </tr>
      </thead>
      <tbody>
        {rows.map((row, i) => {
          const key = rowKey(row, i);
          return (
            <React.Fragment key={key}>
              <tr onClick={onRowClick ? () => onRowClick(row) : undefined} className={onRowClick ? "cursor-pointer" : undefined} data-folds={folded.length > 0 ? "" : undefined}>
                {columns.map((c) => (
                  <td key={c.id} data-align={c.align} data-num={c.num ? "" : undefined} data-priority={c.priority} data-wrap={c.wrap ? "" : undefined}>
                    {c.num ? withUnitMark(c.cell(row, i)) : c.cell(row, i)}
                  </td>
                ))}
                {rowActions && <td data-align="right">{rowActions(row)}</td>}
              </tr>
              {folded.length > 0 && (
                <tr data-fold aria-hidden>
                  <td colSpan={span}>
                    {folded.map((c) => (
                      <span key={c.id} className="inline-block">
                        {c.header} <span>{c.foldText ? c.foldText(row) : c.cell(row, i)}</span>
                      </span>
                    ))}
                  </td>
                </tr>
              )}
            </React.Fragment>
          );
        })}
      </tbody>
      {footer && (
        <tfoot>
          <tr>
            <td colSpan={span}>{footer}</td>
          </tr>
        </tfoot>
      )}
    </table>
  );
}

/** Tiny inline trend line: 1.25 px, no fill, no axes. The number beside it carries the value. */
export function Sparkline({
  values,
  color = "var(--qm-ink-2)",
  height = 24,
  className,
}: {
  values: Array<number | null | undefined>;
  color?: string;
  height?: number;
  className?: string;
}) {
  const pts = values.map((v) => (v == null || !Number.isFinite(v) ? null : v));
  const nums = pts.filter((v): v is number => v != null);
  if (nums.length < 2) return <div aria-hidden className={className} style={{ height }} />;
  const w = 200;
  const min = Math.min(...nums);
  const max = Math.max(...nums);
  const span = max - min || 1;
  const step = w / Math.max(1, pts.length - 1);
  let d = "";
  pts.forEach((v, i) => {
    if (v == null) return;
    d += `${d ? "L" : "M"}${(i * step).toFixed(1)} ${(height - 2 - ((v - min) / span) * (height - 4)).toFixed(1)} `;
  });
  return (
    <svg aria-hidden focusable="false" viewBox={`0 0 ${w} ${height}`} preserveAspectRatio="none" className={cn("w-full overflow-visible", className)} style={{ height }}>
      <path d={d} fill="none" style={{ stroke: color }} strokeWidth="1.25" strokeLinejoin="round" strokeLinecap="round" vectorEffect="non-scaling-stroke" />
    </svg>
  );
}
