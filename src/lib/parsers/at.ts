import type { AtCommandItem } from "../../types/cellcore";

export function extractAtResponse(
  input: AtCommandItem[] | { items?: AtCommandItem[] } | undefined,
  cmd: string
): string {
  const items = Array.isArray(input) ? input : input?.items;
  if (!Array.isArray(items)) return "";
  const target = cmd.trim().toUpperCase();
  const exact = items.find((i) => i.command.trim().toUpperCase() === target);
  if (exact) return exact.response ?? "";
  const partial = items.find((i) => i.command.toUpperCase().includes(target));
  return partial?.response ?? "";
}

export function cleanAtLines(resp: string): string[] {
  return resp
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(
      (l) =>
        l.length > 0 &&
        l !== "OK" &&
        l !== "ERROR" &&
        !/^\+CM[ES]\s*ERROR/i.test(l) &&
        !/^AT(?:[+\w=?"/,\-.;*#]*)$/i.test(l)
    );
}

export function unquote(v: string | undefined): string {
  if (!v) return "";
  const s = v.trim();
  if (s === "-" || s === "null" || s === "N/A") return "";
  return s.replace(/^"(.*)"$/, "$1").trim();
}

export function toInt(v: string | undefined): number | null {
  const s = unquote(v);
  if (!s) return null;
  const n = Number(s);
  return Number.isFinite(n) ? Math.trunc(n) : null;
}

export function toFloat(v: string | undefined): number | null {
  const s = unquote(v);
  if (!s) return null;
  const n = Number(s);
  return Number.isFinite(n) ? n : null;
}

export function splitCsvFields(line: string): string[] {
  const fields: string[] = [];
  let cur = "";
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      inQuotes = !inQuotes;
      cur += ch;
    } else if (ch === "," && !inQuotes) {
      fields.push(cur.trim());
      cur = "";
    } else {
      cur += ch;
    }
  }
  fields.push(cur.trim());
  return fields;
}

export function parseScalarAtValue(resp: string, prefix: string): string {
  for (const line of cleanAtLines(resp)) {
    if (prefix) {
      if (line.startsWith(prefix)) {
        return unquote(line.slice(prefix.length).replace(/^[\s:]+/, ""));
      }
      continue;
    }
    return unquote(line);
  }
  return "";
}
