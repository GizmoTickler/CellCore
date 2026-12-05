/** Joins class names, skipping falsy values. For the boot path, which does not need conflict resolution. */
export function cx(...parts: Array<string | false | null | undefined>): string {
  let out = "";
  for (const p of parts) if (p) out += out ? ` ${p}` : p;
  return out;
}
