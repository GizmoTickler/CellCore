/** The four status tones plus "muted" (no status). Colour never appears without a word beside it. */
export type Tone = "good" | "warn" | "bad" | "info" | "muted";

const MAP: Record<string, Tone> = {
  good: "good",
  success: "good",
  warn: "warn",
  warning: "warn",
  bad: "bad",
  danger: "bad",
  info: "info",
  accent: "info",
};

/** Maps a tone or a badge variant onto a tone; anything unknown is "muted". */
export function toTone(t: string | null | undefined): Tone {
  return (t && MAP[t]) || "muted";
}
