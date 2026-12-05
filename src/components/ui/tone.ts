/** The four status tones plus "muted" (no status). Colour never appears without a word beside it. */
export type Tone = "good" | "warn" | "bad" | "info" | "muted";

/** Tone names used before the redesign, still accepted by components so old call sites compile. */
export type LegacyTone = "jade" | "saffron" | "crimson" | "ember" | "berry" | "sun" | "neutral";

const MAP: Record<string, Tone> = {
  good: "good",
  warn: "warn",
  bad: "bad",
  info: "info",
  muted: "muted",
  jade: "good",
  success: "good",
  emerald: "good",
  saffron: "warn",
  warning: "warn",
  amber: "warn",
  crimson: "bad",
  danger: "bad",
  rose: "bad",
  ember: "info",
  berry: "info",
  sun: "info",
  cyan: "info",
  accent: "info",
  neutral: "muted",
  sage: "muted",
  plum: "muted",
};

export function toTone(t: string | null | undefined): Tone {
  return (t && MAP[t]) || "muted";
}
