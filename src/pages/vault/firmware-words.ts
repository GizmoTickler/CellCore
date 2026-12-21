import type { PillTone } from "@/components/shell/OrbitalPrimitives";
import { NO_DATA } from "@/lib/format";

/** "_a" as the daemon writes it, "A" as people say it. */
export const slotName = (slot: string | null | undefined): string => (slot ? slot.replace("_", "").toUpperCase() : NO_DATA);

export const OTA_STATE: Record<string, { label: string; tone: PillTone }> = {
  upToDate: { label: "Up to date", tone: "good" },
  updateAvailable: { label: "Update available", tone: "accent" },
  feedOlder: { label: "Newer than the feed", tone: "warn" },
  unknown: { label: "Not known, check the feed", tone: "neutral" },
};
