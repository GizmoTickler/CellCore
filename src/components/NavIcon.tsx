import { Activity, Gauge, Globe, Signal, SlidersVertical, Terminal } from "lucide-react";
import type { NavSection } from "../lib/nav";

const ICONS = { now: Activity, radio: Signal, network: Globe, pulse: Gauge, system: SlidersVertical, admin: Terminal } as const;

/** Section icons: 16 px, 1.75 stroke in the rail; the tab bar sizes its own. */
export function NavIcon({ name, className }: { name: NavSection["icon"]; className?: string }) {
  const Icon = ICONS[name];
  return <Icon className={className} strokeWidth={1.75} aria-hidden />;
}
