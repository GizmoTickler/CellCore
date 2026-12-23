import { useWsStore } from "@/stores/ws-store";
import { formatTemp, NO_DATA } from "@/lib/format";

export type DistanceUnit = "mi" | "km";

/** "1.24 mi" and "820 ft", or "2.00 km" and "250 m". */
export function formatDistance(meters: number | null | undefined, unit: DistanceUnit): string {
  if (meters == null || !Number.isFinite(meters) || meters <= 0) return NO_DATA;
  if (unit === "km") return meters >= 1000 ? `${(meters / 1000).toFixed(2)} km` : `${Math.round(meters)} m`;
  const miles = meters / 1609.344;
  return miles >= 0.2 ? `${miles.toFixed(2)} mi` : `${Math.round(meters / 0.3048)} ft`;
}

/** Distances in the unit chosen under Maintenance. */
export function useDistance(): (meters: number | null | undefined) => string {
  const unit = useWsStore((s) => s.settings?.measurementUnit ?? "mi");
  return (meters) => formatDistance(meters, unit);
}

/** Temperatures in the unit chosen under Maintenance. */
export function useTemperature(): (celsius: number | null | undefined) => string {
  const unit = useWsStore((s) => s.settings?.temperatureUnit ?? "celsius");
  return (celsius) => formatTemp(celsius == null ? celsius : Math.round(celsius), unit);
}
