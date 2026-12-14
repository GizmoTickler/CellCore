import { useCallback, useEffect, useRef, useState } from "react";
import { useToastStore } from "@/stores/toast-store";

export type CompassSource = "live" | "manual";

interface IosDeviceOrientationEvent extends DeviceOrientationEvent {
  webkitCompassHeading?: number;
}

interface DeviceOrientationCtor {
  requestPermission?: () => Promise<"granted" | "denied">;
}

export function normalizeDeg(deg: number): number {
  return ((deg % 360) + 360) % 360;
}

const COMPASS_THROTTLE_MS = 100;

/**
 * Manages live magnetometer heading across Android (`deviceorientationabsolute`) and
 * iOS Safari (`DeviceOrientationEvent.requestPermission()` + `webkitCompassHeading`),
 * rounded to 1° and throttled to 10 Hz to avoid sensor-rate React re-renders.
 */
export function useAimCompass() {
  const [headingDeg, setHeadingDeg] = useState(0);
  const [compassSource, setCompassSource] = useState<CompassSource>("manual");
  const [compassArmed, setCompassArmed] = useState(false);
  const lastUpdateRef = useRef(0);
  const lastDegRef = useRef<number | null>(null);

  const handleOrientation = useCallback((ev: Event) => {
    const dev = ev as IosDeviceOrientationEvent;
    let raw: number | null = null;
    if (typeof dev.webkitCompassHeading === "number" && Number.isFinite(dev.webkitCompassHeading)) {
      raw = dev.webkitCompassHeading;
    } else if (
      typeof dev.alpha === "number" &&
      Number.isFinite(dev.alpha) &&
      (ev.type === "deviceorientationabsolute" || dev.absolute)
    ) {
      raw = 360 - dev.alpha;
    }
    if (raw == null) return;

    const now = performance.now();
    const rounded = Math.round(normalizeDeg(raw)) % 360;
    if (lastDegRef.current === rounded || now - lastUpdateRef.current < COMPASS_THROTTLE_MS) {
      return;
    }
    lastUpdateRef.current = now;
    lastDegRef.current = rounded;
    setHeadingDeg(rounded);
    setCompassSource("live");
  }, []);

  useEffect(() => {
    window.addEventListener("deviceorientationabsolute", handleOrientation);
    window.addEventListener("deviceorientation", handleOrientation);
    return () => {
      window.removeEventListener("deviceorientationabsolute", handleOrientation);
      window.removeEventListener("deviceorientation", handleOrientation);
    };
  }, [handleOrientation, compassArmed]);

  const enableCompass = useCallback(async () => {
    if (typeof window === "undefined" || typeof DeviceOrientationEvent === "undefined") {
      setCompassSource("manual");
      useToastStore.getState().push("Magnetometer unavailable", "info", "Using Manual Scrub azimuth slider.");
      return;
    }
    const ctor = DeviceOrientationEvent as unknown as DeviceOrientationCtor;
    if (typeof ctor.requestPermission === "function") {
      try {
        const res = await ctor.requestPermission();
        if (res === "granted") {
          setCompassArmed(true);
          useToastStore
            .getState()
            .push("iOS Compass permission granted", "success", "Rotate phone to read live magnetometer.");
        } else {
          setCompassSource("manual");
          useToastStore.getState().push("Compass permission denied", "info", "Using Manual Scrub azimuth slider.");
        }
      } catch (e) {
        setCompassSource("manual");
        useToastStore
          .getState()
          .push("Compass request failed", "error", e instanceof Error ? e.message : String(e));
      }
      return;
    }
    setCompassArmed(true);
    useToastStore
      .getState()
      .push(
        compassSource === "live" ? "Live Magnetometer active" : "Listening for magnetometer",
        "info",
        compassSource === "live"
          ? "Compass heading locked to sensor."
          : "If on desktop without a magnetometer, use Manual Scrub."
      );
  }, [compassSource]);

  const setManualHeading = useCallback((deg: number) => {
    setCompassSource("manual");
    setHeadingDeg(normalizeDeg(deg));
  }, []);

  return { headingDeg, compassSource, enableCompass, setManualHeading };
}
