/**
 * `React.lazy` that can be warmed up ahead of use.
 *
 * A plain lazy component suspends on its first render even when its chunk is already in the
 * module cache, and React then holds the revealed content back for about 300 ms after the
 * fallback was shown. A component made here renders directly, without suspending, once its chunk
 * has been loaded (by `preload()` or an earlier visit), so a tab whose code was warmed up opens at
 * once.
 */
import { createElement, lazy, useState, type ComponentType } from "react";
import { importWithReload } from "./chunk-reload.ts";

export type Preloadable<T> = T & {
  /** Fetch the chunk now. Never rejects; a failed load is retried when the component renders. */
  preload: () => Promise<void>;
};

export function lazyPreload<T extends ComponentType<any>>(factory: () => Promise<{ default: T }>): Preloadable<T> {
  let loaded: T | null = null;
  let pending: Promise<{ default: T }> | null = null;
  const load = () => {
    pending ??= factory().then(
      (m) => {
        loaded = m.default;
        return m;
      },
      (err: unknown) => {
        pending = null;
        throw err;
      }
    );
    return pending;
  };
  // Rendering goes through the stale-chunk recovery; a background preload never reloads the page.
  const Lazy = lazy(importWithReload(load));
  function PreloadableComponent(props: object) {
    // Chosen once per mounted instance: switching from the lazy wrapper to the loaded component
    // would change the element type and remount the subtree.
    const [Impl] = useState<ComponentType<any>>(() => loaded ?? Lazy);
    return createElement(Impl, props);
  }
  const C = PreloadableComponent as unknown as Preloadable<T>;
  C.preload = () =>
    load().then(
      () => undefined,
      () => undefined
    );
  return C;
}

/** Run `fn` once the browser is idle (or after a short delay where there is no idle callback). */
export function whenIdle(fn: () => void, timeoutMs = 4_000): void {
  if (typeof window === "undefined") return;
  if (typeof window.requestIdleCallback === "function") window.requestIdleCallback(fn, { timeout: timeoutMs });
  else window.setTimeout(fn, 1_200);
}

/** Warm up the given components' chunks when the browser is idle. */
export function preloadWhenIdle(...components: Array<{ preload: () => Promise<void> }>): void {
  whenIdle(() => {
    for (const c of components) void c.preload();
  });
}
