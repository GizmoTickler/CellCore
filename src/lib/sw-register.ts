/**
 * Registers the hand-written service worker (src/sw.js, emitted as /sw.js by the build).
 * Service workers need a secure context; over plain HTTP on the LAN the console simply runs
 * without one. Development builds never register it.
 */
export function registerServiceWorker(): void {
  if (!import.meta.env.PROD) return;
  if (typeof navigator === "undefined" || !("serviceWorker" in navigator) || !window.isSecureContext) return;
  window.addEventListener(
    "load",
    () => {
      navigator.serviceWorker.register("/sw.js", { scope: "/" }).catch(() => {
        // An untrusted certificate or a missing file: the console works without offline support.
      });
    },
    { once: true }
  );
}
