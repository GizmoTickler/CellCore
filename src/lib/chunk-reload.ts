/**
 * Recovery from stale or unreachable code chunks.
 *
 * Asset file names are content-hashed and the gateway updates itself in place, so a tab opened
 * before an update asks for chunk names that no longer exist. The dynamic import then rejects
 * (the server answers with the HTML shell or a 404). One guarded reload fetches the new shell;
 * the guard stops a reload loop when the gateway itself is broken or unreachable, in which case
 * the error boundary shows a manual retry instead.
 */

const RELOAD_AT_KEY = "qm-chunk-reload-at";
/** At most one automatic reload per this window. */
export const RELOAD_GUARD_MS = 60_000;

const CHUNK_ERROR_PATTERNS = [
  /dynamically imported module/i,
  /importing a module script failed/i,
  /module script.*mime type/i,
  /unable to preload css/i,
  /failed to load module script/i,
  /loading chunk/i,
  /loading css chunk/i,
];

export function isChunkLoadError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : typeof err === "string" ? err : "";
  return CHUNK_ERROR_PATTERNS.some((re) => re.test(msg));
}

/** Pure guard: may an automatic reload happen now, given when the last one did? */
export function mayAutoReload(lastReloadAt: number | null, now: number, guardMs = RELOAD_GUARD_MS): boolean {
  if (lastReloadAt == null || !Number.isFinite(lastReloadAt)) return true;
  return now - lastReloadAt > guardMs || now < lastReloadAt;
}

function readLastReload(): number | null {
  try {
    const raw = sessionStorage.getItem(RELOAD_AT_KEY);
    return raw ? Number(raw) : null;
  } catch {
    return null;
  }
}

/**
 * Reload once to pick up a new build. Returns false when the guard refused (a reload already
 * happened moments ago), so the caller can surface the error instead.
 */
export function reloadForNewBuild(): boolean {
  const now = Date.now();
  if (!mayAutoReload(readLastReload(), now)) return false;
  try {
    sessionStorage.setItem(RELOAD_AT_KEY, String(now));
  } catch {
    // Without storage the guard cannot work; do not risk a loop.
    return false;
  }
  window.location.reload();
  return true;
}

/**
 * Wrap a dynamic import so a stale-chunk failure triggers the guarded reload. While the page is
 * reloading the returned promise stays pending, so no error flashes on screen.
 */
export function importWithReload<T>(load: () => Promise<T>): () => Promise<T> {
  return () =>
    load().catch((err: unknown) => {
      if (isChunkLoadError(err) && reloadForNewBuild()) {
        return new Promise<T>(() => {});
      }
      throw err;
    });
}

/** Vite fires this when a preloaded chunk or its CSS fails; same recovery as a failed import. */
export function installPreloadErrorHandler(): void {
  window.addEventListener("vite:preloadError", (event) => {
    if (reloadForNewBuild()) event.preventDefault();
  });
}

/**
 * Compare the running bundle with the daemon's version. Both are the package version, so a
 * difference means this tab is running an older (or newer) UI than the gateway serves.
 */
export function isVersionSkew(appVersion: string, daemonVersion: string | null | undefined): boolean {
  const a = appVersion.trim().replace(/^v/i, "");
  const d = (daemonVersion ?? "").trim().replace(/^v/i, "");
  if (!a || !d) return false;
  return a !== d;
}
