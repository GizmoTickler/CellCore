/**
 * Recovery from stale or unreachable code chunks.
 *
 * Asset file names are content-hashed and the gateway updates itself in place, so a tab opened
 * before an update asks for chunk names that no longer exist. The dynamic import then rejects
 * (the server answers with the HTML shell or a 404). One guarded reload fetches the new shell,
 * but only after the gateway confirmed that it serves another build: a network failure produces
 * the same error, and then the error boundary shows a manual retry instead of reloading.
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

let reloading = false;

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
  // Several failed imports can ask at once; the page reloads once and all of them stay pending.
  if (reloading) return true;
  const now = Date.now();
  if (!mayAutoReload(readLastReload(), now)) return false;
  try {
    sessionStorage.setItem(RELOAD_AT_KEY, String(now));
  } catch {
    // Without storage the guard cannot work; do not risk a loop.
    return false;
  }
  reloading = true;
  window.location.reload();
  return true;
}

/** The entry script this tab is running, as a path: "/assets/index-abc123.js". Null in dev. */
export function currentEntryPath(): string | null {
  if (typeof document === "undefined") return null;
  for (const el of Array.from(document.querySelectorAll<HTMLScriptElement>('script[type="module"][src]'))) {
    try {
      const path = new URL(el.src, window.location.href).pathname;
      if (path.includes("/assets/")) return path;
    } catch {
      // not a URL we can read; try the next script
    }
  }
  return null;
}

/**
 * Does this shell HTML belong to a different build than the one running? True only when it is
 * recognisably the console's shell (it links hashed files under assets/) and no longer names the
 * running entry script. Anything else (an error page, a proxy's sign-in page, an empty answer)
 * is not evidence of a new build.
 */
export function shellNamesOtherBuild(html: string, entryPath: string | null): boolean {
  if (!entryPath) return false;
  const file = entryPath.slice(entryPath.lastIndexOf("/") + 1);
  if (!file) return false;
  if (!/<script[^>]+type="module"[^>]+src="[^"]*assets\/[^"]+\.js"/i.test(html)) return false;
  return !html.includes(`assets/${file}`);
}

let buildCheck: Promise<boolean> | null = null;

/**
 * Ask the gateway whether it now serves a different build. A browser reports a missing chunk
 * (stale build) and a plain network failure with the same error, and reloading during a network
 * failure would replace the console with the browser's error page and throw away unsaved input.
 * So a reload needs proof: the gateway answers, and its shell names another entry script.
 */
export function gatewayServesNewBuild(): Promise<boolean> {
  buildCheck ??= (async () => {
    try {
      const res = await fetch("/", { cache: "no-store", credentials: "same-origin", headers: { Accept: "text/html" } });
      if (!res.ok || !(res.headers.get("content-type") ?? "").includes("text/html")) return false;
      return shellNamesOtherBuild(await res.text(), currentEntryPath());
    } catch {
      return false;
    }
  })().finally(() => {
    buildCheck = null;
  });
  return buildCheck;
}

/** Reload for a chunk failure only when the gateway demonstrably serves a new build. */
export async function reloadIfNewBuild(): Promise<boolean> {
  return (await gatewayServesNewBuild()) && reloadForNewBuild();
}

/**
 * Wrap a dynamic import so a stale-chunk failure triggers the guarded reload. While the page is
 * reloading the returned promise stays pending, so no error flashes on screen. A failure that is
 * not a new build (the gateway is unreachable) is rethrown for the error boundary, which offers a
 * manual reload and leaves the rest of the console and its state alone.
 */
export function importWithReload<T>(load: () => Promise<T>): () => Promise<T> {
  return () =>
    load().catch(async (err: unknown) => {
      if (isChunkLoadError(err) && (await reloadIfNewBuild())) {
        return new Promise<T>(() => {});
      }
      throw err;
    });
}

/**
 * Vite fires this when a preloaded chunk or its CSS fails. The event is left to throw, so the
 * failed import rejects and reaches `importWithReload` or the error boundary; this handler only
 * covers imports that have neither.
 */
export function installPreloadErrorHandler(): void {
  window.addEventListener("vite:preloadError", () => {
    void reloadIfNewBuild();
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

const SKEW_RELOAD_KEY = "qm-skew-reload-for";

/**
 * After an upgrade the service worker may have served the old cached shell while the gateway
 * restarted, so the tab runs the old console against the new daemon. Is an automatic reload due?
 * Once per daemon version per tab: `triedFor` is the daemon version a reload was last attempted
 * for, so a skew that a reload does not cure (the gateway still serves this build) never loops.
 */
export function skewReloadDue(skew: boolean, daemonVersion: string | null | undefined, triedFor: string | null): boolean {
  const d = (daemonVersion ?? "").trim();
  return skew && d !== "" && triedFor !== d;
}

/**
 * Version skew was detected (the gateway came back with another version): reload once, and only
 * when the gateway demonstrably serves another build (`reloadIfNewBuild`, which also keeps its own
 * 60 s guard). Without session storage nothing is attempted: the guard could not hold.
 */
export async function reloadOnceForSkew(daemonVersion: string): Promise<boolean> {
  let triedFor: string | null;
  try {
    triedFor = sessionStorage.getItem(SKEW_RELOAD_KEY);
  } catch {
    return false;
  }
  if (!skewReloadDue(true, daemonVersion, triedFor)) return false;
  try {
    sessionStorage.setItem(SKEW_RELOAD_KEY, daemonVersion.trim());
  } catch {
    return false;
  }
  return reloadIfNewBuild();
}
