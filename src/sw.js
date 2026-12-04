/*
 * CellCore service worker (hand-written; the build fills in the two placeholders below).
 *
 * Purpose: the console must still open when the gateway is restarting or unreachable, and show
 * its own "gateway unreachable" screen with auto-retry instead of the browser's error page.
 *
 *  - The hashed shell assets (entry script, vendor chunk, stylesheet, the two fonts) are
 *    precached at install and served cache-first: their names change with their content.
 *  - Other hashed files under /assets/ are cached as they are first used.
 *  - A navigation goes to the network first (so a new build is picked up at once); if the gateway
 *    does not answer within NAV_TIMEOUT_MS the cached shell is served and the app's own
 *    unreachable screen takes over.
 *  - /api/ is never touched, and an HTML answer is never stored for an asset URL (an older
 *    gateway answers a missing asset with the HTML shell).
 */
const VERSION = "__SW_VERSION__";
const PRECACHE = "__SW_PRECACHE__";
const SHELL_CACHE = "cellcore-shell-" + VERSION;
const SHELL_URL = "/";
const NAV_TIMEOUT_MS = 4000;

function isHtml(response) {
  return (response.headers.get("content-type") || "").indexOf("text/html") !== -1;
}

function storable(response) {
  return response && response.ok && response.type === "basic";
}

/* A response that followed a redirect cannot answer a navigation; store a plain copy instead. */
async function plain(response) {
  if (!response.redirected) return response;
  const body = await response.blob();
  return new Response(body, { status: response.status, statusText: response.statusText, headers: response.headers });
}

self.addEventListener("install", (event) => {
  event.waitUntil(
    (async () => {
      const cache = await caches.open(SHELL_CACHE);
      const shell = await fetch(SHELL_URL, { cache: "no-store", credentials: "same-origin" });
      if (storable(shell) && isHtml(shell)) await cache.put(SHELL_URL, await plain(shell));
      await Promise.all(
        PRECACHE.map(async (url) => {
          const res = await fetch(url, { credentials: "same-origin" });
          if (!storable(res) || isHtml(res)) throw new Error("precache failed: " + url);
          await cache.put(url, res);
        })
      );
      await self.skipWaiting();
    })()
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    (async () => {
      const names = await caches.keys();
      await Promise.all(names.filter((n) => n.indexOf("cellcore-shell-") === 0 && n !== SHELL_CACHE).map((n) => caches.delete(n)));
      await self.clients.claim();
    })()
  );
});

async function navigation(request) {
  const cache = await caches.open(SHELL_CACHE);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), NAV_TIMEOUT_MS);
  try {
    const res = await fetch(request, { signal: controller.signal });
    if (storable(res) && isHtml(res)) await cache.put(SHELL_URL, await plain(res.clone()));
    // A gateway that is up but failing (5xx while services restart) still gets the cached shell.
    if (res.status >= 500) {
      const cached = await cache.match(SHELL_URL);
      if (cached) return cached;
    }
    return res;
  } catch (err) {
    const cached = await cache.match(SHELL_URL);
    if (cached) return cached;
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

async function asset(request) {
  const cache = await caches.open(SHELL_CACHE);
  const cached = await cache.match(request);
  if (cached) return cached;
  const res = await fetch(request);
  if (storable(res) && !isHtml(res)) await cache.put(request, res.clone());
  return res;
}

self.addEventListener("fetch", (event) => {
  const request = event.request;
  if (request.method !== "GET") return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.indexOf("/api/") === 0) return;
  if (request.mode === "navigate") {
    event.respondWith(navigation(request));
    return;
  }
  if (url.pathname.indexOf("/assets/") === 0) {
    event.respondWith(asset(request));
  }
});
