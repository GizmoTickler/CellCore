/*
 * CellCore service worker (hand-written; the build fills in the two placeholders below).
 *
 * Purpose: the console must still open when the gateway is restarting or unreachable, and show
 * its own "gateway unreachable" screen with auto-retry instead of the browser's error page.
 *
 *  - The hashed shell assets (entry script, vendor chunk, stylesheet, the two fonts) are
 *    precached at install and served cache-first: their names change with their content.
 *  - Other hashed files under /assets/ are cached as they are first used.
 *  - A navigation to the console's own shell (/, /index.html, /login.html) goes to the network
 *    first (so a new build is picked up at once); if the gateway does not answer within
 *    NAV_TIMEOUT_MS and a shell is cached, the cached shell is served and the app's own
 *    unreachable screen takes over. Any other document on this origin (LuCI is proxied under
 *    /cgi-bin/luci, /luci-static and /ubus) is never intercepted and never stored.
 *  - /api/ is never touched, and an HTML answer is never stored for an asset URL (an older
 *    gateway answers a missing asset with the HTML shell).
 *  - Kill switch for a rollback: every 3.x shell carries <meta name="cellcore-shell" content="3">.
 *    When the gateway answers a navigation with a console page that lacks it (2.1.1 after a
 *    downgrade), this worker unregisters itself, drops its caches and hands that page through.
 *    The logic has to live here: 2.1.1 cannot be changed, and it answers /sw.js with its HTML
 *    page, so the browser's own update check can never replace this worker with anything else.
 */
const VERSION = "__SW_VERSION__";
const PRECACHE = "__SW_PRECACHE__";
const SHELL_CACHE = "cellcore-shell-" + VERSION;
const SHELL_URL = "/";
const NAV_TIMEOUT_MS = 4000;

const SHELL_MARKER = /<meta\s+name="cellcore-shell"\s+content="(\d+)/i;

/* A 3.x (or later) console shell, as opposed to an older console or anything else. */
function isOurShell(text) {
  const m = SHELL_MARKER.exec(text);
  return m != null && Number(m[1]) >= 3;
}

/* The gateway runs an older console: stop controlling the page and forget every shell cache, so
   the next load comes from that console alone. */
async function retire() {
  try {
    await self.registration.unregister();
  } catch (_) {
    // already gone
  }
  const names = await caches.keys();
  await Promise.all(names.filter((n) => n.indexOf("cellcore-shell-") === 0).map((n) => caches.delete(n)));
}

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
      if (storable(shell) && isHtml(shell) && isOurShell(await shell.clone().text())) await cache.put(SHELL_URL, await plain(shell));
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

/* The console is a single page: only these paths are its shell. Everything else on this origin
   (LuCI under /cgi-bin/, /luci-static/, /ubus, downloads) is not ours to answer or to store. */
function isShellPath(pathname) {
  return pathname === "/" || pathname === "/index.html" || pathname === "/login.html";
}

async function navigation(request) {
  const cache = await caches.open(SHELL_CACHE);
  const cached = await cache.match(SHELL_URL);
  // The timeout exists to fall back to the cached shell. With nothing cached there is nothing to
  // fall back to, and aborting would only turn a slow answer into an error.
  const controller = cached ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), NAV_TIMEOUT_MS) : null;
  try {
    const res = await fetch(request, controller ? { signal: controller.signal } : undefined);
    if (storable(res) && isHtml(res)) {
      if (!isOurShell(await res.clone().text())) {
        // Rolled back to an older console: let it run without this worker (see the header).
        await retire();
        return res;
      }
      await cache.put(SHELL_URL, await plain(res.clone()));
    }
    // A gateway that is up but failing (5xx while services restart) still gets the cached shell.
    if (res.status >= 500 && cached) return cached;
    return res;
  } catch (err) {
    if (cached) return cached;
    throw err;
  } finally {
    if (timer != null) clearTimeout(timer);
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
    // Only the console's own shell; a LuCI page or any other document goes straight to the network.
    if (isShellPath(url.pathname)) event.respondWith(navigation(request));
    return;
  }
  if (url.pathname.indexOf("/assets/") === 0) {
    event.respondWith(asset(request));
  }
});
