#!/usr/bin/env node
/**
 * Screenshots of the console against the mock gateway (scripts/dev/mock-server.mjs).
 * Builds the app, serves dist/ with the mock API, drives headless Chromium over the DevTools
 * protocol and writes one PNG per route x viewport x theme.
 *
 *   node scripts/dev/shots.mjs                          Status and sign-in, all four combinations
 *   node scripts/dev/shots.mjs /cellular/signal /network/usage
 *   node scripts/dev/shots.mjs --no-build --out /tmp/shots --sizes phone --themes dark /system/ota
 *   node scripts/dev/shots.mjs --full /diagnostics/events        full-page capture (long pages)
 *   node scripts/dev/shots.mjs --scenario degraded /             see mock-server.mjs for scenarios
 *
 * Routes are hash routes without the "#": "/" is Status, "/login" is sign-in (taken signed out),
 * anything else is "/section/view" as in src/lib/nav.ts. "all" expands to every view in nav.ts.
 * Append "@name" to a route to pick a scenario for that route only: "/@offline".
 *
 * Options
 *   --out <dir>        output directory (default: shots/ in the repo root, gitignored)
 *   --sizes <list>     phone,narrow,desktop (default phone,desktop): 390x844 @2x touch, 360x780 @2x touch, 1440x900 @1x
 *   --themes <list>    light,dark,black (default light,dark)
 *   --full             capture the whole scrollable page instead of the first viewport
 *   --wait <ms>        settle time after load (default 1600; live frames arrive every second)
 *   --no-build         reuse the existing dist/
 *   --dist <dir>       serve a build from another directory (with --no-build), e.g. one made by
 *                      `npx vite build --outDir <dir>` so parallel work does not share dist/
 *   --scenario <name>  fixture scenario for every route
 *   --do <steps>       act on the page before the shot, steps separated by ";":
 *                      "click:Text" (first visible button, tab, link or switch whose text or
 *                      aria-label contains Text), "type:Text" (into the focused field), "wait:ms"
 *   --tag <name>       appended to the file name, to keep shots taken with --do apart
 *   --eval <file>      run the JavaScript expression in <file> in each page after it settles and
 *                      print what it returns (JSON) under the file name: layout and hit-area audits
 *   --no-shot          with --eval: measure only, write no PNG
 *   --chromium <path>  browser binary (default /usr/bin/chromium, or $CHROMIUM)
 *
 * File names: <route>-<size>-<theme>.png, e.g. status-phone-dark.png, cellular-signal-desktop-light.png.
 * The run ends with the console errors and the API paths that had no fixture, per route, and
 * exits 1 if a page logged an error.
 */
import { spawn, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createMockServer } from "./mock-server.mjs";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const argv = process.argv.slice(2);
const flag = (name) => argv.includes(`--${name}`);
const opt = (name, fallback) => {
  const i = argv.indexOf(`--${name}`);
  return i >= 0 ? argv[i + 1] : fallback;
};
const VALUE_OPTS = new Set(["out", "sizes", "themes", "wait", "scenario", "chromium", "dist", "do", "tag", "eval"]);
const evalSrc = opt("eval", "") ? readFileSync(resolve(opt("eval", "")), "utf8") : "";
const routesArg = argv.filter((a, i) => !a.startsWith("--") && !(i > 0 && argv[i - 1].startsWith("--") && VALUE_OPTS.has(argv[i - 1].slice(2))));

const SIZES = {
  phone: { width: 390, height: 844, deviceScaleFactor: 2, mobile: true },
  narrow: { width: 360, height: 780, deviceScaleFactor: 2, mobile: true },
  desktop: { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false },
};
const sizes = opt("sizes", "phone,desktop").split(",");
const themes = opt("themes", "light,dark").split(",");
const outDir = resolve(opt("out", join(ROOT, "shots")));
const settle = Number(opt("wait", "1600"));
const chromium = opt("chromium", process.env.CHROMIUM || "/usr/bin/chromium");

function allRoutes() {
  const src = readFileSync(join(ROOT, "src/lib/nav.ts"), "utf8");
  const out = ["/"];
  let section = "";
  for (const line of src.split("\n")) {
    const sec = line.match(/^\s*route:\s*"(\/[a-z]*)"/);
    if (sec) section = sec[1];
    const sub = line.match(/\{\s*id:\s*"([a-z0-9-]+)"/);
    if (sub && section && section !== "/") out.push(`${section}/${sub[1]}`);
  }
  return [...new Set(out)];
}

let routes = routesArg.length ? routesArg : ["/", "/login"];
if (routes.includes("all")) routes = [...allRoutes(), "/login"];

if (!flag("no-build")) {
  const build = spawnSync("npm", ["run", "build"], { cwd: ROOT, stdio: "inherit" });
  if (build.status !== 0) process.exit(build.status ?? 1);
}

const { server, log } = createMockServer({ dist: resolve(opt("dist", join(ROOT, "dist"))) });
await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
const base = `http://127.0.0.1:${server.address().port}`;

const profile = mkdtempSync(join(tmpdir(), "cellcore-shots-"));
const browser = spawn(chromium, [
  "--headless=new", "--no-sandbox", "--disable-gpu", "--hide-scrollbars", "--remote-debugging-port=0",
  `--user-data-dir=${profile}`, "--no-first-run", "--disable-extensions", "--force-color-profile=srgb", "about:blank",
], { stdio: ["ignore", "ignore", "pipe"] });
const wsUrl = await new Promise((ok, fail) => {
  let buf = "";
  browser.stderr.on("data", (d) => {
    buf += d;
    const m = buf.match(/DevTools listening on (ws:\/\/\S+)/);
    if (m) ok(m[1]);
  });
  browser.on("exit", () => fail(new Error(`chromium exited\n${buf}`)));
  setTimeout(() => fail(new Error("chromium did not start")), 15000);
});

const ws = new WebSocket(wsUrl);
await new Promise((ok) => (ws.onopen = ok));
let seq = 0;
const pending = new Map();
const listeners = new Set();
ws.onmessage = (ev) => {
  const msg = JSON.parse(ev.data);
  if (msg.id && pending.has(msg.id)) {
    const { ok, fail } = pending.get(msg.id);
    pending.delete(msg.id);
    msg.error ? fail(new Error(msg.error.message)) : ok(msg.result);
  } else for (const l of listeners) l(msg);
};
const cdp = (method, params = {}, sessionId) =>
  new Promise((ok, fail) => {
    const id = ++seq;
    pending.set(id, { ok, fail });
    ws.send(JSON.stringify({ id, method, params, sessionId }));
  });
const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));

mkdirSync(outDir, { recursive: true });
const report = [];
let failed = false;

for (const entry of routes) {
  const [route, scn] = entry.split("@");
  const scenario = scn || opt("scenario", "online");
  const name = (route === "/" ? "status" : route.replace(/^\//, "").replace(/\//g, "-")) + (scn ? `-${scn}` : "") + (opt("tag", "") ? `-${opt("tag", "")}` : "");
  for (const size of sizes) {
    for (const theme of themes) {
      const { targetId } = await cdp("Target.createTarget", { url: "about:blank" });
      const { sessionId } = await cdp("Target.attachToTarget", { targetId, flatten: true });
      const errors = [];
      const onEvent = (msg) => {
        if (msg.sessionId !== sessionId) return;
        if (msg.method === "Runtime.exceptionThrown") errors.push(msg.params.exceptionDetails.exception?.description ?? msg.params.exceptionDetails.text);
        if (msg.method === "Runtime.consoleAPICalled" && msg.params.type === "error") errors.push(msg.params.args.map((a) => a.value ?? a.description ?? "").join(" "));
      };
      listeners.add(onEvent);
      await cdp("Runtime.enable", {}, sessionId);
      await cdp("Page.enable", {}, sessionId);
      const s = SIZES[size];
      await cdp("Emulation.setDeviceMetricsOverride", s, sessionId);
      if (s.mobile) await cdp("Emulation.setTouchEmulationEnabled", { enabled: true, maxTouchPoints: 5 }, sessionId);
      await cdp("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: theme === "light" ? "light" : "dark" }] }, sessionId);
      const auth = route === "/login" ? 0 : 1;
      log.unmocked.clear();
      await cdp("Page.navigate", { url: `${base}/?theme=${theme}&auth=${auth}&scenario=${scenario}#${route}` }, sessionId);
      await sleep(settle);
      await cdp("Runtime.evaluate", { expression: "document.fonts.ready.then(() => 1)", awaitPromise: true }, sessionId);
      for (const step of (opt("do", "") || "").split(";").map((x) => x.trim()).filter(Boolean)) {
        const [verb, ...restParts] = step.split(":");
        const arg = restParts.join(":");
        if (verb === "click") {
          const r = await cdp("Runtime.evaluate", { returnByValue: true, expression: `(() => { const want = ${JSON.stringify(arg)}.toLowerCase(); const els = [...document.querySelectorAll('button, [role=tab], [role=radio], [role=menuitem], a, summary, label')].filter((e) => e.getClientRects().length && !e.disabled); const text = (e) => ((e.getAttribute('aria-label') || '') + ' ' + e.textContent).trim().toLowerCase(); const hit = els.find((e) => text(e) === want) || els.find((e) => text(e).includes(want)); if (!hit) return false; hit.scrollIntoView({ block: 'center' }); hit.click(); return true; })()` }, sessionId);
          if (!r.result?.value) errors.push(`--do: nothing to click for "${arg}"`);
        } else if (verb === "type") {
          await cdp("Input.insertText", { text: arg }, sessionId);
        } else if (verb === "wait") {
          await sleep(Number(arg) || 300);
        }
        await sleep(350);
      }
      // A page wider than the viewport scrolls sideways on a phone (and pushes fixed bars off screen).
      const wide = await cdp("Runtime.evaluate", { returnByValue: true, expression: `(() => { const w = ${s.width}; const sw = document.documentElement.scrollWidth; if (sw <= w) return ""; const bad = [...document.querySelectorAll("body *")].filter((e) => e.getBoundingClientRect().right > w + 1 && getComputedStyle(e).position !== "fixed").slice(0, 3).map((e) => e.tagName.toLowerCase() + "." + String(e.className).split(" ").slice(0, 2).join(".")); return "page is " + sw + "px wide in a " + w + "px viewport: " + bad.join(", "); })()` }, sessionId);
      if (wide.result?.value) errors.push(wide.result.value);
      let measured;
      if (evalSrc) {
        const r = await cdp("Runtime.evaluate", { returnByValue: true, awaitPromise: true, expression: evalSrc }, sessionId);
        measured = r.exceptionDetails ? `eval failed: ${r.exceptionDetails.exception?.description ?? r.exceptionDetails.text}` : r.result?.value;
      }
      let clip;
      if (flag("full")) {
        const { result } = await cdp("Runtime.evaluate", { expression: "Math.max(document.documentElement.scrollHeight, document.body.scrollHeight)", returnByValue: true }, sessionId);
        const height = Math.min(Number(result.value) || s.height, 12000);
        await cdp("Emulation.setDeviceMetricsOverride", { ...s, height }, sessionId);
        await sleep(250);
        clip = { x: 0, y: 0, width: s.width, height, scale: 1 };
      }
      const file = join(outDir, `${name}-${size}-${theme}.png`);
      if (!flag("no-shot")) {
        const shot = await cdp("Page.captureScreenshot", { format: "png", ...(clip ? { clip, captureBeyondViewport: true } : {}) }, sessionId);
        writeFileSync(file, Buffer.from(shot.data, "base64"));
      }
      listeners.delete(onEvent);
      await cdp("Target.closeTarget", { targetId });
      const unmocked = [...log.unmocked];
      if (errors.length) failed = true;
      report.push({ file, errors, unmocked });
      console.log(file);
      if (measured !== undefined) console.log(`  measured       ${typeof measured === "string" ? measured : JSON.stringify(measured)}`);
    }
  }
}

for (const r of report) {
  for (const e of new Set(r.errors)) console.log(`  console error  ${r.file.split("/").pop()}: ${String(e).split("\n")[0].slice(0, 300)}`);
  for (const u of r.unmocked) console.log(`  no fixture     ${r.file.split("/").pop()}: ${u}`);
}

ws.close();
browser.kill();
server.close();
server.closeAllConnections?.();
await sleep(200);
rmSync(profile, { recursive: true, force: true });
process.exit(failed ? 1 : 0);
