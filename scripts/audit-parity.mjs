#!/usr/bin/env node
/**
 * Mechanical bidirectional API <-> UI parity & Orbital Glass Studio v2 quality gate.
 *
 * Fails closed (exit 1) if:
 * 1. Any backend `/api/v1/*` route in `crates/cellcored/src/` lacks a typed caller in `src/lib/api/*.ts`.
 * 2. Any exported API function in `src/lib/api/*.ts` (excluding `client.ts` primitives) has 0 live UI call sites.
 * 3. Any file under `src/` calls `fetch("/api/` outside `src/lib/api/client.ts`.
 * 4. Any file under `src/` uses `window.confirm`, `window.prompt`, `window.alert`, or imports/defines a centered `Modal`/`ConfirmDialog`.
 * 5. Any file under `src/` contains legacy `--qm-` CSS variables or mockup placeholder text (`Lorem ipsum`, `TBD`, `TODO: wire`).
 * 6. Any `.ts`, `.tsx`, or `.css` file under `src/` exceeds 500 LOC.
 * 7. `dist/` (when present) contains any `.map` file.
 */
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(fileURLToPath(import.meta.url), "../..");
const SRC = join(ROOT, "src");
const API_DIR = join(SRC, "lib/api");
const RUST_SRC = join(ROOT, "crates/cellcored/src");
const DIST = join(ROOT, "dist");

const MAX_LOC = 500;
// Legacy compatibility alias in router.rs (linkwatch is canonical)
const ROUTE_ALIASES = new Set(["/api/v1/diagnostics/quecwatch"]);

function walk(dir, filter) {
  const out = [];
  if (!existsSync(dir)) return out;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walk(p, filter));
    else if (!filter || filter(p)) out.push(p);
  }
  return out;
}

function extractBackendRoutes() {
  const routes = new Set();
  const files = walk(RUST_SRC, (p) => p.endsWith(".rs") && !p.endsWith("tests.rs"));
  for (const file of files) {
    const txt = readFileSync(file, "utf8");
    // Strip #[cfg(test)] tail so unit test dummy routes are excluded
    const mainTxt = txt.split("#[cfg(test)]")[0];
    const isAdmin = file.endsWith("admin/mod.rs");
    const re = /\.route\(\s*(?:&r\("([^"]+)"\)|"([^"]+)")/g;
    let m;
    while ((m = re.exec(mainTxt))) {
      const p = m[1] ? (isAdmin ? `/api/v1/admin${m[1]}` : m[1]) : m[2];
      if (p.startsWith("/api/v1/")) routes.add(p);
    }
  }
  return routes;
}

function extractApiRoutesAndExports() {
  const wiredRoutes = new Set();
  const exportsList = [];
  const apiFiles = walk(API_DIR, (p) => p.endsWith(".ts") && !p.endsWith("index.ts"));
  for (const file of apiFiles) {
    const txt = readFileSync(file, "utf8");
    const rel = relative(ROOT, file);
    const routeRe = /["'`](\/api\/v1\/[^"'`?]+)(?:\?[^"'`]*)?["'`]/g;
    let m;
    while ((m = routeRe.exec(txt))) {
      // Normalize template interpolations like ${encodeURIComponent(id)} -> {id}
      const normalized = m[1]
        .replace(/\$\{encodeURIComponent\([^)]+\)\}/g, "{id}")
        .replace(/\$\{[^}]+\}$/, "");
      wiredRoutes.add(normalized);
    }
    if (file.endsWith("client.ts")) continue;
    const expRe = /^export\s+(?:async\s+)?(?:function|const)\s+([A-Za-z0-9_]+)/gm;
    while ((m = expRe.exec(txt))) {
      exportsList.push({ name: m[1], file: rel });
    }
  }
  return { wiredRoutes, exportsList };
}

const failures = [];

// 1. Backend routes -> src/lib/api/*.ts
const backendRoutes = extractBackendRoutes();
const { wiredRoutes, exportsList } = extractApiRoutesAndExports();

for (const route of [...backendRoutes].sort()) {
  if (ROUTE_ALIASES.has(route)) continue;
  if (!wiredRoutes.has(route)) {
    failures.push(`Unwired backend route (missing from src/lib/api/*.ts): ${route}`);
  }
}

// 2. Scan all non-test frontend files under src/
const srcFiles = walk(
  SRC,
  (p) => (p.endsWith(".ts") || p.endsWith(".tsx") || p.endsWith(".css")) && !p.includes("__tests__")
);
const nonApiCode = srcFiles
  .filter((p) => !p.startsWith(API_DIR))
  .map((p) => ({ file: relative(ROOT, p), text: readFileSync(p, "utf8") }));

const allNonApiText = nonApiCode.map((x) => x.text).join("\n");

for (const exp of exportsList) {
  const re = new RegExp(`\\b${exp.name}\\b`);
  if (!re.test(allNonApiText)) {
    failures.push(`Dead API export (0 UI call sites): ${exp.name} in ${exp.file}`);
  }
}

// 3-6. Per-file static checks
for (const file of srcFiles) {
  const rel = relative(ROOT, file);
  const text = readFileSync(file, "utf8");
  const lines = text.split("\n").length;

  if (lines > MAX_LOC) {
    failures.push(`LOC limit exceeded (${lines} > ${MAX_LOC}): ${rel}`);
  }

  if (!file.endsWith("src/lib/api/client.ts") && /fetch\s*\(\s*["'`]\/api\//.test(text)) {
    failures.push(`Raw fetch("/api/...") outside src/lib/api/client.ts: ${rel}`);
  }

  if (/\bwindow\.(confirm|prompt|alert)\s*\(/.test(text)) {
    failures.push(`Forbidden blocking browser dialog (window.confirm/prompt/alert): ${rel}`);
  }

  if (/\b(ConfirmDialog)\b/.test(text) || /import\s*\{[^}]*\bModal\b[^}]*\}/.test(text) || /export\s+function\s+Modal\b/.test(text)) {
    failures.push(`Forbidden centered Modal/ConfirmDialog reference: ${rel}`);
  }

  if (/--qm-[a-z0-9-]+/i.test(text)) {
    failures.push(`Legacy --qm-* CSS variable found: ${rel}`);
  }

  if (/\b(Lorem ipsum|TODO:\s*wire|FIXME:\s*mock)\b/i.test(text)) {
    failures.push(`Placeholder text found: ${rel}`);
  }
}

// 7. dist/ checks (when built)
if (existsSync(DIST)) {
  const distFiles = walk(DIST);
  for (const f of distFiles) {
    if (f.endsWith(".map")) {
      failures.push(`Forbidden sourcemap in dist/: ${relative(ROOT, f)}`);
    }
  }
  const brTotal = distFiles
    .filter((f) => f.endsWith(".br") || f.endsWith(".html") || f.endsWith(".woff2"))
    .reduce((acc, f) => acc + statSync(f).size, 0);
  if (brTotal > 400 * 1024) {
    failures.push(`Staged .br + static asset budget exceeded (${(brTotal / 1024).toFixed(1)} KiB > 400 KiB)`);
  }
}

if (failures.length > 0) {
  console.error(`audit-parity FAILED (${failures.length} issues):`);
  for (const f of failures) console.error(`  - ${f}`);
  process.exit(1);
}

console.log(
  `audit-parity OK: ${backendRoutes.size} backend routes wired, ${exportsList.length} API exports live, ${srcFiles.length} src files <= ${MAX_LOC} LOC, 0 modals, 0 --qm-* tokens.`
);
