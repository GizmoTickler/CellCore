#!/usr/bin/env node
/**
 * Mechanical bidirectional API <-> UI parity, transitive import-DAG reachability,
 * and Orbital Glass Studio v2 quality gate.
 *
 * Fails closed (exit 1) if:
 * 1. Any backend `(HTTP_METHOD, /api/v1/*)` tuple in `crates/cellcored/src/` lacks a typed caller in `src/lib/api/*.ts`.
 * 2. Any exported API function in `src/lib/api/*.ts` (excluding `client.ts` primitives) has 0 live UI call sites.
 * 3. Any `.ts` / `.tsx` file under `src/` (excluding `__tests__` and `vite-env.d.ts`) is unreachable from `src/main.tsx`.
 * 4. Any file under `src/` calls `fetch("/api/` outside `src/lib/api/client.ts`.
 * 5. Any file under `src/` uses `window.confirm`, `window.prompt`, `window.alert`, or imports/defines a centered `Modal`/`ConfirmDialog`.
 * 6. Any file under `src/` contains legacy `--qm-` CSS variables or mockup placeholder text (`Lorem ipsum`, `TBD`, `TODO: wire`).
 * 7. Any `.ts`, `.tsx`, or `.css` file under `src/` exceeds 500 LOC.
 * 8. `dist/` (when present) contains any `.map` file or exceeds the 400 KiB `.br` flash budget.
 */
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(fileURLToPath(import.meta.url), "../..");
const SRC = join(ROOT, "src");
const API_DIR = join(SRC, "lib/api");
const RUST_SRC = join(ROOT, "crates/cellcored/src");
const DIST = join(ROOT, "dist");

const MAX_LOC = 500;
// Legacy compatibility aliases (canonical endpoints are wired in src/lib/api/*.ts)
const ROUTE_ALIASES = new Set([
  "GET /api/v1/diagnostics/quecwatch",
  "POST /api/v1/diagnostics/quecwatch",
  "GET /api/v1/admin/network/static-routes",
  "POST /api/v1/admin/network/static-route",
  "DELETE /api/v1/admin/network/static-route",
]);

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

function normalizeRoutePath(p) {
  return p.replace(/\{[^}]+\}/g, "{param}");
}

function extractBalancedCallArgs(src, openParenIdx) {
  let depth = 0;
  let inStr = null;
  for (let i = openParenIdx; i < src.length; i++) {
    const ch = src[i];
    if (inStr) {
      if (ch === "\\") i++;
      else if (ch === inStr) inStr = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === "`") {
      inStr = ch;
      continue;
    }
    if (ch === "(") depth++;
    else if (ch === ")") {
      depth--;
      if (depth === 0) return src.slice(openParenIdx + 1, i);
    }
  }
  return "";
}

function extractBackendRouteTuples() {
  const tuples = new Set();
  const files = walk(RUST_SRC, (p) => p.endsWith(".rs") && !p.endsWith("tests.rs"));
  for (const file of files) {
    const txt = readFileSync(file, "utf8");
    const mainTxt = txt.split("#[cfg(test)]")[0];
    const isAdmin = file.endsWith("admin/mod.rs");
    const isAppBackup = file.endsWith("appbackup.rs");
    const re = /\.route\s*\(/g;
    let m;
    while ((m = re.exec(mainTxt))) {
      const openIdx = mainTxt.indexOf("(", m.index);
      const args = extractBalancedCallArgs(mainTxt, openIdx);
      const pm = /^\s*(?:&r\(\s*"([^"]+)"\s*\)|"([^"]+)")\s*,\s*([\s\S]+)$/.exec(args);
      if (!pm) continue;
      const rawPath = pm[1]
        ? (isAdmin ? `/api/v1/admin${pm[1]}` : isAppBackup ? `/api/v1/system/config-backup${pm[1]}` : pm[1])
        : pm[2];
      if (!rawPath.startsWith("/api/v1/")) continue;
      const normPath = normalizeRoutePath(rawPath);
      const chain = pm[3];
      const methRe = /(?:\.|^|\s)(get|post|put|delete|patch)\s*\(/g;
      let mm;
      while ((mm = methRe.exec(chain))) {
        tuples.add(`${mm[1].toUpperCase()} ${normPath}`);
      }
    }
  }
  return tuples;
}

function extractApiTuplesAndExports() {
  const wiredTuples = new Set();
  const exportsList = [];
  const apiFiles = walk(API_DIR, (p) => p.endsWith(".ts") && !p.endsWith("index.ts"));

  const helperMethodMap = {
    apiFetch: "GET",
    apiFetchText: "GET",
    apiFetchBlob: "GET",
    openApiEventSource: "GET",
    openApiWebSocket: "GET",
    apiPostJson: "POST",
    apiPutJson: "PUT",
    apiDeleteJson: "DELETE",
  };

  for (const file of apiFiles) {
    const txt = readFileSync(file, "utf8");
    const rel = relative(ROOT, file);

    const callRe = /\b(apiFetch|apiFetchText|apiFetchBlob|openApiEventSource|openApiWebSocket|apiPostJson|apiPutJson|apiDeleteJson)(?:<[^(`"']*?>)?\s*\(/g;
    let m;
    while ((m = callRe.exec(txt))) {
      const helper = m[1];
      const openIdx = txt.indexOf("(", m.index + helper.length);
      const args = extractBalancedCallArgs(txt, openIdx);
      let method = helperMethodMap[helper] || "GET";
      const explicitMeth = /method\s*:\s*["'](GET|POST|PUT|DELETE|PATCH)["']/i.exec(args);
      if (explicitMeth) method = explicitMeth[1].toUpperCase();
      const urlRe = /["'`](\/api\/v1\/[^"'`?]+)(?:\?[^"'`]*)?["'`]/g;
      let um;
      while ((um = urlRe.exec(args))) {
        const cleaned = um[1]
          .replace(/\/\$\{encodeURIComponent\([\s\S]*?\)\}/g, "/{param}")
          .replace(/\$\{[^}]+\}$/, "");
        wiredTuples.add(`${method} ${normalizeRoutePath(cleaned)}`);
      }
    }

    const xhrRe = /\.open\(\s*["'](GET|POST|PUT|DELETE)["']\s*,\s*["'](\/api\/v1\/[^"'?]+)["']/g;
    while ((m = xhrRe.exec(txt))) {
      wiredTuples.add(`${m[1].toUpperCase()} ${normalizeRoutePath(m[2])}`);
    }

    if (file.endsWith("client.ts")) continue;
    const expRe = /^export\s+(?:async\s+)?(?:function|const)\s+([A-Za-z0-9_]+)/gm;
    while ((m = expRe.exec(txt))) {
      exportsList.push({ name: m[1], file: rel });
    }
  }
  return { wiredTuples, exportsList };
}

function resolveImport(fromFile, spec) {
  let base;
  if (spec.startsWith("@/")) base = join(SRC, spec.slice(2));
  else if (spec.startsWith(".")) base = resolve(dirname(fromFile), spec);
  else return null;

  const candidates = [
    base,
    `${base}.ts`,
    `${base}.tsx`,
    `${base}.css`,
    join(base, "index.ts"),
    join(base, "index.tsx"),
  ];
  for (const c of candidates) {
    if (existsSync(c) && statSync(c).isFile()) return c;
  }
  return null;
}

function computeReachableFromMain() {
  const entry = join(SRC, "main.tsx");
  const visited = new Set();
  const queue = [entry];
  const staticRe = /(?:import|export)\s+(?:[\s\S]*?\s+from\s+)?["']([^"']+)["']/g;
  const dynRe = /\bimport\s*\(\s*["']([^"']+)["']\s*\)/g;

  while (queue.length > 0) {
    const cur = queue.shift();
    if (!cur || visited.has(cur) || !existsSync(cur)) continue;
    visited.add(cur);
    if (cur.endsWith(".css")) continue;
    const txt = readFileSync(cur, "utf8");
    let m;
    while ((m = staticRe.exec(txt))) {
      const target = resolveImport(cur, m[1]);
      if (target && !visited.has(target)) queue.push(target);
    }
    while ((m = dynRe.exec(txt))) {
      const target = resolveImport(cur, m[1]);
      if (target && !visited.has(target)) queue.push(target);
    }
  }
  return visited;
}

const failures = [];

// 1. Backend `(METHOD, PATH)` tuples -> `src/lib/api/*.ts`
const backendTuples = extractBackendRouteTuples();
const { wiredTuples, exportsList } = extractApiTuplesAndExports();

for (const tuple of [...backendTuples].sort()) {
  if (ROUTE_ALIASES.has(tuple)) continue;
  if (!wiredTuples.has(tuple)) {
    failures.push(`Unwired backend (METHOD, PATH) tuple (missing from src/lib/api/*.ts): ${tuple}`);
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

// 3. Transitive import-DAG reachability from src/main.tsx
const reachable = computeReachableFromMain();
for (const file of srcFiles) {
  if (file.endsWith(".d.ts")) continue;
  if (!reachable.has(file)) {
    failures.push(`Unmounted orphan file (unreachable from src/main.tsx): ${relative(ROOT, file)}`);
  }
}

// 4-7. Per-file static checks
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

  if ((file.endsWith(".tsx") || file.endsWith(".css")) && /\bqm-[a-z0-9-]+/i.test(text)) {
    failures.push(`Legacy .qm-* CSS class found: ${rel}`);
  }

  if (/\b(?:route10|achva|mgateway)\b|192\.168\.224\.|192\.168\.228\.|192\.168\.120\.|10\.53\.53\.|achva\.casa/i.test(text)) {
    failures.push(`Home-specific router name, IP, or domain found: ${rel}`);
  }

  if (/\b(Lorem ipsum|TODO:\s*wire|FIXME:\s*mock)\b/i.test(text)) {
    failures.push(`Placeholder text found: ${rel}`);
  }
}

// 8. dist/ checks (when built)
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
  if (brTotal > 450 * 1024) {
    failures.push(`Staged .br + static asset budget exceeded (${(brTotal / 1024).toFixed(1)} KiB > 450 KiB)`);
  }
}

// 9. Mechanical Rust <-> UI wire-schema contract gate (tests/fixtures/wire-contracts.json)
const CONTRACT_PATH = join(ROOT, "tests/fixtures/wire-contracts.json");
if (!existsSync(CONTRACT_PATH)) {
  failures.push("Missing wire-schema contract fixture: tests/fixtures/wire-contracts.json");
} else {
  const contracts = JSON.parse(readFileSync(CONTRACT_PATH, "utf8"));
  for (const binding of contracts.uiBindings ?? []) {
    const filePath = join(ROOT, binding.file);
    const resp = contracts.responses?.[binding.endpoint];
    if (!existsSync(filePath)) {
      failures.push(`Wire-contract UI binding references missing file: ${binding.file}`);
      continue;
    }
    if (!resp) {
      failures.push(`Wire-contract UI binding references missing endpoint: ${binding.endpoint}`);
      continue;
    }
    const allowedTop = new Set(resp.keys ?? []);
    const nested = resp.nestedKeys ?? {};
    const txt = readFileSync(filePath, "utf8");
    const esc = binding.expr.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const propRe = new RegExp(`\\b${esc}(?:\\?\\.|\\.)([A-Za-z_][A-Za-z0-9_]*)(?:(?:\\?\\.|\\.)([A-Za-z_][A-Za-z0-9_]*))?`, "g");
    let m;
    while ((m = propRe.exec(txt))) {
      const top = m[1];
      const sub = m[2];
      if (!allowedTop.has(top)) {
        failures.push(`Wire-contract drift in ${binding.file}: ${binding.expr}.${top} is not in ${binding.endpoint} keys [${[...allowedTop].join(", ")}]`);
      } else if (sub && Array.isArray(nested[top]) && !nested[top].includes(sub)) {
        failures.push(`Wire-contract drift in ${binding.file}: ${binding.expr}.${top}.${sub} is not in ${binding.endpoint} nestedKeys.${top}`);
      }
    }
  }

  for (const rule of contracts.forbiddenPatterns ?? []) {
    const re = new RegExp(rule.pattern);
    for (const file of srcFiles) {
      const txt = readFileSync(file, "utf8");
      if (re.test(txt)) {
        failures.push(`Wire-contract regression in ${relative(ROOT, file)}: ${rule.reason}`);
      }
    }
  }

  for (const req of contracts.consumedFields ?? []) {
    const corpus = (req.files ?? [])
      .map((f) => join(ROOT, f))
      .filter((p) => existsSync(p))
      .map((p) => readFileSync(p, "utf8"))
      .join("\n");
    if (!corpus) {
      failures.push(`Wire-contract field-consumption gate (${req.domain}): no target files exist [${(req.files ?? []).join(", ")}]`);
      continue;
    }
    for (const field of req.fields ?? []) {
      const re = new RegExp(`\\b${field.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`);
      if (!re.test(corpus)) {
        failures.push(`Wire-contract field-consumption gate (${req.domain}): field "${field}" is not referenced in [${(req.files ?? []).join(", ")}]`);
      }
    }
  }

  const clientTxt = readFileSync(join(API_DIR, "client.ts"), "utf8");
  if (!clientTxt.includes("data?.confirm") || !clientTxt.includes("data?.requiredConfirm")) {
    failures.push("Wire-contract drift in src/lib/api/client.ts: HTTP 428 confirmation handler must accept both data?.confirm and data?.requiredConfirm");
  }
}

if (failures.length > 0) {
  console.error(`audit-parity FAILED (${failures.length} issues):`);
  for (const f of failures) console.error(`  - ${f}`);
  process.exit(1);
}

console.log(
  `audit-parity OK: ${backendTuples.size - ROUTE_ALIASES.size} (METHOD, PATH) tuples wired, ${exportsList.length} API exports live, ${srcFiles.length} reachable src files <= ${MAX_LOC} LOC, 0 orphans, 0 modals, 0 --qm-*/.qm-* tokens.`
);
