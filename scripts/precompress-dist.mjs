import { readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { brotliCompressSync, constants, gzipSync } from "node:zlib";

// The daemon serves the whole web root through a static handler that prefers a `.br` or `.gz`
// sibling, so files in the root (service worker, theme bootstrap, manifest, icons) are
// precompressed as well as the hashed assets. HTML is left alone on purpose: packaging renames
// index.html to login.html, and a compressed copy under the old name would be left behind.
const dist = join(process.cwd(), "dist");
const COMPRESSIBLE = /\.(js|css|svg|json|webmanifest)$/i;

function precompress(dir) {
  for (const name of readdirSync(dir)) {
    if (!COMPRESSIBLE.test(name)) continue;
    const p = join(dir, name);
    if (!statSync(p).isFile()) continue;
    const raw = readFileSync(p);
    if (raw.length < 256) continue;

    const br = brotliCompressSync(raw, {
      params: { [constants.BROTLI_PARAM_QUALITY]: 11 },
    });
    if (br.length < raw.length) {
      writeFileSync(`${p}.br`, br);
    }

    const gz = gzipSync(raw, { level: 9 });
    if (gz.length < raw.length) {
      writeFileSync(`${p}.gz`, gz);
    }
  }
}

try {
  precompress(join(dist, "assets"));
  precompress(dist);
} catch (err) {
  console.error("precompress-dist failed:", err);
  process.exit(1);
}
