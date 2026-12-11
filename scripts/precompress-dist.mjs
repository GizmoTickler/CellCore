import { readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { brotliCompressSync, constants } from "node:zlib";

// The daemon serves the web root through StaticCache, which serves standalone `.br` assets
// zero-copy and lazily decompresses for non-`br` clients. Packaging (`rl_stage_package`) ships
// `.br`-only assets in `/www` (omitting raw originals and `.gz` duplicates when a `.br` sibling
// exists), while `dist/` keeps raw files intact for local `vite preview`. HTML is left alone on
// purpose: packaging renames index.html to login.html, and `< 256 B` files stay uncompressed.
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
  }
}

try {
  precompress(join(dist, "assets"));
  precompress(dist);
} catch (err) {
  console.error("precompress-dist failed:", err);
  process.exit(1);
}
