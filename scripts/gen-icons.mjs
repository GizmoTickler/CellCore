// Renders the PWA / home-screen PNG icons from the SVG sources in public/.
// Run after changing either SVG:  node scripts/gen-icons.mjs
// Needs rsvg-convert (librsvg); ImageMagick, when present, strips metadata and recompresses.
// The PNGs are committed, so a normal build does not need either tool.
import { execFileSync } from "node:child_process";
import { statSync } from "node:fs";
import { join } from "node:path";

const pub = join(process.cwd(), "public");

// login-logo.svg: rounded badge on a transparent canvas ("any" purpose).
// apple-touch-icon.svg: full-bleed dark canvas with the mark inside the central 80 %, which is the
// safe zone for maskable icons and what iOS expects (it applies its own corner mask).
const targets = [
  { src: "login-logo.svg", out: "icon-192.png", size: 192 },
  { src: "login-logo.svg", out: "icon-512.png", size: 512 },
  { src: "apple-touch-icon.svg", out: "icon-maskable-512.png", size: 512 },
  { src: "apple-touch-icon.svg", out: "apple-touch-icon.png", size: 180 },
];

for (const t of targets) {
  const out = join(pub, t.out);
  execFileSync("rsvg-convert", ["-w", String(t.size), "-h", String(t.size), "-o", out, join(pub, t.src)], { stdio: "inherit" });
  try {
    execFileSync("magick", [out, "-strip", "-define", "png:compression-level=9", "-define", "png:compression-filter=5", out], { stdio: "ignore" });
  } catch {
    // ImageMagick is optional: the unoptimised PNG is still valid.
  }
  console.log(`${t.out}  ${t.size}x${t.size}  ${statSync(out).size} B`);
}
