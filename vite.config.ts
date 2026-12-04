import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import path from "path";
import { createHash } from "crypto";
import { readFileSync, writeFileSync } from "fs";

const pkg = JSON.parse(readFileSync(new URL("./package.json", import.meta.url), "utf8")) as { version: string };

// `QM_DEV_TARGET=https://<gateway> npm run dev` proxies the API + WebSocket to a live
// gateway so the UI can be developed against real telemetry.
const devTarget = process.env.QM_DEV_TARGET;

/** The two faces every first paint needs. Anything else loads with the skin that uses it. */
const CRITICAL_FONTS = [/plus-jakarta-sans-latin-wght-normal-[\w-]+\.woff2$/, /jetbrains-mono-latin-wght-normal-[\w-]+\.woff2$/];

/**
 * Build-time shell wiring:
 *  - preloads the two critical fonts from index.html (they are otherwise discovered only after
 *    the stylesheet is parsed);
 *  - writes the alternate-skin stylesheet URL into a <meta> that public/theme-init.js reads, so a
 *    saved non-default skin is applied before first paint;
 *  - emits sw.js from src/sw.js with the list of hashed shell assets and a version derived from it.
 */
function shellPlugin(): Plugin {
  return {
    name: "cellcore-shell",
    apply: "build",
    transformIndexHtml: {
      order: "post",
      handler(html, ctx) {
        const files = Object.keys(ctx.bundle ?? {});
        const fonts = files.filter((f) => CRITICAL_FONTS.some((re) => re.test(f)));
        const skins = files.find((f) => /assets\/skins-[\w-]+\.css$/.test(f));
        // Placed right after the charset/viewport metas (the charset declaration has to stay in
        // the first bytes of the document) and before theme-init.js, which reads the skins meta.
        const lines = [
          ...(skins ? [`<meta name="qm-skins-css" content="./${skins}" />`] : []),
          ...fonts.map((f) => `<link rel="preload" as="font" type="font/woff2" href="./${f}" crossorigin />`),
        ];
        const anchor = /<meta name="viewport"[^>]*>\n/;
        if (!anchor.test(html)) throw new Error("index.html: viewport meta not found, cannot place preload tags");
        return html.replace(anchor, (m) => m + lines.map((l) => `    ${l}\n`).join(""));
      },
    },
    // After everything is on disk: the shell is whatever index.html links (entry script, the
    // chunks it imports statically, the stylesheet) plus the preloaded fonts.
    closeBundle() {
      const outDir = path.resolve(__dirname, "dist");
      let html: string;
      try {
        html = readFileSync(path.join(outDir, "index.html"), "utf8");
      } catch {
        return;
      }
      const precache = Array.from(new Set(Array.from(html.matchAll(/(?:src|href)="\.\/(assets\/[^"]+)"/g), (m) => `/${m[1]}`))).sort();
      const version = createHash("sha256").update(precache.join("\n")).update(pkg.version).digest("hex").slice(0, 12);
      const source = readFileSync(path.resolve(__dirname, "src/sw.js"), "utf8")
        .replace("__SW_VERSION__", version)
        .replace('"__SW_PRECACHE__"', JSON.stringify(precache));
      writeFileSync(path.join(outDir, "sw.js"), source);
    },
  };
}

export default defineConfig({
  base: "./",
  plugins: [react(), tailwindcss(), shellPlugin()],
  define: {
    __APP_VERSION__: JSON.stringify(pkg.version),
  },
  resolve: {
    alias: {
      "@": path.resolve(__dirname, "./src"),
    },
  },
  server: devTarget
    ? {
        proxy: {
          "/api": { target: devTarget, changeOrigin: true, secure: false, ws: true },
        },
      }
    : undefined,
  build: {
    outDir: "dist",
    sourcemap: false,
    minify: "esbuild",
    // Lazy chunks declare their own dependencies; the shell only preloads what it imports statically.
    modulePreload: { polyfill: false },
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (!id.includes("node_modules")) return;
          // React and the store library are on every path and change rarely: one long-lived chunk.
          // Icons are left to the bundler so each route chunk carries only the icons it draws, and
          // the query client travels with the signed-in app, not with the sign-in page.
          if (id.includes("/react/") || id.includes("/react-dom/") || id.includes("/scheduler/") || id.includes("/zustand/")) {
            return "vendor";
          }
        },
      },
    },
  },
});
