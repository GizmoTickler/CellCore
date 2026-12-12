import { test, expect } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import { mkdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { createMockServer } from "../scripts/dev/mock-server.mjs";

const ROOT = resolve(process.cwd());
const EVIDENCE_DIR = join(ROOT, "docs/evidence/v4.1.0");
const ROUTES = [
  { route: "/", slug: "flight-deck", label: "Flight Deck" },
  { route: "/radio", slug: "rf-studio", label: "RF Studio" },
  { route: "/aim", slug: "antenna-aim", label: "Antenna Aim" },
  { route: "/network", slug: "dataplane-edge", label: "Dataplane & Edge" },
  { route: "/tunnels", slug: "mesh-tunnels", label: "Mesh & Zero Trust" },
  { route: "/appliance", slug: "vault-os", label: "Vault & OS" },
];

let server: ReturnType<typeof createMockServer>["server"];
let baseUrl = "";
const auditRecords: Array<Record<string, unknown>> = [];

test.beforeAll(async () => {
  mkdirSync(EVIDENCE_DIR, { recursive: true });
  const created = createMockServer({ dist: join(ROOT, "dist"), quiet: true });
  server = created.server;
  await new Promise<void>((ok) => server.listen(0, "127.0.0.1", () => ok()));
  const addr = server.address();
  const port = typeof addr === "object" && addr ? addr.port : 4173;
  baseUrl = `http://127.0.0.1:${port}`;
});

test.afterAll(async () => {
  writeFileSync(
    join(EVIDENCE_DIR, "orbital-v41-audit-receipt.json"),
    JSON.stringify({ generatedAt: new Date().toISOString(), checks: auditRecords }, null, 2) + "\n"
  );
  if (server) {
    server.closeAllConnections?.();
    await Promise.race([
      new Promise<void>((ok) => server.close(() => ok())),
      new Promise<void>((ok) => setTimeout(ok, 500)),
    ]);
  }
});

async function measureScreen(page: import("@playwright/test").Page) {
  return page.evaluate(() => {
    const els = Array.from(document.querySelectorAll<HTMLElement>("*"));
    let blurCount = 0;
    for (const el of els) {
      const st = getComputedStyle(el);
      if (st.display === "none" || st.visibility === "hidden" || Number(st.opacity) === 0) continue;
      const bf = st.backdropFilter || (st as unknown as { webkitBackdropFilter?: string }).webkitBackdropFilter || "none";
      if (bf && bf !== "none") blurCount += 1;
    }
    const cls = Number((window as unknown as { __cellcoreCls?: number }).__cellcoreCls ?? 0);
    const chartCheck = (selector: string) => {
      const node = document.querySelector<Element>(selector);
      if (!node) return null;
      const svg = node.tagName.toLowerCase() === "svg" ? node : node.querySelector("svg");
      const host = node.tagName.toLowerCase() === "svg" ? node.parentElement : node;
      if (!svg || !host) return null;
      const hr = host.getBoundingClientRect();
      const sr = svg.getBoundingClientRect();
      return hr.width > 0 ? Math.round((sr.width / hr.width) * 1000) / 1000 : 1;
    };
    return {
      blurCount,
      cls: Math.round(cls * 10000) / 10000,
      scrollHeight: document.documentElement.scrollHeight,
      innerHeight: window.innerHeight,
      scrollWidth: document.documentElement.scrollWidth,
      innerWidth: window.innerWidth,
      telemetryFillRatio: chartCheck('[data-testid="telemetry-chart"]'),
      mimoFillRatio: chartCheck('[data-testid="mimo-oscilloscope"]'),
    };
  });
}

async function attachGuards(page: import("@playwright/test").Page) {
  const errors: string[] = [];
  const badHttp: string[] = [];
  await page.addInitScript(() => {
    (window as unknown as { __cellcoreCls?: number }).__cellcoreCls = 0;
    try {
      new PerformanceObserver((list) => {
        for (const entry of list.getEntries() as Array<PerformanceEntry & { hadRecentInput?: boolean; value?: number }>) {
          if (!entry.hadRecentInput && typeof entry.value === "number") {
            (window as unknown as { __cellcoreCls: number }).__cellcoreCls += entry.value;
          }
        }
      }).observe({ type: "layout-shift", buffered: true });
    } catch {
      // unsupported in older engines
    }
  });
  page.on("pageerror", (e) => errors.push(`pageerror: ${e.message}`));
  page.on("console", (msg) => {
    if (msg.type() === "error") errors.push(`console.error: ${msg.text()}`);
  });
  page.on("response", (res) => {
    if (res.status() >= 400 && !res.url().includes("/api/v1/auth/status")) {
      badHttp.push(`${res.status()} ${res.url()}`);
    }
  });
  return { errors, badHttp };
}

async function assertAxeZero(page: import("@playwright/test").Page, label: string) {
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
    .analyze();
  expect(
    results.violations,
    `Axe WCAG 2.2 AA violations on ${label}: ${JSON.stringify(results.violations.map((v) => ({ id: v.id, impact: v.impact, nodes: v.nodes.length })), null, 2)}`
  ).toEqual([]);
}

test("Desktop 1440x900 @2x — Obsidian Dark & Ceramic Quartz Light + Tray + InspectorSheet + Login", async ({ browser }) => {
  for (const theme of ["dark", "light"] as const) {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2 });
    const page = await context.newPage();
    const { errors, badHttp } = await attachGuards(page);

    // Login screen
    await page.goto(`${baseUrl}/?theme=${theme}&auth=0#/login`, { waitUntil: "networkidle" });
    await page.waitForTimeout(400);
    await assertAxeZero(page, `login-desktop-${theme}`);
    const loginMetrics = await measureScreen(page);
    expect(loginMetrics.blurCount).toBeLessThanOrEqual(5);
    await page.screenshot({ path: join(EVIDENCE_DIR, `login-desktop-2x-${theme}.png`) });
    auditRecords.push({ screen: `login-desktop-${theme}`, ...loginMetrics });

    // Authenticated 6 tabs
    await page.goto(`${baseUrl}/?theme=${theme}&auth=1#/`, { waitUntil: "networkidle" });
    await page.waitForTimeout(900);

    for (const { slug, label } of ROUTES) {
      await page.evaluate(() => {
        (window as unknown as { __cellcoreCls?: number }).__cellcoreCls = 0;
      });
      await page.getByRole("navigation", { name: "Primary studio tabs" }).getByRole("link", { name: label }).click();
      await page.waitForTimeout(700);
      await assertAxeZero(page, `${slug}-desktop-${theme}`);
      const m = await measureScreen(page);
      expect(m.blurCount, `backdrop-filter count on ${slug} (${theme})`).toBeLessThanOrEqual(5);
      expect(m.cls, `CLS on ${slug} (${theme})`).toBeLessThanOrEqual(0.01);
      if (m.telemetryFillRatio !== null) expect(m.telemetryFillRatio).toBeGreaterThanOrEqual(0.98);
      if (m.mimoFillRatio !== null) expect(m.mimoFillRatio).toBeGreaterThanOrEqual(0.98);
      await page.screenshot({ path: join(EVIDENCE_DIR, `${slug}-desktop-2x-${theme}.png`) });
      auditRecords.push({ screen: `${slug}-desktop-${theme}`, ...m });
    }

    // Expanded ConsolePillTray + CommandIntentPalette InspectorSheet check in dark mode
    if (theme === "dark") {
      await page.evaluate(() => {
        window.location.hash = "#/";
      });
      await page.waitForTimeout(400);
      await page.getByRole("button", { name: /Expand AT & RF Tray/i }).click();
      await page.waitForTimeout(300);
      await assertAxeZero(page, "tray-expanded-desktop-dark");
      const trayM = await measureScreen(page);
      expect(trayM.blurCount).toBeLessThanOrEqual(5);
      await page.screenshot({ path: join(EVIDENCE_DIR, "tray-expanded-desktop-2x-dark.png") });
      await page.getByRole("button", { name: /Collapse Tray/i }).click();

      await page.getByRole("button", { name: /Open command palette/i }).click();
      await page.waitForTimeout(300);
      await assertAxeZero(page, "inspector-sheet-desktop-dark");
      const sheetM = await measureScreen(page);
      expect(sheetM.blurCount).toBeLessThanOrEqual(5);
      await page.screenshot({ path: join(EVIDENCE_DIR, "inspector-sheet-desktop-2x-dark.png") });
      await page.keyboard.press("Escape");

      // v4.2.0 Pure-Rust Firewall / DHCP / Netstat drawer & zero .qm-* DOM class check
      await page.evaluate(() => {
        window.location.hash = "#/network/firewall";
      });
      await page.waitForTimeout(500);
      await assertAxeZero(page, "firewall-sheet-desktop-dark");
      const qmDomCount = await page.evaluate(() =>
        Array.from(document.querySelectorAll("[class]")).filter((el) =>
          typeof el.className === "string" && /\bqm-/.test(el.className)
        ).length
      );
      expect(qmDomCount, "Zero legacy .qm-* classes in live DOM").toBe(0);
      await page.keyboard.press("Escape");
    }

    expect(errors, `Console/page errors (${theme})`).toEqual([]);
    expect(badHttp, `HTTP >=400 responses (${theme})`).toEqual([]);
    await context.close();
  }
});

test("Mobile 390x844 @3x Touch — All 6 tabs + /aim 21:1 Rooftop Sunlight Zero-Scroll Cockpit", async ({ browser }) => {
  const context = await browser.newContext({
    viewport: { width: 390, height: 844 },
    deviceScaleFactor: 3,
    isMobile: true,
    hasTouch: true,
  });
  const page = await context.newPage();
  const { errors, badHttp } = await attachGuards(page);

  await page.goto(`${baseUrl}/?theme=dark&auth=1#/`, { waitUntil: "networkidle" });
  await page.waitForTimeout(900);

  for (const { route, slug } of ROUTES) {
    await page.evaluate((r) => {
      window.location.hash = `#${r}`;
    }, route);
    await page.waitForTimeout(700);
    await assertAxeZero(page, `${slug}-mobile-3x-dark`);
    const m = await measureScreen(page);
    expect(m.blurCount, `backdrop-filter count on mobile ${slug}`).toBeLessThanOrEqual(5);
    if (route === "/aim") {
      expect(m.scrollHeight, "Zero vertical scroll overflow on /aim 390x844 cockpit").toBeLessThanOrEqual(m.innerHeight + 2);
    }
    await page.screenshot({ path: join(EVIDENCE_DIR, `${slug}-mobile-3x-dark.png`) });
    auditRecords.push({ screen: `${slug}-mobile-3x-dark`, ...m });
  }

  // Toggle 21:1 Rooftop Sunlight High-Contrast Mode on /aim
  await page.evaluate(() => {
    window.location.hash = "#/aim";
  });
  await page.waitForTimeout(500);
  const sunlightBtn = page.getByRole("button", { name: /Sunlight/i });
  await sunlightBtn.click();
  await page.waitForTimeout(300);
  await assertAxeZero(page, "antenna-aim-mobile-3x-sunlight");
  const sunM = await measureScreen(page);
  expect(sunM.blurCount).toBeLessThanOrEqual(5);
  expect(sunM.scrollHeight, "Zero vertical scroll overflow on /aim Sunlight 390x844").toBeLessThanOrEqual(sunM.innerHeight + 2);
  await page.screenshot({ path: join(EVIDENCE_DIR, "antenna-aim-mobile-3x-sunlight.png") });
  auditRecords.push({ screen: "antenna-aim-mobile-3x-sunlight", ...sunM });

  expect(errors, "Mobile console/page errors").toEqual([]);
  expect(badHttp, "Mobile HTTP >=400 responses").toEqual([]);
  await context.close();
});
