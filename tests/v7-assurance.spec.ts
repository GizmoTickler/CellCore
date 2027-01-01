import { test, expect, type Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import { join, resolve } from "node:path";
import { createMockServer } from "../scripts/dev/mock-server.mjs";

let server: ReturnType<typeof createMockServer>["server"];
let baseUrl = "";

test.beforeAll(async () => {
  server = createMockServer({ dist: join(resolve(process.cwd()), "dist"), quiet: true }).server;
  await new Promise<void>((ok) => server.listen(0, "127.0.0.1", () => ok()));
  const addr = server.address();
  baseUrl = `http://127.0.0.1:${typeof addr === "object" && addr ? addr.port : 0}`;
});

test.afterAll(async () => {
  if (server) {
    server.closeAllConnections?.();
    await Promise.race([new Promise<void>((ok) => server.close(() => ok())), new Promise<void>((ok) => setTimeout(ok, 500))]);
  }
});

async function assertAxeZero(page: Page, label: string) {
  const res = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
    .analyze();
  expect(
    res.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target).join(" ")}`),
    `Axe WCAG 2.2 AA violations on ${label}`
  ).toEqual([]);
}

async function openFlightDeck(page: Page, { theme = "dark", scenario = "online", sunlight = false, settleMs = 300 } = {}) {
  const errors: string[] = [];
  const externalReqs: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (m) => {
    if (m.type() === "error") errors.push(m.text());
  });
  page.on("request", (req) => {
    const u = req.url();
    if (!u.startsWith(baseUrl) && !u.startsWith("data:") && !u.startsWith("blob:")) {
      externalReqs.push(u);
    }
  });
  await page.goto(`${baseUrl}/?theme=${theme}&auth=1&scenario=${scenario}#/`, { waitUntil: "domcontentloaded" });
  if (sunlight) {
    await page.evaluate(() => {
      document.documentElement.dataset.sunlight = "1";
    });
  }
  await page.waitForSelector('[data-testid="flight-verdict-headline"]');
  if (settleMs > 0) await page.waitForTimeout(settleMs);
  return { errors, externalReqs };
}

for (const [label, viewport] of [
  ["desktop", { width: 1440, height: 900 }],
  ["mobile", { width: 390, height: 844 }],
] as const) {
  for (const mode of [
    { name: "dark", theme: "dark", sunlight: false },
    { name: "light", theme: "light", sunlight: false },
    { name: "sunlight", theme: "light", sunlight: true },
  ] as const) {
    test(`${label} ${mode.name}: single verdict, offline assets, zero overflow, zero Axe violations`, async ({ page }) => {
      await page.setViewportSize(viewport);
      const { errors, externalReqs } = await openFlightDeck(page, {
        theme: mode.theme,
        scenario: "online",
        sunlight: mode.sunlight,
      });

      const headline = await page.getByTestId("flight-verdict-headline").innerText();
      const cardVerdict = await page.getByTestId("assurance-card-verdict").innerText();
      expect(headline).toBe("Online");
      expect(cardVerdict).toBe("Online");

      if (label === "desktop") {
        const headerPill = page.getByTestId("header-verdict-pill");
        const dockPill = page.getByTestId("dock-verdict-pill");
        await expect(headerPill).toHaveAttribute("data-verdict-state", "online");
        await expect(dockPill).toHaveAttribute("data-verdict-state", "online");
        await expect(dockPill).toHaveText("Live");
      } else {
        const mobPill = page.getByTestId("mobile-header-verdict-pill");
        await expect(mobPill).toHaveAttribute("data-verdict-state", "online");
      }

      // Delivered vs sustainable separation & read-only shadow policy
      const shadowBox = page.getByTestId("shadow-policy-box");
      await expect(shadowBox).toContainText("Read-Only (Zero Writes)");
      await expect(page.locator("main")).toContainText("Unqualified (—)");

      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
      expect(overflow, `${label} ${mode.name} horizontal overflow`).toBeLessThanOrEqual(0);
      await assertAxeZero(page, `${label}-${mode.name}`);

      expect(externalReqs, "Zero external CDN/network requests").toEqual([]);
      expect(errors, "Zero console/page errors").toEqual([]);
    });
  }
}

test("v6 fallback, passthrough IPv4, and DNS degradation diagnosis + keyboard-accessible timeline", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });

  // 1. v6 fallback marks limited evidence
  await openFlightDeck(page, { scenario: "v6-fallback" });
  await expect(page.getByTestId("assurance-limited-badge")).toBeVisible();
  await expect(page.getByTestId("assurance-layer-grid")).toContainText("Limited evidence");

  // 2. Unknown client IPv4 (passthrough) never shows false green
  await openFlightDeck(page, { scenario: "passthrough-v4" });
  await expect(page.getByTestId("flight-verdict-headline")).toHaveText("Client path unverified");
  await expect(page.getByTestId("header-verdict-pill")).toHaveAttribute("data-verdict-state", "degraded");
  await expect(page.getByTestId("dock-verdict-pill")).toHaveText("Degraded");

  // 3. DNS degradation opens inspector timeline with keyboard navigation and diagnosis detail
  await openFlightDeck(page, { scenario: "dns-degraded" });
  await expect(page.getByTestId("flight-verdict-headline")).toHaveText("DNS degraded");
  await page.getByTestId("open-assurance-inspector").click();

  const detail = page.getByTestId("incident-diagnosis-detail");
  await expect(detail).toBeVisible();
  await expect(detail).toContainText("CFUN vetoed (DNS-only)");
  await expect(detail).toContainText("verify_dns_resolver_with_working_ip");
  await expect(detail).toContainText("dns");

  // Keyboard navigation in timeline listbox + Escape closes inspector
  const option = page.getByRole("listbox", { name: "Assurance incident timeline" }).getByRole("option").first();
  await option.focus();
  await page.keyboard.press("ArrowDown");
  await expect(option).toHaveAttribute("aria-selected", "true");
  await page.keyboard.press("Escape");
  await expect(detail).toHaveCount(0);
});

test("client-side expiresInMs expiry transitions Online to Assurance expired without new frames", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await openFlightDeck(page, { scenario: "short-ttl", settleMs: 0 });

  // Initially online while TTL (3000 ms) is still remaining
  await expect(page.getByTestId("flight-verdict-headline")).toHaveText("Online");

  // Wait > 3000 ms without any WS/assurance frame refresh -> client clock expires paths
  await page.waitForTimeout(3_300);
  await expect(page.getByTestId("flight-verdict-headline")).toHaveText("Assurance expired");
  await expect(page.getByTestId("header-verdict-pill")).toHaveAttribute("data-verdict-state", "degraded");
  await expect(page.getByTestId("dock-verdict-pill")).toHaveText("Degraded");
});

test("Keep-or-Revert banner visibility, reviewToken submission, cleanupOnly, and recoveryBlocked", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });

  // 1. Active trial sends reviewToken on Keep and uses no centered modal
  await openFlightDeck(page, { scenario: "trial" });
  const banner = page.getByTestId("commit-confirm-banner");
  await expect(banner).toBeVisible();
  const tok = await banner.getAttribute("data-review-token");
  expect(tok).toBeTruthy();

  const [confirmReq] = await Promise.all([
    page.waitForRequest((r) => r.url().endsWith("/api/v1/cellular/revert/confirm") && r.method() === "POST"),
    banner.getByRole("button", { name: /Keep/i }).click(),
  ]);
  expect(confirmReq.postDataJSON()).toEqual({ reviewToken: tok });

  // 2. cleanupOnly hides Keep and shows Retry Cleanup
  await openFlightDeck(page, { scenario: "cleanup-only" });
  await expect(page.getByTestId("commit-confirm-banner")).toContainText("rollback journal cleanup pending");
  await expect(page.getByTestId("commit-confirm-banner").getByRole("button", { name: /Keep/i })).toHaveCount(0);
  await expect(page.getByTestId("commit-confirm-banner").getByRole("button", { name: "Retry Cleanup" })).toBeVisible();

  // 3. recoveryBlocked displays explicit storage-blocked warning
  await openFlightDeck(page, { scenario: "recovery-blocked" });
  await expect(page.getByTestId("recovery-blocked-banner")).toBeVisible();
});
