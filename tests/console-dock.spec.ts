import { test, expect, type Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import { join, resolve } from "node:path";
import { createMockServer } from "../scripts/dev/mock-server.mjs";

/** The console dock against a mock that enforces the daemon's own request rules and response shapes. */

let server: ReturnType<typeof createMockServer>["server"];
let baseUrl = "";

test.beforeAll(async () => {
  server = createMockServer({ dist: join(resolve(process.cwd()), "dist"), quiet: true }).server;
  await new Promise<void>((ok) => server.listen(0, "127.0.0.1", () => ok()));
  const addr = server.address();
  baseUrl = `http://127.0.0.1:${typeof addr === "object" && addr ? addr.port : 0}`;
});

test.afterAll(() => {
  server.closeAllConnections?.();
  server.close();
});

const tab = (page: Page, name: string) => page.getByRole("tablist", { name: "Console tools" }).getByRole("tab", { name });
const panel = (page: Page) => page.getByRole("tabpanel");

async function open(page: Page, query = "", hash = "#/") {
  await page.goto(`${baseUrl}/?theme=dark&auth=1${query}${hash}`, { waitUntil: "networkidle" });
}

for (const [size, viewport] of [
  ["desktop", { width: 1440, height: 900 }],
  ["phone", { width: 390, height: 844 }],
] as const) {
  test.describe(size, () => {
    test.use({ viewport });

    test("every tool opens in one tap, without overflow or accessibility violations", async ({ page }) => {
      const errors: string[] = [];
      page.on("pageerror", (e) => errors.push(e.message));
      await open(page);
      for (const name of ["AT Console", "Events", "Logs", "Speed Test", "Ping & DNS", "Link Monitors"]) {
        await tab(page, name).click();
        await expect(tab(page, name)).toHaveAttribute("aria-selected", "true");
        await expect(panel(page)).toBeVisible();
        await page.waitForTimeout(350);
        const over = await panel(page).evaluate((el) => el.scrollWidth - el.clientWidth);
        expect(over, `${name} horizontal overflow`).toBeLessThanOrEqual(0);
        const axe = await new AxeBuilder({ page }).include('[data-testid="console-dock"]').withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
        expect(axe.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target).join(" ")}`), name).toEqual([]);
      }
      expect(errors).toEqual([]);
    });

    test("the end of the page can be scrolled clear of the open dock", async ({ page }) => {
      await open(page);
      await tab(page, "Logs").click();
      await page.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight));
      await page.waitForTimeout(200);
      const gap = await page.evaluate(() => {
        const last = document.querySelector("#main-content")!.lastElementChild!.getBoundingClientRect().bottom;
        return document.querySelector('[data-testid="console-dock"]')!.getBoundingClientRect().top - last;
      });
      expect(gap).toBeGreaterThanOrEqual(0);
    });
  });
}

test("ping output streams in, once, and survives switching tools", async ({ page }) => {
  await open(page);
  await tab(page, "Ping & DNS").click();
  await page.getByRole("button", { name: "Run", exact: true }).click();
  await tab(page, "Events").click();
  await tab(page, "Ping & DNS").click();
  await expect(panel(page).getByText("Finished")).toBeVisible();
  const out = await page.getByTestId("diag-output").innerText();
  expect(out.match(/ping statistics/g)).toHaveLength(1);
  expect(out).toContain("PING 1.1.1.1");
  expect(out).toContain("round-trip min/avg/max");
});

test("DNS lookup sends the server and not ping's options", async ({ page }) => {
  await open(page);
  await tab(page, "Ping & DNS").click();
  await page.getByLabel("Diagnostic tool").selectOption("nslookup");
  await page.getByLabel("Host name or IP address").fill("example.com");
  await page.getByLabel("DNS server").fill("9.9.9.9");
  const [req] = await Promise.all([page.waitForRequest("**/admin/diag/run"), page.getByRole("button", { name: "Run", exact: true }).click()]);
  expect(req.postDataJSON()).toEqual({ tool: "nslookup", host: "example.com", server: "9.9.9.9" });
});

test("speedtest starts on every engine and shows a live run", async ({ page }) => {
  await open(page);
  await tab(page, "Speed Test").click();
  for (const engine of ["cloudflare", "cloudflare-http", "mlab"]) {
    await page.getByLabel("Speedtest engine").selectOption(engine);
    const [res] = await Promise.all([page.waitForResponse("**/speedtest/start"), page.getByRole("button", { name: "Start", exact: true }).click()]);
    expect(res.status()).toBe(200);
    expect(res.request().postDataJSON()).toEqual({ engine });
  }
  await open(page, "&scenario=speedtest");
  await page.getByRole("tab", { name: /Speed Test/ }).click();
  await expect(page.getByRole("progressbar", { name: "Speedtest progress" })).toHaveAttribute("aria-valuenow", "46");
  await expect(page.getByRole("img", { name: /Throughput during the run/ })).toBeVisible();
});

test("AT console: scans and dangerous commands ask first, blocked ones cannot be sent", async ({ page }) => {
  await open(page);
  await tab(page, "AT Console").click();
  const input = page.getByLabel("AT command", { exact: true });
  const send = page.getByRole("button", { name: "Send", exact: true });

  await input.fill("AT+COPS=?");
  await send.click();
  const [scan] = await Promise.all([page.waitForRequest((r) => r.url().endsWith("/modem/at") && r.postDataJSON().confirm === true), page.getByRole("button", { name: "Run anyway" }).click()]);
  expect(scan.postDataJSON()).toEqual({ command: "AT+COPS=?", confirm: true });

  const sent: string[] = [];
  page.on("request", (r) => r.url().endsWith("/modem/at") && sent.push(r.postData() ?? ""));
  await input.fill("AT+CFUN=0");
  await expect(panel(page).getByText("Dangerous", { exact: true })).toBeVisible();
  await send.click();
  await expect(page.getByRole("button", { name: "Run anyway" })).toBeVisible();
  expect(sent).toEqual([]);

  await input.fill("AT+QFASTBOOT");
  await expect(panel(page).getByText("Blocked", { exact: true })).toBeVisible();
  await expect(send).toBeDisabled();
});

test("events and logs send their filters to the daemon", async ({ page }) => {
  await open(page);
  await tab(page, "Events").click();
  await expect(panel(page).getByRole("listitem").first()).toBeVisible();
  const [ev] = await Promise.all([page.waitForRequest(/\/events\?.*type=handover/), page.getByLabel("Event type").selectOption("handover")]);
  expect(ev.url()).toContain("limit=100");
  await tab(page, "Logs").click();
  await Promise.all([page.waitForRequest(/logs\?source=system/), page.getByRole("radio", { name: "System" }).click()]);
  await Promise.all([page.waitForRequest(/logs\?.*search=netifd/), page.getByRole("searchbox", { name: "Search logs" }).fill("netifd")]);
});

test("latency monitor saves only what changed", async ({ page }) => {
  await open(page);
  await tab(page, "Link Monitors").click();
  await page.getByLabel("Every (2–60 s)").fill("5");
  const [req] = await Promise.all([
    page.waitForRequest((r) => r.url().endsWith("/diagnostics/latency") && r.method() === "POST"),
    panel(page).getByRole("button", { name: "Save", exact: true }).click(),
  ]);
  expect(req.postDataJSON()).toEqual({ interval: 5 });
});

test("Esc closes, a deep link reopens, and the height is remembered", async ({ page }) => {
  await open(page, "", "#/diagnostics/speedtest");
  await expect(tab(page, "Speed Test")).toHaveAttribute("aria-selected", "true");
  await page.getByRole("separator", { name: "Resize console" }).focus();
  const before = (await panel(page).boundingBox())!.height;
  await page.keyboard.press("ArrowUp");
  await expect.poll(async () => (await panel(page).boundingBox())!.height).toBeCloseTo(before + 40, 0);
  await page.keyboard.press("Escape");
  await expect(panel(page)).toHaveCount(0);
  await page.evaluate(() => (window.location.hash = "#/diagnostics/speedtest"));
  await expect(tab(page, "Speed Test")).toHaveAttribute("aria-selected", "true");
  await page.reload({ waitUntil: "networkidle" });
  await expect.poll(async () => (await panel(page).boundingBox())!.height).toBeCloseTo(before + 40, 0);

  const grip = (await page.getByRole("separator", { name: "Resize console" }).boundingBox())!;
  await page.mouse.move(grip.x + grip.width / 2, grip.y + 10);
  await page.mouse.down();
  await page.mouse.move(grip.x + grip.width / 2, grip.y - 90, { steps: 4 });
  await page.mouse.up();
  await expect.poll(async () => (await panel(page).boundingBox())!.height).toBeCloseTo(before + 140, 0);
});
