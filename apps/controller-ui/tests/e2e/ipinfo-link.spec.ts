import { expect, test } from "@playwright/test";
import { login, setCollectorScenario } from "./support/session";

const ip = "203.0.113.10";
const ipUrl = `https://ipinfo.io/${ip}`;
const domain = "chatgpt.com";
const domainUrl = `https://radar.cloudflare.com/domains/domain/${domain}`;

test.beforeEach(async ({ page, request }) => {
  await setCollectorScenario(request, "live");
  await login(page);
});

for (const path of [
  "/destinations?view=table",
  "/flows",
  "/applications/unknown?tab=destinations&category=unknown",
  "/applications/unknown?tab=flows&category=unknown",
]) {
  test(`shows separate copy and lookup controls in ${path}`, async ({
    page,
  }) => {
    await page.goto(path);

    const copy = page.getByRole("button", { name: `Copy ${ip}` });
    const link = page.getByRole("link", { name: `Look up ${ip}` });
    await expect(copy).toBeVisible();
    await expect(link).toHaveAttribute("href", ipUrl);
    await expect(link).toHaveAttribute("target", "_blank");
  });
}

test("copies an IP with the keyboard and keeps the flow row available", async ({
  page,
  context,
}) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.goto("/applications/unknown?tab=flows&category=unknown");

  const copy = page.getByRole("button", { name: `Copy ${ip}` });
  const link = page.getByRole("link", { name: `Look up ${ip}` });
  const heading = page.getByRole("heading", { name: ip });
  const text = page.getByText(ip, { exact: true });
  await text.click();
  await expect(heading).toHaveCount(0);
  expect(context.pages()).toHaveLength(1);

  await copy.press("Space");
  await expect(copy).toHaveAttribute("title", "Copied");
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(ip);
  await expect(heading).toHaveCount(0);
  expect(context.pages()).toHaveLength(1);

  await context.route(ipUrl, (route) => route.fulfill({ body: ip }));
  const popupPromise = page.waitForEvent("popup");
  await link.press("Enter");
  const popup = await popupPromise;
  await expect(popup).toHaveURL(ipUrl);
  await popup.close();
  await expect(heading).toHaveCount(0);

  await page.getByRole("cell", { name: "192.168.2.77" }).click();
  await expect(heading).toBeVisible();
  await expect(page.getByText("No matching evidence")).toBeVisible();
  const panel = page.getByRole("dialog");
  await expect(panel.getByRole("button", { name: `Copy ${ip}` })).toBeVisible();
  await expect(
    panel.getByRole("link", { name: `Look up ${ip}` }),
  ).toHaveAttribute("href", ipUrl);
});

test("copies with the fallback when the clipboard write API is unavailable", async ({
  page,
  context,
}) => {
  await context.grantPermissions(["clipboard-read"]);
  await page.addInitScript(() => {
    Object.defineProperty(navigator.clipboard, "writeText", {
      value: undefined,
    });
  });
  await page.goto("/flows");

  const copy = page.getByRole("button", { name: `Copy ${ip}` });
  await copy.click();
  await expect(copy).toHaveAttribute("title", "Copied");
  await expect(copy).toBeFocused();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(ip);
});

test.describe("mobile domain lookup", () => {
  test.use({ viewport: { width: 390, height: 844 }, hasTouch: true });

  test("separates copying from opening English Radar in the Chinese UI", async ({
    page,
    context,
  }) => {
    await context.grantPermissions(["clipboard-read", "clipboard-write"]);
    await context.addCookies([
      { name: "netqmon_locale", value: "zh-CN", url: page.url() },
    ]);
    await page.goto("/destinations?view=table");
    await expect(page.locator("html")).toHaveAttribute("lang", "zh-CN");

    const copy = page.getByRole("button", { name: `复制 ${domain}` });
    const link = page.getByRole("link", { name: `查询 ${domain}` });
    await expect(link).toHaveAttribute("href", domainUrl);
    await copy.tap();
    await expect(copy).toHaveAttribute("title", "已复制");
    expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(
      domain,
    );
    await expect(page).toHaveURL(/\/destinations\?view=table$/);
    expect(context.pages()).toHaveLength(1);

    await context.route(domainUrl, (route) => route.fulfill({ body: domain }));
    const popupPromise = page.waitForEvent("popup");
    await link.tap();
    const popup = await popupPromise;
    await expect(popup).toHaveURL(domainUrl);
    await popup.close();

    const row = page.getByRole("row").filter({ has: copy });
    await row.getByRole("cell", { name: "United States (US)" }).tap();
    const panel = page.getByRole("dialog");
    await expect(
      panel.getByRole("button", { name: `复制 ${domain}` }),
    ).toBeVisible();
    await expect(
      panel.getByRole("link", { name: `查询 ${domain}` }),
    ).toHaveAttribute("href", domainUrl);
  });
});
