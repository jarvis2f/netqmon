import { expect, test } from "@playwright/test";
import { login, setCollectorScenario } from "./support/session";

const ip = "203.0.113.10";
const ipUrl = `https://ipinfo.io/${ip}`;
const domain = "chatgpt.com";
const domainUrl = `https://radar.cloudflare.com/domains/domain/${domain}`;
const ipLookupLabel = `Look up ${ip} on IPinfo (opens in a new tab)`;
const domainLookupLabel = `Look up ${domain} on Cloudflare Radar (opens in a new tab)`;
const asn = "AS13335";
const asnUrl = "https://radar.cloudflare.com/routing/as13335";
const asnLookupLabel = `Look up ${asn} on Cloudflare Radar (opens in a new tab)`;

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
    const link = page.getByRole("link", { name: ipLookupLabel });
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
  const link = page.getByRole("link", { name: ipLookupLabel });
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
    panel.getByRole("link", { name: ipLookupLabel }),
  ).toHaveAttribute("href", ipUrl);
});

test("copies with the fallback when the clipboard write API rejects", async ({
  page,
  context,
}) => {
  await context.grantPermissions(["clipboard-read"]);
  await page.addInitScript(() => {
    Object.defineProperty(navigator.clipboard, "writeText", {
      value: () => Promise.reject(new Error("denied")),
    });
  });
  await page.goto("/flows");

  const copy = page.getByRole("button", { name: `Copy ${ip}` });
  await copy.click();
  await expect(copy).toHaveAttribute("title", "Copied");
  await expect(copy).toBeFocused();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(ip);
});

test("copying the flow client IP works without the clipboard API", async ({
  page,
  context,
}) => {
  await context.grantPermissions(["clipboard-read"]);
  await page.addInitScript(() => {
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: undefined,
    });
  });
  await page.goto("/applications/unknown?tab=flows&category=unknown");
  await page.getByRole("cell", { name: "192.168.2.77" }).click();

  const copy = page
    .getByRole("dialog")
    .getByRole("button", { name: "Copy Client IP" });
  await copy.click();
  await expect(copy).toHaveAttribute("title", "Copied");
  const copied = await page.evaluate(() => {
    Reflect.deleteProperty(navigator, "clipboard");
    return navigator.clipboard.readText();
  });
  expect(copied).toBe("192.168.2.77");
  await expect(
    page.getByRole("dialog").getByRole("link", { name: /192\.168\.2\.77/ }),
  ).toHaveCount(0);
});

test("settings report a failed copy when both clipboard methods fail", async ({
  page,
}) => {
  await page.addInitScript(() => {
    Object.defineProperty(navigator.clipboard, "writeText", {
      value: () => Promise.reject(new Error("denied")),
    });
    document.execCommand = () => false;
  });
  await page.goto("/settings");

  const copy = page.getByRole("button", { name: "Copy Installation ID" });
  await copy.click();
  await expect(
    page.getByRole("status").filter({ hasText: "Could not copy" }),
  ).toBeVisible();
});

test("dragging an address selection across cells leaves the table row closed", async ({
  page,
}) => {
  await page.goto("/destinations?view=table");
  const row = page.getByRole("row").filter({
    has: page.getByRole("button", { name: "Copy 104.18.32.47" }),
  });
  const address = row.getByText("104.18.32.47", { exact: true });
  const nextCell = row.getByRole("cell").nth(1);
  await expect(address).toBeVisible();
  const start = (await address.boundingBox())!;
  const end = (await nextCell.boundingBox())!;

  await page.mouse.move(start.x + 1, start.y + start.height / 2);
  await page.mouse.down();
  await page.mouse.move(end.x + 20, end.y + end.height / 2, { steps: 10 });
  await page.mouse.up();

  expect(await page.evaluate(() => getSelection()?.toString())).toContain(
    "104.18.32.47",
  );
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page).toHaveURL(/\/destinations\?view=table$/);
  await row.getByRole("cell", { name: "United States (US)" }).click();
  await expect(page.getByRole("dialog")).toBeVisible();
});

test("offers domain lookups in flow rows and the overview ranking", async ({
  page,
}) => {
  for (const path of ["/flows", "/netqmon"]) {
    await page.goto(path);
    await expect(
      page.getByRole("button", { name: `Copy ${domain}` }),
    ).toBeVisible();
    await expect(
      page.getByRole("link", { name: domainLookupLabel }),
    ).toHaveAttribute("href", domainUrl);
  }
});

test("uses the English Radar route for ASN rows, panels, and rankings", async ({
  page,
  context,
}) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.route("**/api/geo?**", (route) =>
    route.fulfill({
      json: {
        schema_version: 1,
        data: {
          enabled: true,
          top_countries: [],
          top_asns: [{ asn: 13335, organization: "Cloudflare", bytes: 100 }],
          country_distribution: [],
        },
      },
    }),
  );
  await page.goto("/destinations?view=table");
  const ranking = page
    .getByRole("heading", { name: "Top ASNs" })
    .locator("../..");
  await expect(
    ranking.getByRole("link", { name: asnLookupLabel }),
  ).toHaveAttribute("href", asnUrl);
  const row = page.getByRole("row").filter({
    has: page.getByRole("button", { name: `Copy ${asn}` }),
  });
  await expect(row.getByRole("link", { name: asnLookupLabel })).toHaveAttribute(
    "href",
    asnUrl,
  );
  await row.getByRole("button", { name: `Copy ${asn}` }).click();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(asn);
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await row.getByRole("cell", { name: "United States (US)" }).click();
  const panel = page.getByRole("dialog");
  await expect(
    panel.getByRole("button", { name: `Copy ${asn}` }),
  ).toBeVisible();
  await expect(
    panel.getByRole("link", { name: asnLookupLabel }),
  ).toHaveAttribute("href", asnUrl);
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
    const lookupLabel = `在 Cloudflare Radar 查询 ${domain}（在新标签页打开）`;
    const link = page.getByRole("link", { name: lookupLabel });
    await expect(link).toHaveAttribute("href", domainUrl);
    const copyBounds = (await copy.boundingBox())!;
    const linkBounds = (await link.boundingBox())!;
    expect(copyBounds.width).toBeGreaterThanOrEqual(44);
    expect(linkBounds.height).toBeGreaterThanOrEqual(44);
    expect(
      linkBounds.x - (copyBounds.x + copyBounds.width),
    ).toBeGreaterThanOrEqual(8);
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
      panel.getByRole("link", { name: lookupLabel }),
    ).toHaveAttribute("href", domainUrl);
  });
});
