import { expect, test } from "@playwright/test";
import { login, setCollectorScenario } from "./support/session";

test.beforeEach(async ({ page, request }) => {
  await setCollectorScenario(request, "live");
  await login(page);
  const config = await (await page.request.get("/api/quality/config")).json();
  const response = await page.request.put("/api/quality/config", {
    headers: {
      origin: new URL(page.url()).origin,
      "content-type": "application/json",
    },
    data: {
      ...config.data.desired,
      active_enabled: true,
      targets: [
        {
          id: "public-https",
          label: "Public HTTPS",
          host: "example.com",
          family: "ipv4",
          method: "https",
          port: 443,
          path: "",
          interval_seconds: 30,
          timeout_ms: 2000,
          enabled: true,
          confirmed: true,
        },
      ],
    },
  });
  expect(response.ok()).toBeTruthy();
});

test("opens connectivity with its saved target and keeps temporary changes local", async ({
  page,
}) => {
  await page.goto("/network-quality?tab=connectivity");
  const targets = page.getByRole("button", { name: "Targets", exact: true });
  const select = async (name: string) => {
    await targets.click();
    await page.getByRole("option", { name, exact: true }).click();
  };
  await expect(
    page.getByRole("button", { name: "Monitoring settings" }),
  ).toBeVisible();
  await select("Public HTTPS");
  await page.getByRole("button", { name: "Set as default" }).click();
  const clear = page.getByRole("button", { name: "Clear default" });
  await expect(clear).toBeVisible();
  await select("Upstream Gateway");
  await expect(targets).toHaveText("Upstream Gateway");
  await page.getByRole("tab", { name: /^Overview/ }).click();
  await expect(
    page.getByRole("button", { name: "Measurement source" }),
  ).toHaveText("TCP handshake (passive)");
  await page.getByRole("tab", { name: /^Connectivity/ }).click();
  await expect(targets).toHaveText("Public HTTPS");
  const first = page.waitForRequest(
    (req) => new URL(req.url()).pathname === "/api/quality/targets",
  );
  await page.reload();
  expect(new URL((await first).url()).searchParams.get("target_id")).toBe(
    "public-https",
  );
  await expect(targets).toHaveText("Public HTTPS");
  await clear.click();
  await expect(
    page.getByRole("button", { name: "Set as default" }),
  ).toBeVisible();
  await page.reload();
  await expect(
    page.getByRole("button", { name: "Monitoring settings" }),
  ).toBeVisible();
  await expect(targets).toHaveText("All targets");
});

test("restores an active overview on mobile and ignores a removed target", async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/network-quality");
  const source = page.getByRole("button", { name: "Measurement source" });
  await source.click();
  await page
    .getByRole("option", { name: "Active probes", exact: true })
    .click();
  const targets = page.getByRole("button", { name: "Targets", exact: true });
  await targets.click();
  await page.getByRole("option", { name: "Public HTTPS", exact: true }).click();
  await page.getByRole("button", { name: "Set as default" }).click();
  await page.reload();
  await expect(targets).toHaveText("Public HTTPS");
  await expect(source).toHaveText("Active probes");
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  ).toBe(true);
  await page.route("**/api/quality/config*", async (route) => {
    const response = await route.fetch();
    const json = await response.json();
    json.data.desired.targets = [];
    json.data.effective.targets = [];
    await route.fulfill({ response, json });
  });
  await page.reload();
  await expect(
    page.getByRole("button", { name: "Monitoring settings" }),
  ).toBeVisible();
  await expect(source).toHaveText("TCP handshake (passive)");
  await expect(targets).toHaveCount(0);
});

test("keeps the selection usable when browser storage rejects a default", async ({
  page,
}) => {
  await page.addInitScript(() => {
    const setItem = Storage.prototype.setItem;
    Storage.prototype.setItem = function (key, value) {
      if (key.startsWith("netqmon.quality.target:"))
        throw new DOMException("Blocked", "SecurityError");
      setItem.call(this, key, value);
    };
  });
  await page.goto("/network-quality?tab=connectivity");
  await expect(
    page.getByRole("button", { name: "Monitoring settings" }),
  ).toBeVisible();
  const targets = page.getByRole("button", { name: "Targets", exact: true });
  await targets.click();
  await page.getByRole("option", { name: "Public HTTPS", exact: true }).click();
  await page.getByRole("button", { name: "Set as default" }).click();
  await expect(
    page.getByText("Could not save this preference in your browser."),
  ).toBeVisible();
  await expect(targets).toHaveText("Public HTTPS");
  await page.reload();
  await expect(
    page.getByRole("button", { name: "Monitoring settings" }),
  ).toBeVisible();
  await expect(targets).toHaveText("All targets");
});
