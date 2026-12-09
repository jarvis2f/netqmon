import { expect, test } from "@playwright/test";
import { login, setCollectorScenario } from "./support/session";

test("keeps insight evidence headers while loading", async ({
  page,
  request,
}) => {
  await setCollectorScenario(request, "live");
  await page.setViewportSize({ width: 390, height: 700 });
  await login(page);

  let release!: () => void;
  const pending = new Promise<void>((resolve) => {
    release = resolve;
  });
  await page.route("**/api/insights?**", async (route) => {
    await pending;
    await route.continue();
  });

  const ledger = page.getByRole("region", { name: "Insight evidence ledger" });
  const observation = ledger.getByText("Observation / reason", { exact: true });
  const time = ledger.getByText("Time", { exact: true });
  try {
    await page.goto("/insights");
    await expect(ledger.locator(".animate-pulse").first()).toBeVisible();
    await expect(observation).toBeVisible();
    await expect(time).toBeVisible();
  } finally {
    release();
  }
  await expect(
    ledger.getByRole("button", { name: /Inspect evidence/ }),
  ).toBeVisible();
  await expect(observation).toBeVisible();
  await expect(time).toBeVisible();
});

test("opens insights with nested evidence values without crashing", async ({
  page,
  request,
}) => {
  await setCollectorScenario(request, "live");
  await login(page);
  await page.getByRole("link", { name: "Insights" }).click();

  await page.getByRole("button", { name: /Inspect evidence/ }).click();
  await expect(
    page.getByText('{"protocols":["quic","https"],"sampled":true}'),
  ).toBeVisible();
  await expect(
    page.getByText(/Application error|value\.replaceAll is not a function/),
  ).toHaveCount(0);
});
