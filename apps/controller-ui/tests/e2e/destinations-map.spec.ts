import { expect, test } from "@playwright/test";
import { login, setCollectorScenario } from "./support/session";

test.beforeEach(async ({ page, request }) => {
  await setCollectorScenario(request, "live");
  await login(page);
  await page.route("https://server.arcgisonline.com/**", (route) =>
    route.abort(),
  );
});

test("map anchors traffic at the gateway location reported by the controller", async ({
  page,
}) => {
  await page.goto("/destinations?view=map");
  await expect(
    page.getByText("Source: OpenWrt Dev Gateway", { exact: true }),
  ).toBeVisible();
  await expect(page.locator('svg circle[data-origin="gateway"]')).toHaveCount(
    1,
  );
});

test("map reports an unknown gateway location instead of guessing one", async ({
  page,
}) => {
  await page.route("**/api/overview/status", async (route) => {
    const response = await route.fetch();
    const body = await response.json();
    if (body?.data?.gateway) {
      delete body.data.gateway.latitude;
      delete body.data.gateway.longitude;
    }
    await route.fulfill({ response, json: body });
  });
  await page.goto("/destinations?view=map");
  await expect(
    page.getByText("Source: OpenWrt Dev Gateway (location unavailable)", {
      exact: true,
    }),
  ).toBeVisible();
  await expect(page.locator('svg circle[data-origin="gateway"]')).toHaveCount(
    0,
  );
});
