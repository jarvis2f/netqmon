import { expect, test } from "@playwright/test";
import { login, setCollectorScenario } from "./support/session";

test.beforeEach(async ({ page, request }) => {
  await setCollectorScenario(request, "live");
  await login(page);
});

test("shows the gateway public address in the public network node", async ({
  page,
}) => {
  await page.goto("/clients");
  const region = page.getByRole("region", {
    name: "Logical Topology",
    exact: true,
  });
  await expect(region.getByText(/Public network/)).toBeVisible();
  await expect(region.getByText(/203\.0\.113\.24/)).toBeVisible();
});
