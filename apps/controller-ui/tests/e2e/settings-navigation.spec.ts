import { expect, test } from "@playwright/test";
import { login, setCollectorScenario } from "./support/session";

test.describe("Settings navigation & focused layout", () => {
  test.beforeEach(async ({ page, request }) => {
    await setCollectorScenario(request, "live");
    await login(page);
  });

  test("renders only the active category panel and syncs tab state with the URL", async ({
    page,
  }) => {
    await page.goto("/settings");
    await expect(
      page.getByRole("heading", { name: "Interface Preferences" }),
    ).toBeVisible();
    await expect(page.locator("#section-geo")).toHaveCount(0);
    await expect(page.locator("#section-diagnostics")).toHaveCount(0);

    await page.getByRole("tab", { name: "Storage & Cache" }).click();
    await expect(page).toHaveURL(/\/settings\?tab=storage$/);
    await expect(
      page.getByRole("heading", { name: "Storage Usage" }),
    ).toBeVisible();
    await expect(page.locator("#section-storage-usage")).toContainText(
      "Parquet Archives",
    );
    await expect(page.locator("#section-storage-usage")).toContainText(
      "32.0 MB",
    );
    await expect(
      page.getByRole("heading", { name: "Data Retention" }),
    ).toBeVisible();
    await expect(
      page.getByRole("heading", { name: "Icon Cache" }),
    ).toBeVisible();
    await expect(page.locator("#section-general")).toHaveCount(0);

    await page.reload();
    await expect(page).toHaveURL(/\/settings\?tab=storage$/);
    await expect(
      page.getByRole("heading", { name: "Data Retention" }),
    ).toBeVisible();

    await page.getByRole("tab", { name: "General" }).click();
    await expect(page).toHaveURL(/\/settings$/);
  });

  test("supports top summary shortcuts and legacy tab query aliases", async ({
    page,
  }) => {
    await page.goto("/settings");

    await page.getByRole("button", { name: /License.*Community/i }).click();
    await expect(page).toHaveURL(/\/settings\?tab=license$/);
    await expect(
      page.getByRole("heading", { name: "License & Edition" }),
    ).toBeVisible();

    await page.goto("/settings?tab=geo");
    await expect(page.locator("#section-geo")).toBeVisible();
  });

  test("keeps DPI sampling details collapsed by default and expands on demand", async ({
    page,
  }) => {
    await page.goto("/settings?tab=diagnostics");
    await expect(
      page.getByRole("heading", { name: "System Diagnostics" }),
    ).toBeVisible();

    const toggle = page.getByRole("button", {
      name: "Show detailed sampling telemetry",
    });
    await expect(toggle).toBeVisible();
    await expect(page.getByText("Sample messages")).toHaveCount(0);

    await toggle.click();
    await expect(page.getByText("Sample messages")).toBeVisible();
    await expect(
      page.getByRole("button", { name: "Hide detailed sampling telemetry" }),
    ).toBeVisible();
  });

  test("stays usable at mobile viewport without horizontal page overflow", async ({
    page,
  }) => {
    await page.setViewportSize({ width: 375, height: 667 });
    await page.goto("/settings");

    await expect(page.getByRole("tab", { name: "General" })).toBeVisible();
    await page.getByRole("tab", { name: "System Diagnostics" }).click();
    await expect(
      page.getByRole("heading", { name: "System Diagnostics" }),
    ).toBeVisible();

    const hasHorizontalOverflow = await page.evaluate(
      () =>
        document.documentElement.scrollWidth >
        document.documentElement.clientWidth,
    );
    expect(hasHorizontalOverflow).toBe(false);
  });
});
