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
    const usage = page.locator("#section-storage-usage");
    await expect(usage).toContainText("47.5 MB");
    await expect(usage).toContainText("11.5 MB");
    await expect(
      usage.getByText("Traffic policies (SQLite)").locator(".."),
    ).toContainText("2.0 MB");
    await expect(
      usage.getByText("Network quality (SQLite)").locator(".."),
    ).toContainText("8.0 MB");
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

  test("shows local databases alongside ClickHouse on mobile", async ({
    page,
  }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.route("**/api/settings/diagnostics", async (route) => {
      const response = await route.fetch();
      const json = await response.json();
      Object.assign(json.data, {
        db_backend: "clickhouse",
        db_size_bytes: 10485760,
        storage_usage: {
          clickhouse_bytes: 10485760,
          sqlite_bytes: 2097152,
          policy_bytes: 2097152,
          quality_bytes: null,
          total_bytes: 12582912,
        },
      });
      await route.fulfill({ response, json });
    });
    await page.goto("/settings?tab=storage");
    const usage = page.locator("#section-storage-usage");
    await expect(usage).toContainText("ClickHouse");
    await expect(usage).toContainText("12.0 MB");
    await expect(usage).not.toContainText("Parquet");
    await expect(
      usage.getByText("Network quality (SQLite)").locator(".."),
    ).toContainText("—");
    await expect(
      usage.getByText("Traffic policies (SQLite)").locator(".."),
    ).toContainText("2.0 MB");
    expect(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
    ).toBe(true);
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
