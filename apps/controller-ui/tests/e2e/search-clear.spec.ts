import { expect, test } from "@playwright/test";
import { login, setCollectorScenario } from "./support/session";

async function hasSearchCancelResetRule(page: import("@playwright/test").Page) {
  return page.evaluate(() =>
    Array.from(document.styleSheets).some((sheet) => {
      try {
        const inspect = (rules: CSSRuleList): boolean =>
          Array.from(rules).some((rule) => {
            if (rule instanceof CSSStyleRule) {
              return (
                rule.selectorText.includes("::-webkit-search-cancel-button") &&
                rule.style.appearance === "none"
              );
            }
            if ("cssRules" in rule && rule.cssRules) {
              return inspect(rule.cssRules as CSSRuleList);
            }
            return false;
          });
        return inspect(sheet.cssRules);
      } catch {
        return false;
      }
    }),
  );
}

test.beforeEach(async ({ page, request }) => {
  await setCollectorScenario(request, "live");
  await login(page);
});

test("applications search swaps shortcut badge for custom clear button and suppresses native cancel icon", async ({
  page,
}) => {
  await page.goto("/applications");
  const input = page.getByRole("searchbox", { name: "Search applications" });
  await expect(input).toBeVisible();

  const clearButton = page.getByRole("button", { name: "Clear search" });
  const shortcutBadge = page.locator("kbd", { hasText: "/" });

  await expect(clearButton).toBeHidden();
  await expect(shortcutBadge).toBeVisible();

  await input.fill("youtube");
  await input.press("Enter");
  await expect(page).toHaveURL(/search=youtube/);
  await expect(shortcutBadge).toBeHidden();
  await expect(clearButton).toBeVisible();

  expect(await hasSearchCancelResetRule(page)).toBe(true);

  await clearButton.click();
  await expect(input).toHaveValue("");
  await expect(input).toBeFocused();
  await expect(page).not.toHaveURL(/search=/);
  await expect(clearButton).toBeHidden();
  await expect(shortcutBadge).toBeVisible();
});

test("clients search swaps shortcut badge for custom clear button and suppresses native cancel icon", async ({
  page,
}) => {
  await page.goto("/clients");
  const input = page.getByRole("searchbox", { name: "Search clients" });
  await expect(input).toBeVisible();

  const clearButton = page.getByRole("button", { name: "Clear search" });
  const shortcutBadge = page.locator("kbd", { hasText: "/" });

  await expect(clearButton).toBeHidden();
  await expect(shortcutBadge).toBeVisible();

  await input.fill("laptop");
  await input.press("Enter");
  await expect(page).toHaveURL(/search=laptop/);
  await expect(shortcutBadge).toBeHidden();
  await expect(clearButton).toBeVisible();

  expect(await hasSearchCancelResetRule(page)).toBe(true);

  await clearButton.click();
  await expect(input).toHaveValue("");
  await expect(input).toBeFocused();
  await expect(page).not.toHaveURL(/search=/);
  await expect(clearButton).toBeHidden();
  await expect(shortcutBadge).toBeVisible();
});

test("flows and policies search inputs show and trigger custom clear button", async ({
  page,
}) => {
  await page.goto("/flows");
  const flowsInput = page.getByPlaceholder(
    "Search IP, domain, client, or application",
  );
  const clearButton = page.getByRole("button", { name: "Clear search" });
  await expect(clearButton).toBeHidden();

  await flowsInput.fill("youtube");
  await expect(clearButton).toBeVisible();
  await clearButton.click();
  await expect(flowsInput).toHaveValue("");
  await expect(flowsInput).toBeFocused();
  await expect(clearButton).toBeHidden();

  await page.goto("/policies");
  const policiesInput = page.getByPlaceholder("Search name or selector…");
  await expect(clearButton).toBeHidden();

  await policiesInput.fill("block");
  await expect(clearButton).toBeVisible();
  await clearButton.click();
  await expect(policiesInput).toHaveValue("");
  await expect(clearButton).toBeHidden();
});
