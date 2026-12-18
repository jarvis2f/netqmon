import { expect, test } from "@playwright/test";
import { login, setCollectorScenario } from "./support/session";

test.beforeEach(async ({ page, request }) => {
  await setCollectorScenario(request, "live");
  await login(page);
});

test("pagination keeps the sidebar active indicator in place when loading shrinks the page", async ({
  page,
}) => {
  await page.route("**/api/destinations?**", async (route) => {
    const response = await route.fetch();
    const envelope = await response.json();
    const offset = Number(
      new URL(route.request().url()).searchParams.get("offset") ?? "0",
    );
    const base = envelope.data[0];
    envelope.data = Array.from({ length: 50 }, (_, index) => ({
      ...base,
      remote_ip: `10.0.${Math.floor(offset / 250)}.${(offset + index) % 250}`,
    }));
    envelope.pagination = { limit: 50, offset, total: 300 };
    await route.fulfill({ response, json: envelope });
  });

  await page.goto("/destinations?view=table");
  await expect(
    page.getByRole("button", { name: "Next", exact: true }),
  ).toBeEnabled();

  const next = page.getByRole("button", { name: "Next", exact: true });
  await next.scrollIntoViewIfNeeded();

  const positions = await page.evaluate(async () => {
    const button = [...document.querySelectorAll("button")].find(
      (element) => element.getAttribute("aria-label") === "Next",
    );
    button?.click();
    const indicator = document.querySelector(
      'aside nav > span[aria-hidden="true"]',
    );
    const nav = indicator?.parentElement;
    const tops: number[] = [];
    for (let frame = 0; frame < 20; frame += 1) {
      await new Promise(requestAnimationFrame);
      if (indicator && nav) {
        tops.push(
          indicator.getBoundingClientRect().top -
            nav.getBoundingClientRect().top,
        );
      }
    }
    return tops;
  });

  expect(page.url()).toContain("page=2");
  expect(positions).toHaveLength(20);
  expect(Math.max(...positions) - Math.min(...positions)).toBeLessThan(2);
});
