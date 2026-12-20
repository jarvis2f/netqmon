import {
  expect,
  test,
  type APIRequestContext,
  type Locator,
  type Page,
} from "@playwright/test";
import { login, setCollectorScenario } from "./support/session";

const QUALITY_TABS = [
  { key: "overview", label: "Overview" },
  { key: "connectivity", label: "Connectivity" },
  { key: "clients", label: "Clients" },
  { key: "applications", label: "Applications" },
  { key: "congestion", label: "Congestion" },
  { key: "events", label: "Events" },
] as const;

async function loginAndReset(page: Page, request: APIRequestContext) {
  await setCollectorScenario(request, "live");
  await login(page);
}

async function openSettings(page: Page) {
  const configResponse = page.waitForResponse(
    (res) => new URL(res.url()).pathname === "/api/quality/config",
  );
  await page.goto("/network-quality");
  await configResponse;
  await page.getByRole("button", { name: "Monitoring settings" }).click();
  const dialog = page.getByRole("dialog", { name: "Monitoring settings" });
  await expect(dialog).toBeVisible();
  await dialog.evaluate(async (element) => {
    const panel = element.querySelector<HTMLElement>('[tabindex="-1"]');
    await Promise.all(
      (panel?.getAnimations() ?? []).map((animation) =>
        animation.finished.catch(() => undefined),
      ),
    );
  });
  return dialog;
}

function qualityTabList(page: Page) {
  return page.locator('[role="tablist"]').filter({
    has: page.getByRole("tab", { name: "Overview", exact: true }),
  });
}

function qualityTab(tabList: Locator, label: string) {
  return tabList.getByRole("tab", {
    name: new RegExp(`^${label}(?:\\s|$)`),
  });
}

async function readTabGeometry(tabList: Locator) {
  return tabList.locator('[role="tab"]').evaluateAll((nodes) =>
    nodes.map((node) => {
      const tab = node as HTMLElement;
      return {
        label: (tab.textContent ?? "").replace(/\s+/g, " ").trim(),
        x: tab.offsetLeft,
        y: tab.offsetTop,
        width: tab.offsetWidth,
        height: tab.offsetHeight,
      };
    }),
  );
}

async function waitForDocumentFonts(page: Page) {
  await page.evaluate(async () => {
    await document.fonts.ready;
  });
}

async function readSwitchStates(dialog: Locator) {
  return dialog.getByRole("switch").evaluateAll((nodes) =>
    nodes.map((node) => ({
      label: node.getAttribute("aria-label") ?? "",
      checked: node.getAttribute("aria-checked"),
    })),
  );
}

async function readPanelOverflow(dialog: Locator) {
  return dialog.evaluate((element) => {
    const form = element.querySelector<HTMLElement>("form");
    const scroller = form?.parentElement ?? null;
    const panel = form?.closest<HTMLElement>('[tabindex="-1"]') ?? null;
    const measure = (node: HTMLElement | null) => {
      if (!node) return null;
      const rect = node.getBoundingClientRect();
      return {
        scrollWidth: node.scrollWidth,
        clientWidth: node.clientWidth,
        left: rect.left,
        right: rect.right,
      };
    };
    return {
      viewportWidth: window.innerWidth,
      panel: measure(panel),
      scroller: measure(scroller),
      form: measure(form),
    };
  });
}

async function expectNoPanelOverflow(dialog: Locator) {
  const overflow = await readPanelOverflow(dialog);
  expect(overflow.panel, "settings panel").not.toBeNull();
  expect(overflow.scroller, "settings panel scroll area").not.toBeNull();
  expect(overflow.form, "settings form").not.toBeNull();
  for (const [name, size] of [
    ["panel", overflow.panel],
    ["scroll area", overflow.scroller],
    ["form", overflow.form],
  ] as const) {
    expect(
      size!.scrollWidth,
      `${name} horizontal overflow (${size!.scrollWidth} > ${size!.clientWidth})`,
    ).toBeLessThanOrEqual(size!.clientWidth + 1);
  }
  expect(
    overflow.panel!.left,
    "settings panel left edge",
  ).toBeGreaterThanOrEqual(-1);
  expect(
    overflow.panel!.right,
    "settings panel right edge",
  ).toBeLessThanOrEqual(overflow.viewportWidth + 1);
}

function recordConfigWrites(page: Page) {
  const writes: string[] = [];
  page.on("request", (request) => {
    const pathname = new URL(request.url()).pathname;
    if (pathname === "/api/quality/config" && request.method() !== "GET") {
      writes.push(request.method());
    }
  });
  return writes;
}

async function expectTooltipShown(page: Page) {
  const tooltip = page.getByRole("tooltip");
  await expect(tooltip).toHaveCount(1);
  await expect(tooltip).toBeVisible();
  expect((await tooltip.innerText()).trim().length).toBeGreaterThan(0);
}

for (const viewport of [
  { name: "desktop", width: 1280, height: 800 },
  { name: "375px", width: 375, height: 667 },
] as const) {
  test(`keeps the six quality tabs layout-stable on ${viewport.name} while status is delayed and tabs switch`, async ({
    page,
    request,
  }) => {
    await page.setViewportSize({
      width: viewport.width,
      height: viewport.height,
    });
    await loginAndReset(page, request);

    let releaseStatus!: () => void;
    let statusGate = new Promise<void>((resolve) => {
      releaseStatus = resolve;
    });
    let signalStatusRequested!: () => void;
    const statusRequested = new Promise<void>((resolve) => {
      signalStatusRequested = resolve;
    });
    let holdStatus = true;
    await page.route("**/api/quality/status*", async (route) => {
      if (holdStatus) {
        holdStatus = false;
        signalStatusRequested();
      }
      const gate = statusGate;
      statusGate = Promise.resolve();
      await gate;
      await route.continue();
    });

    await page.goto("/network-quality");
    await statusRequested;

    const tabList = qualityTabList(page);
    await expect(tabList).toBeVisible();
    await expect(tabList.locator('[role="tab"]')).toHaveCount(6);
    for (const tab of QUALITY_TABS) {
      await expect(qualityTab(tabList, tab.label)).toBeVisible();
    }
    await waitForDocumentFonts(page);

    const baseline = await readTabGeometry(tabList);
    expect(baseline.map((tab) => tab.label)).toEqual(
      QUALITY_TABS.map((tab) => tab.label),
    );

    const statusResponse = page.waitForResponse(
      (res) => new URL(res.url()).pathname === "/api/quality/status",
    );
    releaseStatus();
    expect((await statusResponse).status()).toBe(200);
    const main = page.getByRole("main");
    await expect(main.getByText("openwrt-dev · healthy")).toBeVisible();

    expect(
      await readTabGeometry(tabList),
      "tab geometry after the delayed status response completes",
    ).toEqual(baseline);

    const statusCard = main.locator('[data-slot="card"]').filter({
      hasText: "openwrt-dev · healthy",
    });
    const statusCardHandle = (await statusCard.elementHandle())!;
    const details = main
      .locator("details")
      .filter({ hasText: "Measurement details" });
    await details.locator("summary").click();
    await expect(details).toHaveJSProperty("open", true);
    const statusTop = await statusCardHandle.evaluate(
      (node) => node.getBoundingClientRect().top,
    );
    const stableCard = { connected: true, top: statusTop, detailsOpen: true };
    const statusCardState = () =>
      statusCardHandle.evaluate((node) => ({
        connected: node.isConnected && node.closest("main") !== null,
        top: node.getBoundingClientRect().top,
        detailsOpen:
          node.querySelector<HTMLDetailsElement>("details")?.open ?? false,
      }));
    for (const tab of QUALITY_TABS.slice(1)) {
      const trigger = qualityTab(tabList, tab.label);
      const gatesStatus = ["connectivity", "clients"].includes(tab.key);
      if (gatesStatus) {
        statusGate = new Promise<void>((resolve) => {
          releaseStatus = resolve;
        });
      }
      const statusInFlight = gatesStatus
        ? page.waitForRequest("**/api/quality/status*")
        : undefined;
      const statusUpdated = page.waitForResponse(
        (res) => new URL(res.url()).pathname === "/api/quality/status",
      );
      const configUpdated = page.waitForResponse(
        (res) => new URL(res.url()).pathname === "/api/quality/config",
      );

      await trigger.click();
      await expect(trigger).toHaveAttribute("aria-selected", "true");
      await expect(page).toHaveURL(new RegExp(`[?&]tab=${tab.key}(?:&|$)`));

      expect(
        await readTabGeometry(tabList),
        `tab geometry while switching to ${tab.key}`,
      ).toEqual(baseline);

      if (gatesStatus) {
        await statusInFlight;
        expect(
          await statusCardState(),
          `${tab.key} status card while status is pending`,
        ).toEqual(stableCard);
        releaseStatus();
      }

      expect((await statusUpdated).status(), `${tab.key} status`).toBe(200);
      expect((await configUpdated).status(), `${tab.key} config`).toBe(200);
      await expect(statusCard).toBeVisible();

      if (gatesStatus) {
        await expect(
          main.getByText(
            tab.key === "connectivity" ? "Upstream Gateway" : "Office Laptop",
          ),
        ).toBeVisible();
        expect(
          await statusCardState(),
          `${tab.key} status card after status completes`,
        ).toEqual(stableCard);
      }
      expect(
        await readTabGeometry(tabList),
        `tab geometry after loading ${tab.key}`,
      ).toEqual(baseline);
    }

    const overview = qualityTab(tabList, "Overview");
    const statusUpdated = page.waitForResponse(
      (res) => new URL(res.url()).pathname === "/api/quality/status",
    );
    const configUpdated = page.waitForResponse(
      (res) => new URL(res.url()).pathname === "/api/quality/config",
    );
    await overview.click();
    await expect(overview).toHaveAttribute("aria-selected", "true");
    await expect(page).toHaveURL(/[?&]tab=overview(?:&|$)/);
    expect(await readTabGeometry(tabList)).toEqual(baseline);
    expect((await statusUpdated).status()).toBe(200);
    expect((await configUpdated).status()).toBe(200);
    await expect(statusCard).toBeVisible();
    expect(await readTabGeometry(tabList)).toEqual(baseline);
  });
}

test("shows Active checks help on hover and focus, closes only the tooltip on Escape and keeps switches unchanged", async ({
  page,
  request,
}) => {
  await loginAndReset(page, request);
  const configWrites = recordConfigWrites(page);
  const dialog = await openSettings(page);

  const about = dialog.getByRole("button", {
    name: "About Active checks",
    exact: true,
  });
  await expect(about).toBeVisible();
  const activeSwitch = dialog.getByRole("switch", { name: "Active checks" });
  await expect(activeSwitch).toHaveAttribute("aria-checked", "false");
  const before = await readSwitchStates(dialog);
  expect(before.length).toBeGreaterThan(0);

  await page.mouse.move(0, 0);
  await about.scrollIntoViewIfNeeded();
  await about.hover();
  await expectTooltipShown(page);
  await page.keyboard.press("Escape");
  await expect(page.getByRole("tooltip")).toHaveCount(0);
  await expect(dialog).toBeVisible();
  expect(
    await readSwitchStates(dialog),
    "switches after hover + Escape",
  ).toEqual(before);

  await page.mouse.move(0, 0);
  await expect(page.getByRole("tooltip")).toHaveCount(0);

  await about.scrollIntoViewIfNeeded();
  await about.focus();
  await expect(about).toBeFocused();
  await expectTooltipShown(page);
  await page.keyboard.press("Escape");
  await expect(page.getByRole("tooltip")).toHaveCount(0);
  await expect(dialog).toBeVisible();
  await expect(
    dialog.getByRole("heading", { name: "Monitoring settings" }),
  ).toBeVisible();
  expect(
    await readSwitchStates(dialog),
    "switches after focus + Escape",
  ).toEqual(before);
  await expect(activeSwitch).toHaveAttribute("aria-checked", "false");
  expect(configWrites).toEqual([]);
  await expectNoPanelOverflow(dialog);
});

test.describe("Active checks help on touch", () => {
  test.use({ viewport: { width: 375, height: 667 }, hasTouch: true });

  test("reveals the explanation on tap without toggling switches or overflowing the settings panel", async ({
    page,
    request,
  }) => {
    await loginAndReset(page, request);
    const configWrites = recordConfigWrites(page);
    const dialog = await openSettings(page);

    const about = dialog.getByRole("button", {
      name: "About Active checks",
      exact: true,
    });
    await expect(about).toBeVisible();
    const activeSwitch = dialog.getByRole("switch", { name: "Active checks" });
    await expect(activeSwitch).toHaveAttribute("aria-checked", "false");
    const before = await readSwitchStates(dialog);
    expect(before.length).toBeGreaterThan(0);
    await expectNoPanelOverflow(dialog);

    await about.scrollIntoViewIfNeeded();
    await about.tap();
    await expectTooltipShown(page);
    await expect(dialog).toBeVisible();
    await expect(activeSwitch).toHaveAttribute("aria-checked", "false");
    expect(await readSwitchStates(dialog), "switches after tap").toEqual(
      before,
    );
    expect(configWrites).toEqual([]);
    await expectNoPanelOverflow(dialog);
  });
});
