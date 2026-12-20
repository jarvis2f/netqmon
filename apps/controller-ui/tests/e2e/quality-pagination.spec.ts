import {
  expect,
  test,
  type APIRequestContext,
  type Page,
} from "@playwright/test";
import { login, setCollectorScenario } from "./support/session";

const PLAYWRIGHT_HOST = process.env.PLAYWRIGHT_HOST ?? "127.0.0.1";
const PLAYWRIGHT_PORT = process.env.PLAYWRIGHT_PORT ?? "3100";
const API_BASE = `http://${PLAYWRIGHT_HOST}:${PLAYWRIGHT_PORT}`;
const PRO_LICENSE_KEY = "valid-pro-license-key";
const PRO_QUALITY_TARGET = {
  id: "public-https",
  label: "Public HTTPS",
  host: "example.com",
  family: "ipv4",
  method: "https",
  port: 443,
  path: "",
  interval_seconds: 30,
  timeout_ms: 1000,
  enabled: true,
  confirmed: true,
};

function envelope<T>(data: T) {
  return { schema_version: 1, data, truncated: false };
}

function round(value: number, digits: number) {
  return Number(value.toFixed(digits));
}

function clientRow(id: string, label: string, seed: number) {
  const attempts = 120 + seed * 24;
  const timeouts = 2 + seed;
  const successes = attempts - timeouts;
  const latency = 18.4 + seed * 3.25;
  return {
    id,
    label,
    method: "passive",
    family: "ipv4",
    path: "",
    config_revision: 1,
    attempts,
    successes,
    timeouts,
    latency_ms: round(latency, 1),
    jitter_ms: round(2.1 + seed * 0.65, 1),
    loss_pct: round((timeouts / attempts) * 100, 2),
    availability_pct: round((successes / attempts) * 100, 2),
    coverage_pct: round(94.5 + seed * 0.9, 1),
    latency_p50_ms: round(latency * 0.85, 1),
    latency_p95_ms: round(latency * 1.55, 1),
    latency_p99_ms: round(latency * 2.05, 1),
    phase_ms: {
      dns: round(latency * 0.06, 2),
      connect: round(latency * 0.11, 2),
      tls: round(latency * 0.16, 2),
      ttfb: round(latency * 0.28, 2),
      total: round(latency * 0.61, 2),
    },
  };
}

function eventRow({
  id,
  kind,
  state,
  startedAt,
  endedAt,
  confidence,
}: {
  id: string;
  kind: string;
  state: string;
  startedAt: number;
  endedAt: number | null;
  confidence: number;
}) {
  return {
    id,
    kind,
    state,
    started_at_ms: startedAt,
    updated_at_ms: endedAt ?? startedAt + 1_000,
    ended_at_ms: endedAt,
    confidence,
    evidence: {
      latency_ms: 88.4,
      baseline_ms: 21.7,
      target_id: "public-https",
    },
    contributors: [
      {
        label: "Public HTTPS",
        host: "example.com",
        method: "tcp",
      },
    ],
    contributor_scope: "gateway_wide",
    path: "wan",
    family: "ipv4",
    direction: "forward",
  };
}

async function loginAndReset(page: Page, request: APIRequestContext) {
  await setCollectorScenario(request, "live");
  await login(page);
}

async function activatePro(page: Page) {
  const response = await page
    .context()
    .request.post(`${API_BASE}/api/settings/license/activate`, {
      headers: {
        origin: API_BASE,
        "content-type": "application/json",
      },
      data: { license_key: PRO_LICENSE_KEY },
    });
  expect(response.status()).toBe(200);
}

async function fetchConfig(page: Page) {
  const response = await page
    .context()
    .request.get(`${API_BASE}/api/quality/config`);
  expect(response.status()).toBe(200);
  return response.json();
}

async function putConfig(
  page: Page,
  desired: Record<string, unknown>,
  headers: Record<string, string> = {},
) {
  return page.context().request.put(`${API_BASE}/api/quality/config`, {
    headers: {
      origin: API_BASE,
      "content-type": "application/json",
      ...headers,
    },
    data: desired,
  });
}

async function enableProQuality(page: Page, request: APIRequestContext) {
  await loginAndReset(page, request);
  await activatePro(page);
  const config = await fetchConfig(page);
  const revision = config.data.revision as number;
  const desired = config.data.desired as Record<string, unknown>;
  const existingTargets = (desired.targets as Record<string, unknown>[]).filter(
    (target) => target.id !== PRO_QUALITY_TARGET.id,
  );
  const proConfig = {
    ...desired,
    active_enabled: true,
    deep_enabled: true,
    congestion_enabled: true,
    targets: [
      ...existingTargets.map((target, index) =>
        index === 0 ? { ...target, enabled: true, confirmed: true } : target,
      ),
      PRO_QUALITY_TARGET,
    ],
  };
  const configured = await putConfig(page, proConfig, {
    "if-match": String(revision),
  });
  expect(configured.status()).toBe(200);
}

test.beforeEach(async ({ request }) => {
  await setCollectorScenario(request, "live");
});

test.describe("network quality pagination", () => {
  test("paginates clients pages and resets the page after a filter change", async ({
    page,
    request,
  }) => {
    await loginAndReset(page, request);
    const requestedPages: Array<string | null> = [];
    const unexpectedPages: string[] = [];
    await page.route("**/api/quality/clients*", async (route) => {
      const url = new URL(route.request().url());
      expect(url.searchParams.get("group_by")).toBe("id");
      const requestedPage = url.searchParams.get("page");
      requestedPages.push(requestedPage);
      if (requestedPage === null || requestedPage === "1") {
        await route.fulfill({
          json: envelope({
            items: [clientRow("101", "Office Laptop", 1)],
            has_more: true,
          }),
        });
      } else if (requestedPage === "2") {
        await route.fulfill({
          json: envelope({
            items: [clientRow("201", "Warehouse AP", 2)],
            has_more: false,
          }),
        });
      } else {
        unexpectedPages.push(requestedPage);
        await route.fulfill({
          status: 400,
          json: {
            schema_version: 1,
            error: {
              code: "invalid_quality_request",
              message: `unexpected clients page ${requestedPage}`,
            },
          },
        });
      }
    });

    await page.goto("/network-quality?tab=clients");
    const main = page.getByRole("main");
    const next = main.getByRole("button", { name: "Next", exact: true });
    const previous = main.getByRole("button", {
      name: "Previous",
      exact: true,
    });
    const pageIndicator = main.locator('[aria-live="polite"]');

    await expect(
      main.getByRole("link", { name: "Office Laptop" }),
    ).toBeVisible();
    await expect(main.getByRole("heading", { name: "Clients" })).toBeVisible();
    await expect.poll(() => requestedPages.length).toBe(1);
    expect(requestedPages[0]).toBeNull();
    await expect(previous).toBeDisabled();
    await expect(next).toBeEnabled();
    await expect(pageIndicator).toHaveText("1");

    const page2Request = page.waitForRequest((req) => {
      const url = new URL(req.url());
      return (
        url.pathname === "/api/quality/clients" &&
        url.searchParams.get("page") === "2"
      );
    });
    await next.click();
    expect(new URL((await page2Request).url()).searchParams.get("page")).toBe(
      "2",
    );
    await expect(
      main.getByRole("link", { name: "Warehouse AP" }),
    ).toBeVisible();
    await expect(main.getByRole("link", { name: "Office Laptop" })).toHaveCount(
      0,
    );
    await expect(pageIndicator).toHaveText("2");
    await expect(previous).toBeEnabled();
    await expect(next).toBeDisabled();

    const page1Request = page.waitForRequest((req) => {
      const url = new URL(req.url());
      return (
        url.pathname === "/api/quality/clients" && !url.searchParams.has("page")
      );
    });
    await previous.click();
    expect(new URL((await page1Request).url()).searchParams.has("page")).toBe(
      false,
    );
    await expect(
      main.getByRole("link", { name: "Office Laptop" }),
    ).toBeVisible();
    await expect(main.getByRole("link", { name: "Warehouse AP" })).toHaveCount(
      0,
    );
    await expect(pageIndicator).toHaveText("1");
    await expect(previous).toBeDisabled();
    await expect(next).toBeEnabled();

    const secondPage2Request = page.waitForRequest((req) => {
      const url = new URL(req.url());
      return (
        url.pathname === "/api/quality/clients" &&
        url.searchParams.get("page") === "2"
      );
    });
    await next.click();
    await secondPage2Request;
    await expect(pageIndicator).toHaveText("2");

    const filteredRequest = page.waitForRequest((req) => {
      const url = new URL(req.url());
      return (
        url.pathname === "/api/quality/clients" && !url.searchParams.has("page")
      );
    });
    await page.getByRole("tab", { name: "1h", exact: true }).click();
    const filteredUrl = new URL((await filteredRequest).url());
    expect(filteredUrl.searchParams.has("page")).toBe(false);
    await expect(
      main.getByRole("link", { name: "Office Laptop" }),
    ).toBeVisible();
    await expect(main.getByRole("link", { name: "Warehouse AP" })).toHaveCount(
      0,
    );
    await expect(pageIndicator).toHaveText("1");
    await expect(previous).toBeDisabled();
    await expect(next).toBeEnabled();
    expect(unexpectedPages).toEqual([]);
    expect(requestedPages.at(-1)).toBeNull();

    await page.getByRole("button", { name: "Method", exact: true }).click();
    const dnsRequest = page.waitForRequest((req) => {
      const url = new URL(req.url());
      return (
        url.pathname === "/api/quality/clients" &&
        url.searchParams.get("method") === "passive_dns"
      );
    });
    await page.getByRole("option", { name: "DNS response (passive)" }).click();
    expect(new URL((await dnsRequest).url()).searchParams.has("page")).toBe(
      false,
    );
  });

  test("requests grouped application rows", async ({ page, request }) => {
    await enableProQuality(page, request);
    const applicationsRequest = page.waitForRequest(
      (req) => new URL(req.url()).pathname === "/api/quality/applications",
    );
    await page.goto("/network-quality?tab=applications");
    const url = new URL((await applicationsRequest).url());
    expect(url.searchParams.get("group_by")).toBe("id");
    await expect(
      page.getByRole("main").getByRole("heading", { name: "Applications" }),
    ).toBeVisible();
  });

  test("navigates events with next_cursor, returns, resets on filter change and disables next", async ({
    page,
    request,
  }) => {
    await enableProQuality(page, request);
    const now = Date.now();
    const page1 = eventRow({
      id: "event-page-1",
      kind: "latency",
      state: "elevated",
      startedAt: now - 45_000,
      endedAt: null,
      confidence: 0.87,
    });
    const page2 = eventRow({
      id: "event-page-2",
      kind: "packet_loss",
      state: "recovered",
      startedAt: now - 240_000,
      endedAt: now - 180_000,
      confidence: 0.94,
    });
    const requestedCursors: Array<string | null> = [];
    const unexpectedCursors: string[] = [];
    await page.route("**/api/quality/events*", async (route) => {
      const url = new URL(route.request().url());
      const cursor = url.searchParams.get("cursor");
      requestedCursors.push(cursor);
      if (cursor === null) {
        await route.fulfill({
          json: envelope({
            items: [page1],
            next_cursor: "1700000000:event-page-1",
            status: "ready",
          }),
        });
      } else if (cursor === "1700000000:event-page-1") {
        await route.fulfill({
          json: envelope({
            items: [page2],
            next_cursor: null,
            status: "ready",
          }),
        });
      } else {
        unexpectedCursors.push(cursor);
        await route.fulfill({
          status: 400,
          json: {
            schema_version: 1,
            error: {
              code: "invalid_quality_request",
              message: `unexpected events cursor ${cursor}`,
            },
          },
        });
      }
    });

    await page.goto("/network-quality?tab=events");
    const main = page.getByRole("main");
    const next = main.getByRole("button", { name: "Next", exact: true });
    const previous = main.getByRole("button", {
      name: "Previous",
      exact: true,
    });
    const pageIndicator = main.locator('[aria-live="polite"]');
    const firstEvent = main.getByRole("button", {
      name: /latency.*elevated/i,
    });
    const secondEvent = main.getByRole("button", {
      name: /packet_loss.*recovered/i,
    });

    await expect(firstEvent).toBeVisible();
    await expect(firstEvent).toContainText("Confidence 0.87");
    await expect.poll(() => requestedCursors.length).toBe(1);
    expect(requestedCursors[0]).toBeNull();
    await expect(previous).toBeDisabled();
    await expect(next).toBeEnabled();
    await expect(pageIndicator).toHaveText("1");

    const page2Request = page.waitForRequest((req) => {
      const url = new URL(req.url());
      return (
        url.pathname === "/api/quality/events" &&
        url.searchParams.get("cursor") === "1700000000:event-page-1"
      );
    });
    await next.click();
    expect(new URL((await page2Request).url()).searchParams.get("cursor")).toBe(
      "1700000000:event-page-1",
    );
    await expect(secondEvent).toBeVisible();
    await expect(secondEvent).toContainText("Confidence 0.94");
    await expect(firstEvent).toHaveCount(0);
    await expect(pageIndicator).toHaveText("2");
    await expect(previous).toBeEnabled();
    await expect(next).toBeDisabled();

    const backRequest = page.waitForRequest((req) => {
      const url = new URL(req.url());
      return (
        url.pathname === "/api/quality/events" &&
        !url.searchParams.has("cursor")
      );
    });
    await previous.click();
    expect(new URL((await backRequest).url()).searchParams.has("cursor")).toBe(
      false,
    );
    await expect(firstEvent).toBeVisible();
    await expect(secondEvent).toHaveCount(0);
    await expect(pageIndicator).toHaveText("1");
    await expect(previous).toBeDisabled();
    await expect(next).toBeEnabled();

    const secondPage2Request = page.waitForRequest((req) => {
      const url = new URL(req.url());
      return (
        url.pathname === "/api/quality/events" &&
        url.searchParams.get("cursor") === "1700000000:event-page-1"
      );
    });
    await next.click();
    await secondPage2Request;
    await expect(pageIndicator).toHaveText("2");
    await expect(next).toBeDisabled();

    const filteredRequest = page.waitForRequest((req) => {
      const url = new URL(req.url());
      return (
        url.pathname === "/api/quality/events" &&
        !url.searchParams.has("cursor")
      );
    });
    await page.getByRole("tab", { name: "1h", exact: true }).click();
    const filteredUrl = new URL((await filteredRequest).url());
    expect(filteredUrl.searchParams.has("cursor")).toBe(false);
    await expect(firstEvent).toBeVisible();
    await expect(secondEvent).toHaveCount(0);
    await expect(pageIndicator).toHaveText("1");
    await expect(previous).toBeDisabled();
    await expect(next).toBeEnabled();
    expect(unexpectedCursors).toEqual([]);
    expect(requestedCursors.at(-1)).toBeNull();
  });
});
