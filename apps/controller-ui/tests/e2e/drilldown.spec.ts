import { expect, test } from "@playwright/test";
import { login, setCollectorScenario } from "./support/session";

test.beforeEach(async ({ page, request }) => {
  await setCollectorScenario(request, "live");
  await login(page);
});

test("opens a client side panel and drills into full client details", async ({
  page,
}) => {
  await page.getByRole("link", { name: "Clients" }).click();
  await expect(page.getByRole("heading", { name: "Clients" })).toBeVisible();

  await page.getByRole("row", { name: /Office Laptop/ }).click();
  await expect(
    page.getByRole("heading", { name: "Office Laptop" }),
  ).toBeVisible();
  await page.getByRole("link", { name: "Open client details" }).click();

  await expect(page).toHaveURL(/\/clients\/101$/);
  await expect(page.getByText("Known addresses")).toBeVisible();
  await expect(
    page.getByText("Private/random MAC", { exact: true }),
  ).toBeVisible();
  await expect(page.getByText("90%", { exact: true }).first()).toBeVisible();
  await expect(page.getByText("IPv4 · 192.168.2.42")).toBeVisible();

  await page.getByRole("tab", { name: "Applications" }).click();
  await expect(page).toHaveURL(/\/clients\/101\?tab=applications$/);
  await expect(page.getByRole("row", { name: /youtube/i })).toBeVisible();
});

test("uses last traffic for client online status and recovers with new traffic", async ({
  page,
  request,
}) => {
  await setCollectorScenario(request, "offline");
  await page.getByRole("link", { name: "Clients" }).click();

  const row = page.getByRole("row", { name: /Office Laptop/ });
  await expect(row.getByRole("status")).toContainText("Offline");

  await setCollectorScenario(request, "live");
  await expect(
    page.getByRole("row", { name: /Office Laptop/ }).getByRole("status"),
  ).toContainText("Online");
});

test("opens an application side panel and drills into full application details", async ({
  page,
}) => {
  await page.getByRole("link", { name: "Applications" }).click();
  await expect(
    page.getByRole("heading", { name: "Applications" }),
  ).toBeVisible();

  await page.getByRole("row", { name: /youtube/i }).click();
  await expect(page.getByRole("heading", { name: "youtube" })).toBeVisible();
  await page.getByRole("link", { name: "Open full details" }).click();

  await expect(page).toHaveURL(
    (url) =>
      url.pathname === "/applications/youtube" &&
      url.searchParams.get("category") === "streaming" &&
      url.searchParams.get("range") === "24h",
  );
  await expect(
    page.getByRole("heading", { name: "Classification" }),
  ).toBeVisible();
  await expect(
    page.getByText("matched domain suffix youtube.com"),
  ).toBeVisible();

  await page.getByRole("tab", { name: "Flows" }).click();
  await expect(page).toHaveURL(
    (url) =>
      url.pathname === "/applications/youtube" &&
      url.searchParams.get("tab") === "flows" &&
      url.searchParams.get("category") === "streaming" &&
      url.searchParams.get("range") === "24h",
  );
  await expect(
    page.getByRole("row", { name: /video.youtube.com/ }),
  ).toBeVisible();
});

const trafficHeaders = ["Download", "Upload", "Flows", "Last Seen"];
const detailTables = [
  {
    name: "application",
    path: "/applications/youtube",
    query: "&range=24h&category=streaming",
    request: "**/api/applications/youtube?**",
    headers: {
      clients: ["Clients", "Vendor", ...trafficHeaders],
      domains: ["Domain", ...trafficHeaders],
      destinations: ["Destination", ...trafficHeaders],
      flows: [
        "Time",
        "Client",
        "Destination",
        "Transport",
        "Download",
        "Upload",
      ],
    },
  },
  {
    name: "client",
    path: "/clients/101",
    query: "",
    request: "**/api/clients/101",
    headers: {
      applications: ["Name", ...trafficHeaders],
      domains: ["Domain", ...trafficHeaders],
      destinations: ["Destination", "ASN / ISP", ...trafficHeaders],
      flows: [
        "Time",
        "Classification",
        "Destination",
        "Transport",
        "Download",
        "Upload",
      ],
    },
  },
];

for (const detail of detailTables) {
  for (const [tab, headers] of Object.entries(detail.headers)) {
    test(`keeps ${detail.name} ${tab} headers while loading`, async ({
      page,
    }) => {
      if (tab === "destinations") {
        await page.setViewportSize({ width: 390, height: 700 });
      }

      let release!: () => void;
      const pending = new Promise<void>((resolve) => {
        release = resolve;
      });
      await page.route(detail.request, async (route) => {
        await pending;
        await route.continue();
      });

      const table = page.getByRole("table");
      const columnHeaders = table.getByRole("columnheader");
      const skeletons = table.locator(".animate-pulse");
      try {
        await page.goto(`${detail.path}?tab=${tab}${detail.query}`);
        await expect(skeletons.first()).toBeVisible();
        await expect(columnHeaders).toHaveText(headers);
      } finally {
        release();
      }
      await expect(skeletons).toHaveCount(0);
      await expect(columnHeaders).toHaveText(headers);
    });
  }
}

test("keeps duplicate unknown applications scoped to their traffic category", async ({
  page,
}) => {
  await page.getByRole("link", { name: "Applications" }).click();
  await page.getByRole("row", { name: /unknown.*communication/i }).click();
  await expect(page).toHaveURL(
    /\/applications\?id=unknown&category=communication$/,
  );
  await expect(page.getByText("Traffic class: communication")).toBeVisible();

  await page.getByRole("link", { name: "Open full details" }).click();
  await expect(page).toHaveURL(
    (url) =>
      url.pathname === "/applications/unknown" &&
      url.searchParams.get("category") === "communication" &&
      url.searchParams.get("range") === "24h",
  );
  await expect(page.getByText(/communication/).first()).toBeVisible();
});
