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
  // Default Leaflet top-left zoom buttons are replaced by custom bottom-right controls.
  await expect(page.locator(".leaflet-control-zoom")).toHaveCount(0);
  await expect(
    page.getByRole("toolbar", { name: "Map controls" }),
  ).toBeVisible();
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

test("crowded destinations aggregate into non-overlapping hubs with drill-down inspector", async ({
  page,
}) => {
  const now = Date.now();
  const crowdedDestinations = [
    // East Asia (multiple close points in CN/HK/JP)
    {
      remote_ip: "110.242.68.1",
      domain: "douyin.com",
      application: "douyin",
      application_name: "Douyin",
      country_code: "CN",
      country_name: "China",
      region: "Beijing",
      city: "Beijing",
      latitude: 39.9042,
      longitude: 116.4074,
      asn: 4808,
      organization: "China Unicom",
      upload_bytes: 280_000_000,
      download_bytes: 3_400_000_000,
      packets: 210_000,
      flow_count: 142,
      client_count: 3,
      last_seen: now - 5_000,
    },
    {
      remote_ip: "101.226.103.2",
      domain: "wssgw.haier.net",
      application: "haier",
      application_name: "Haier Smart",
      country_code: "CN",
      country_name: "China",
      region: "Shanghai",
      city: "Shanghai",
      latitude: 31.2304,
      longitude: 121.4737,
      asn: 45102,
      organization: "Alibaba Cloud",
      upload_bytes: 120_000_000,
      download_bytes: 2_100_000_000,
      packets: 94_000,
      flow_count: 85,
      client_count: 2,
      last_seen: now - 7_000,
    },
    {
      remote_ip: "119.29.29.29",
      domain: "video.qq.com",
      application: "tencent_video",
      application_name: "Tencent Video",
      country_code: "CN",
      country_name: "China",
      region: "Guangdong",
      city: "Shenzhen",
      latitude: 22.5431,
      longitude: 114.0579,
      asn: 45090,
      organization: "Tencent Cloud",
      upload_bytes: 90_000_000,
      download_bytes: 1_900_000_000,
      packets: 81_000,
      flow_count: 64,
      client_count: 2,
      last_seen: now - 9_000,
    },
    {
      remote_ip: "17.253.144.10",
      domain: "updates.cdn-apple.com",
      application: "apple_services",
      application_name: "Apple Services",
      country_code: "HK",
      country_name: "Hong Kong",
      region: "Hong Kong",
      city: "Hong Kong",
      latitude: 22.3193,
      longitude: 114.1694,
      asn: 714,
      organization: "Apple Inc.",
      upload_bytes: 40_000_000,
      download_bytes: 1_300_000_000,
      packets: 52_000,
      flow_count: 41,
      client_count: 4,
      last_seen: now - 11_000,
    },
    // Singapore cluster (same city, multiple IPs)
    {
      remote_ip: "103.21.244.1",
      domain: "cdn.pikpak.net",
      application: "pikpak",
      application_name: "PikPak",
      country_code: "SG",
      country_name: "Singapore",
      region: "Singapore",
      city: "Singapore",
      latitude: 1.3521,
      longitude: 103.8198,
      asn: 150436,
      organization: "Byteplus Pte. Ltd.",
      upload_bytes: 600_000_000,
      download_bytes: 6_800_000_000,
      packets: 420_000,
      flow_count: 180,
      client_count: 3,
      last_seen: now - 3_000,
    },
    {
      remote_ip: "103.21.244.2",
      domain: "api.byteplus.com",
      application: "byteplus",
      application_name: "Byteplus",
      country_code: "SG",
      country_name: "Singapore",
      region: "Singapore",
      city: "Singapore",
      latitude: 1.3521,
      longitude: 103.8198,
      asn: 150436,
      organization: "Byteplus Pte. Ltd.",
      upload_bytes: 400_000_000,
      download_bytes: 3_500_000_000,
      packets: 210_000,
      flow_count: 95,
      client_count: 2,
      last_seen: now - 4_000,
    },
    // Europe cluster
    {
      remote_ip: "51.15.22.10",
      domain: "t.me",
      application: "telegram",
      application_name: "Telegram",
      country_code: "FR",
      country_name: "France",
      region: "Ile-de-France",
      city: "Paris",
      latitude: 48.8566,
      longitude: 2.3522,
      asn: 16276,
      organization: "OVH SAS",
      upload_bytes: 500_000_000,
      download_bytes: 4_800_000_000,
      packets: 310_000,
      flow_count: 120,
      client_count: 2,
      last_seen: now - 6_000,
    },
    {
      remote_ip: "51.15.22.11",
      domain: "media.ovh.net",
      application: "ovh",
      application_name: "OVH Cloud",
      country_code: "FR",
      country_name: "France",
      region: "Ile-de-France",
      city: "Paris",
      latitude: 48.8566,
      longitude: 2.3522,
      asn: 16276,
      organization: "OVH SAS",
      upload_bytes: 180_000_000,
      download_bytes: 1_900_000_000,
      packets: 95_000,
      flow_count: 42,
      client_count: 1,
      last_seen: now - 8_000,
    },
    // US West cluster
    {
      remote_ip: "142.250.72.238",
      domain: "play.googleapis.com",
      application: "google_play",
      application_name: "Google Play",
      country_code: "US",
      country_name: "United States",
      region: "California",
      city: "Mountain View",
      latitude: 37.386,
      longitude: -122.0838,
      asn: 15169,
      organization: "Google LLC",
      upload_bytes: 210_000_000,
      download_bytes: 3_100_000_000,
      packets: 185_000,
      flow_count: 88,
      client_count: 3,
      last_seen: now - 5_000,
    },
    {
      remote_ip: "17.253.144.20",
      domain: "icloud.com",
      application: "apple_services",
      application_name: "Apple Services",
      country_code: "US",
      country_name: "United States",
      region: "California",
      city: "Cupertino",
      latitude: 37.323,
      longitude: -122.0322,
      asn: 714,
      organization: "Apple Inc.",
      upload_bytes: 340_000_000,
      download_bytes: 2_200_000_000,
      packets: 140_000,
      flow_count: 66,
      client_count: 4,
      last_seen: now - 12_000,
    },
  ];

  await page.route("**/api/destinations?**", (route) =>
    route.fulfill({
      json: {
        schema_version: 1,
        data: crowdedDestinations,
        pagination: {
          limit: 200,
          offset: 0,
          total: crowdedDestinations.length,
        },
      },
    }),
  );

  await page.goto("/destinations?view=map");

  const hubs = page.locator("svg g[data-hub-id]");
  await expect(hubs.first()).toBeVisible();
  const hubCount = await hubs.count();
  // 10 crowded endpoints must aggregate into fewer regional hubs (not 10 piled markers).
  expect(hubCount).toBeGreaterThanOrEqual(3);
  expect(hubCount).toBeLessThan(crowdedDestinations.length);

  // Verify placed pill labels never overlap each other.
  const labelBoxes = await page
    .locator("svg g[data-label-hub] rect")
    .evaluateAll((rects) =>
      rects.map((el) => {
        const b = el.getBoundingClientRect();
        return { left: b.left, top: b.top, right: b.right, bottom: b.bottom };
      }),
    );
  expect(labelBoxes.length).toBeGreaterThan(0);
  for (let i = 0; i < labelBoxes.length; i++) {
    for (let j = i + 1; j < labelBoxes.length; j++) {
      const a = labelBoxes[i];
      const b = labelBoxes[j];
      const overlaps = !(
        a.right <= b.left ||
        b.right <= a.left ||
        a.bottom <= b.top ||
        b.bottom <= a.top
      );
      expect(overlaps, `label ${i} overlaps label ${j}`).toBe(false);
    }
  }

  // Click the Singapore cluster hub and inspect its endpoints inside the floating Hub Inspector.
  await page
    .locator('svg g[data-hub-id="hub:103.21.244.1"] circle[role="button"]')
    .click();
  const inspector = page.getByTestId("map-hub-inspector");
  await expect(inspector).toBeVisible();
  await expect(inspector.getByText("PikPak", { exact: true })).toBeVisible();
  await expect(inspector.getByText("Byteplus", { exact: true })).toBeVisible();

  // Clicking an endpoint in the inspector opens the destination detail side panel.
  await inspector.getByRole("button", { name: /PikPak/ }).click();
  await expect(
    page.getByRole("heading", { name: "cdn.pikpak.net" }),
  ).toBeVisible();
  await expect(
    page.getByRole("link", { name: "View related flows" }),
  ).toBeVisible();
});

test("clicking a country in Top Countries filters the map and can be cleared", async ({
  page,
}) => {
  const now = Date.now();
  await page.route("**/api/geo?**", (route) =>
    route.fulfill({
      json: {
        schema_version: 1,
        data: {
          enabled: true,
          top_countries: [
            {
              country_code: "SG",
              country_name: "Singapore",
              bytes: 10_900_000_000,
            },
            {
              country_code: "US",
              country_name: "United States",
              bytes: 5_600_000_000,
            },
          ],
          top_asns: [
            {
              asn: 150436,
              organization: "Byteplus Pte. Ltd.",
              bytes: 6_400_000_000,
            },
          ],
          country_distribution: [
            {
              country_code: "SG",
              country_name: "Singapore",
              bytes: 10_900_000_000,
            },
            {
              country_code: "US",
              country_name: "United States",
              bytes: 5_600_000_000,
            },
          ],
        },
      },
    }),
  );
  await page.route("**/api/destinations?**", (route) =>
    route.fulfill({
      json: {
        schema_version: 1,
        data: [
          {
            remote_ip: "103.21.244.1",
            domain: "cdn.pikpak.net",
            application: "pikpak",
            application_name: "PikPak",
            country_code: "SG",
            country_name: "Singapore",
            region: "Singapore",
            city: "Singapore",
            latitude: 1.3521,
            longitude: 103.8198,
            asn: 150436,
            organization: "Byteplus Pte. Ltd.",
            upload_bytes: 500_000_000,
            download_bytes: 10_400_000_000,
            packets: 420_000,
            flow_count: 180,
            client_count: 3,
            last_seen: now - 3_000,
          },
          {
            remote_ip: "142.250.72.238",
            domain: "play.googleapis.com",
            application: "google_play",
            application_name: "Google Play",
            country_code: "US",
            country_name: "United States",
            region: "California",
            city: "Mountain View",
            latitude: 37.386,
            longitude: -122.0838,
            asn: 15169,
            organization: "Google LLC",
            upload_bytes: 210_000_000,
            download_bytes: 5_390_000_000,
            packets: 185_000,
            flow_count: 88,
            client_count: 3,
            last_seen: now - 5_000,
          },
        ],
        pagination: { limit: 200, offset: 0, total: 2 },
      },
    }),
  );

  await page.goto("/destinations?view=map");
  await expect(page.locator("svg g[data-hub-id]")).toHaveCount(2);

  await page.getByText("Singapore", { exact: true }).first().click();
  await expect(page.locator("svg g[data-hub-id]")).toHaveCount(1);
  await expect(
    page.getByRole("button", { name: "Clear country filter" }),
  ).toBeVisible();

  await page.getByRole("button", { name: "Clear country filter" }).click();
  await expect(page.locator("svg g[data-hub-id]")).toHaveCount(2);
});
