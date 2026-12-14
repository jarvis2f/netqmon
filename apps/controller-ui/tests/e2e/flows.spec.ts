import { expect, test } from "@playwright/test";
import { login, setCollectorScenario } from "./support/session";

test.beforeEach(async ({ page, request }) => {
  await setCollectorScenario(request, "live");
  await login(page);
});

test("combines flow filters in the URL and keeps list context when a flow opens", async ({
  page,
}) => {
  let diagnosticsRequests = 0;
  page.on("request", (request) => {
    if (new URL(request.url()).pathname === "/api/settings/diagnostics")
      diagnosticsRequests += 1;
  });
  await page.route("**/api/settings/diagnostics", (route) => route.abort());
  let flowRequests = 0;
  page.on("request", (request) => {
    if (new URL(request.url()).pathname === "/api/flows") flowRequests += 1;
  });
  await page.getByRole("link", { name: "Flows" }).click();
  await expect(page.getByRole("heading", { name: "Flows" })).toBeVisible();

  await page
    .getByPlaceholder("Search IP, domain, client, or application")
    .fill("youtube");
  await expect(page).toHaveURL(/search=youtube/);

  await page.getByRole("button", { name: "Filter records" }).click();
  await page.getByRole("button", { name: "TCP" }).click();
  await expect(page).toHaveURL(/protocol=tcp/);
  await expect(page.getByText("Protocol:")).toBeVisible();
  await expect(page.getByText("TCP").first()).toBeVisible();
  const flowRow = page.getByRole("row", { name: /video\.youtube\.com/ });
  await expect(flowRow).toBeVisible();

  const requestsBeforeOpen = flowRequests;
  await flowRow.getByRole("cell", { name: /Office Laptop/ }).click();
  await expect(page).toHaveURL(/flow=flow-youtube-1/);
  await expect(
    page.getByRole("heading", { name: "video.youtube.com" }),
  ).toBeVisible();
  await expect(
    page.getByText("matched domain suffix youtube.com"),
  ).toBeVisible();
  await expect(
    page.getByText("dns:video.youtube.com", { exact: true }),
  ).toBeVisible();
  expect(flowRequests).toBe(requestsBeforeOpen);
  expect(diagnosticsRequests).toBe(0);
  await expect(page.getByText("One-arm router", { exact: true })).toBeVisible();

  await page.keyboard.press("Escape");
  await expect(page).toHaveURL(/search=youtube/);
  await expect(page).toHaveURL(/protocol=tcp/);
});

test("filters unknown traffic_role and falls back to organization or omits secondary label", async ({
  page,
}) => {
  const now = Date.now();
  const baseFlow = {
    client_id: 101,
    client_name: "Office Laptop",
    client_mac: "AA:BB:CC:DD:EE:01",
    client_identity: null,
    client_ip: "192.168.2.80",
    client_port: 50000,
    remote_ip: "140.82.114.4",
    remote_port: 443,
    protocol: 6,
    direction: 1,
    icon: null,
    protocol_id: "tls",
    organization_confidence: 0.9,
    application_confidence: 0.9,
    protocol_confidence: 0.9,
    confidence: 0.9,
    reason: "matched domain",
    evidence: "[]",
    upload_bytes: 1000,
    download_bytes: 2000,
    packets: 10,
    started_at: now - 10_000,
    last_seen: now - 1_000,
    ended_at: null,
    scope: "internet",
    path_type: "forwarded",
    nat: "snat",
    source_segment: "lan",
    destination_segment: "wan",
  };

  await page.route("**/api/flows?*", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        data: [
          {
            ...baseFlow,
            id: "flow-org-name",
            domain: "github.com",
            application: "github",
            application_name: "GitHub",
            category: "development",
            traffic_role: "unknown",
            organization: "github",
            organization_name: "GitHub Inc.",
          },
          {
            ...baseFlow,
            id: "flow-org-id",
            domain: "aliyun.com",
            application: "alibaba_cloud",
            application_name: "Alibaba Cloud",
            category: "cloud",
            traffic_role: "unknown",
            organization: "alibaba",
            organization_name: null,
          },
          {
            ...baseFlow,
            id: "flow-no-secondary",
            domain: "example.net",
            application: "example_app",
            application_name: "Example App",
            category: "web",
            traffic_role: "unknown",
            organization: "unknown",
            organization_name: null,
          },
          {
            ...baseFlow,
            id: "flow-role-kept",
            domain: "video.example.com",
            application: "youtube",
            application_name: "YouTube",
            category: "streaming",
            traffic_role: "video",
            organization: "google",
            organization_name: "Google",
          },
          {
            ...baseFlow,
            id: "flow-all-unknown",
            domain: null,
            application: "unknown",
            application_name: null,
            category: "unknown",
            traffic_role: "unknown",
            organization: "unknown",
            organization_name: null,
            protocol_id: "unknown",
          },
        ],
        pagination: { next_cursor: null },
      }),
    }),
  );

  await page.goto("/flows");

  const githubRow = page.getByRole("row", { name: /github\.com/ });
  await expect(githubRow.getByText("development · GitHub Inc.")).toBeVisible();

  const alibabaRow = page.getByRole("row", { name: /aliyun\.com/ });
  await expect(alibabaRow.getByText("cloud · alibaba")).toBeVisible();

  const exampleRow = page.getByRole("row", { name: /example\.net/ });
  const exampleCell = exampleRow.getByRole("cell").nth(2);
  await expect(exampleCell.getByText("web", { exact: true })).toBeVisible();
  await expect(exampleCell).not.toContainText("·");

  const youtubeRow = page.getByRole("row", { name: /video\.example\.com/ });
  await expect(youtubeRow.getByText("streaming · video")).toBeVisible();

  const unknownRow = page.getByRole("row", { name: /140\.82\.114\.4/ }).last();
  const unknownCell = unknownRow.getByRole("cell").nth(2);
  await expect(unknownCell).not.toContainText("·");
  await expect(unknownCell.getByText("unknown", { exact: true })).toHaveCount(
    0,
  );

  await exampleRow.getByRole("cell", { name: /Office Laptop/ }).click();
  await expect(
    page.getByRole("heading", { name: "example.net" }),
  ).toBeVisible();
  await expect(page.getByText("unknown", { exact: true })).toHaveCount(0);
});
