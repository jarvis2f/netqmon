import { expect, test, type Request } from "@playwright/test";
import { login, setCollectorScenario } from "./support/session";

function requestPath(request: Request) {
  return new URL(request.url()).pathname;
}

const clientPage = "/clients/101";
const detailPath = "/api/clients/101";
const trafficPath = "/api/clients/101/traffic";
const associationsPath = "/api/clients/101/associations/v2";
const flowsPath = "/api/clients/101/flows/v2";

test.beforeEach(async ({ page, request }) => {
  await setCollectorScenario(request, "live");
  await login(page);
});

test("loads only detail and traffic before a tab is opened", async ({
  page,
}) => {
  const requested: string[] = [];
  page.on("request", (request) => {
    const path = requestPath(request);
    if (path === detailPath || path.startsWith(`${detailPath}/`)) {
      requested.push(path);
    }
  });

  const detailLoaded = page.waitForResponse(
    (response) => requestPath(response.request()) === detailPath,
  );
  const trafficLoaded = page.waitForResponse(
    (response) => requestPath(response.request()) === trafficPath,
  );

  await page.goto(clientPage);
  await Promise.all([detailLoaded, trafficLoaded]);
  await expect(page.getByText("Known addresses")).toBeVisible();

  expect(requested.filter((path) => path.includes("associations"))).toEqual([]);
  expect(requested.filter((path) => path.includes("flows"))).toEqual([]);
  expect(new Set(requested)).toEqual(new Set([detailPath, trafficPath]));
});

test("loads associations once and shares them across relation tabs", async ({
  page,
}) => {
  const associationRequests: string[] = [];
  const flowRequests: string[] = [];
  page.on("request", (request) => {
    const path = requestPath(request);
    if (path === associationsPath) associationRequests.push(request.url());
    if (path === flowsPath) flowRequests.push(request.url());
  });

  await page.goto(clientPage);
  await expect(page.getByText("Known addresses")).toBeVisible();
  expect(associationRequests).toHaveLength(0);

  const associationsLoaded = page.waitForResponse(
    (response) => requestPath(response.request()) === associationsPath,
  );
  await page.getByRole("tab", { name: "Applications" }).click();
  await associationsLoaded;
  await expect(page.getByRole("row", { name: /youtube/i })).toBeVisible();
  await expect(
    page.getByTestId("client-unattributed-applications"),
  ).toBeVisible();
  expect(associationRequests).toHaveLength(1);

  await page.getByRole("tab", { name: "Domains" }).click();
  await expect(
    page.getByRole("row", { name: /video\.youtube\.com/ }),
  ).toBeVisible();
  await page.getByRole("tab", { name: "Destinations" }).click();
  await expect(page.getByRole("row", { name: /chatgpt\.com/ })).toBeVisible();
  await page.getByRole("tab", { name: "Ports" }).click();
  await expect(page.getByRole("row", { name: /443/ })).toBeVisible();
  await page.getByRole("tab", { name: "Applications" }).click();
  await expect(page.getByRole("row", { name: /youtube/i })).toBeVisible();

  expect(associationRequests).toHaveLength(1);
  expect(flowRequests).toHaveLength(0);
});

test("refetches the active relation tab when the scope changes", async ({
  page,
}) => {
  const associationUrls: string[] = [];
  page.on("request", (request) => {
    if (requestPath(request) === associationsPath) {
      associationUrls.push(request.url());
    }
  });

  await page.goto(clientPage);
  await expect(page.getByText("Known addresses")).toBeVisible();
  await page.getByRole("tab", { name: "Applications" }).click();
  await expect(page.getByRole("row", { name: /youtube/i })).toBeVisible();
  expect(associationUrls).toHaveLength(1);
  expect(new URL(associationUrls[0]).searchParams.get("scope")).toBe(
    "internet",
  );

  const scopedAssociations = page.waitForResponse((response) => {
    const url = new URL(response.url());
    return (
      requestPath(response.request()) === associationsPath &&
      url.searchParams.get("scope") === "internal"
    );
  });
  await page.getByRole("button", { name: "Internet" }).click();
  await page.getByRole("option", { name: "Internal" }).click();
  await scopedAssociations;
  await expect(page.getByRole("row", { name: /youtube/i })).toBeVisible();

  expect(associationUrls).toHaveLength(2);
  expect(new URL(associationUrls[1]).searchParams.get("scope")).toBe(
    "internal",
  );
});

test("loads flows only when the flows tab is opened", async ({ page }) => {
  const flowRequests: string[] = [];
  page.on("request", (request) => {
    if (requestPath(request) === flowsPath) {
      flowRequests.push(request.url());
    }
  });

  await page.goto(clientPage);
  await expect(page.getByText("Known addresses")).toBeVisible();
  expect(flowRequests).toHaveLength(0);

  const flowsLoaded = page.waitForResponse(
    (response) => requestPath(response.request()) === flowsPath,
  );
  await page.getByRole("tab", { name: "Flows" }).click();
  await flowsLoaded;
  await expect(
    page.getByRole("row", { name: /video\.youtube\.com/ }),
  ).toBeVisible();
  expect(flowRequests).toHaveLength(1);

  await page.getByRole("tab", { name: "Applications" }).click();
  await page.getByRole("tab", { name: "Flows" }).click();
  await expect(
    page.getByRole("row", { name: /video\.youtube\.com/ }),
  ).toBeVisible();
  expect(flowRequests).toHaveLength(1);
});

test("warns when association results are truncated", async ({ page }) => {
  await page.route("**/api/clients/101/associations/v2*", async (route) => {
    const url = new URL(route.request().url());
    url.searchParams.set("truncated", "1");
    await route.continue({ url: url.toString() });
  });

  await page.goto(`${clientPage}?tab=applications`);

  const notice = page.getByTestId("client-detail-truncated");
  await expect(notice).toBeVisible();
  await expect(notice.getByText("Results may be incomplete")).toBeVisible();
  await expect(notice).toHaveCount(1);
  await expect(page.getByRole("row", { name: /youtube/i })).toBeVisible();
});
