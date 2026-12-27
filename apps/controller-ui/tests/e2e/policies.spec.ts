import { expect, test, type Page } from "@playwright/test";
import type { PolicyRecord } from "../../lib/network-types";
import { login, setCollectorScenario } from "./support/session";

const gatewayId = "openwrt-dev";
const PLAYWRIGHT_ORIGIN = `http://127.0.0.1:${process.env.PLAYWRIGHT_PORT ?? "3100"}`;

async function openPolicies(page: Page) {
  await login(page);
  await page.getByRole("link", { name: "Traffic Policies" }).click();
  await expect(page).toHaveURL(/\/policies$/);
  await expect(
    page.getByRole("heading", { name: "Traffic Policies" }),
  ).toBeVisible();
}

async function createPolicy(page: Page, name: string) {
  await page.getByRole("button", { name: "New policy" }).first().click();
  const editor = page.getByRole("dialog");
  await editor.getByLabel("Policy name").fill(name);
  await editor
    .getByRole("group", { name: "Clients" })
    .getByLabel(/Office Laptop/)
    .check();
  await editor.getByRole("button", { name: "Validate", exact: true }).click();
  await expect(editor.getByText("Policy is valid")).toBeVisible();
  await editor.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.getByText(name, { exact: true })).toBeVisible();
}

test.describe("traffic policies", () => {
  test.beforeEach(async ({ request }) => {
    await setCollectorScenario(request, "live");
  });

  test("keeps policy inventory headers while loading", async ({ page }) => {
    await openPolicies(page);
    await createPolicy(page, "Loading policy");
    await page.setViewportSize({ width: 390, height: 700 });

    let release!: () => void;
    const pending = new Promise<void>((resolve) => {
      release = resolve;
    });
    let markPoliciesRequested!: () => void;
    const policiesRequested = new Promise<void>((resolve) => {
      markPoliciesRequested = resolve;
    });
    await page.route("**/api/policies?**", async (route) => {
      markPoliciesRequested();
      await pending;
      await route.continue();
    });

    const table = page.getByRole("table");
    const headers = table.getByRole("columnheader");
    const labels = [
      "Policy",
      "Matches",
      "Action",
      "Schedule",
      "Deployment",
      "Priority",
      "Updated",
      "Actions",
    ];
    try {
      await page.goto("/policies");
      await policiesRequested;
      await expect(table).toHaveAttribute("aria-busy", "true");
      await expect(table.locator(".animate-pulse").first()).toBeVisible();
      await expect(headers).toHaveText(labels);
    } finally {
      release();
    }
    await expect(
      table.getByRole("row", { name: /Loading policy/ }),
    ).toBeVisible();
    await expect(table).not.toHaveAttribute("aria-busy", "true");
    await expect(headers).toHaveText(labels);
  });

  test("recovers from gateway load errors into empty and populated states on retry", async ({
    page,
  }) => {
    await openPolicies(page);
    await createPolicy(page, "Retry recovery policy");

    let gatewayAttempt = 0;
    await page.route(
      "**/api/policies/options?kind=gateways*",
      async (route) => {
        gatewayAttempt += 1;
        if (gatewayAttempt === 1 || gatewayAttempt === 3) {
          await route.fulfill({
            status: 503,
            contentType: "application/json",
            body: JSON.stringify({
              error: { message: "Gateway list unavailable" },
            }),
          });
          return;
        }
        if (gatewayAttempt === 2) {
          await route.fulfill({
            status: 200,
            contentType: "application/json",
            body: JSON.stringify({ data: { items: [] } }),
          });
          return;
        }
        await route.continue();
      },
    );

    await page.goto("/policies");
    await expect(page.getByText("Gateway list unavailable")).toBeVisible();
    await page.getByRole("button", { name: "Retry" }).click();
    await expect(page.getByText("Gateway list unavailable")).toHaveCount(0);
    await expect(page.getByText("No registered gateway")).toBeVisible();

    await page.reload();
    await expect(page.getByText("Gateway list unavailable")).toBeVisible();
    await page.getByRole("button", { name: "Retry" }).click();
    await expect(page.getByText("Gateway list unavailable")).toHaveCount(0);
    await expect(
      page.getByRole("row", { name: /Retry recovery policy/ }),
    ).toBeVisible();
  });

  test("requires component confirmation for toggles, deletion and republishing", async ({
    page,
  }) => {
    page.on("dialog", () => {
      throw new Error("Unexpected browser-native dialog");
    });
    await openPolicies(page);
    await createPolicy(page, "Confirmation policy");
    const row = page.getByRole("row", { name: /Confirmation policy/ });
    let mutations = 0;
    page.on("request", (request) => {
      if (
        ["POST", "PATCH", "PUT", "DELETE"].includes(request.method()) &&
        new URL(request.url()).pathname.startsWith("/api/policies")
      )
        mutations++;
    });
    await row.getByRole("button", { name: "Enable", exact: true }).click();
    await page
      .getByRole("dialog", { name: "Enable policy?" })
      .getByRole("button", { name: "Cancel" })
      .click();
    expect(mutations).toBe(0);
    await row.getByRole("button", { name: "Enable", exact: true }).click();
    await page
      .getByRole("dialog", { name: "Enable policy?" })
      .getByRole("button", { name: "Enable", exact: true })
      .click();
    await expect(
      row.getByRole("button", { name: "Disable", exact: true }),
    ).toBeVisible();
    expect(mutations).toBe(1);
    await row.getByRole("button", { name: "Disable", exact: true }).click();
    await page
      .getByRole("dialog", { name: "Disable policy?" })
      .getByRole("button", { name: "Cancel" })
      .click();
    expect(mutations).toBe(1);
    await row.getByRole("button", { name: "Delete", exact: true }).click();
    await page
      .getByRole("dialog", { name: "Delete policy?" })
      .getByRole("button", { name: "Cancel" })
      .click();
    expect(mutations).toBe(1);

    const republish = page.getByRole("button", {
      name: "Republish after restore",
    });
    await republish.click();
    await page
      .getByRole("dialog", { name: "Republish policies?" })
      .getByRole("button", { name: "Cancel" })
      .click();
    expect(mutations).toBe(1);
    await republish.click();
    await page
      .getByRole("dialog", { name: "Republish policies?" })
      .getByRole("button", { name: "Republish", exact: true })
      .click();
    await expect(
      page.getByText("A new desired revision was created and queued for push."),
    ).toBeVisible();
    expect(mutations).toBe(2);
  });

  test("keeps editor focus across background deployment refreshes", async ({
    page,
  }) => {
    await openPolicies(page);
    const trigger = page.getByRole("button", { name: "New policy" }).first();
    await trigger.click();
    const editor = page.getByRole("dialog");
    const name = editor.getByLabel("Policy name");
    await name.fill("Persistent draft");

    const waitForRefresh = async () => {
      await Promise.all([
        page.waitForResponse("**/api/policies/deployment?*"),
        page.waitForTimeout(5_500),
      ]);
    };

    await waitForRefresh();
    await expect(name).toBeFocused();
    await page.keyboard.type(" after refresh");
    await expect(name).toHaveValue("Persistent draft after refresh");

    await editor.getByRole("tab", { name: "Advanced YAML" }).click();
    const yaml = editor.getByLabel("Advanced policy YAML editor");
    await yaml.click();
    await waitForRefresh();
    await expect(yaml).toBeFocused();
    await expect(yaml).toHaveValue(/Persistent draft after refresh/);

    await page.keyboard.press("Escape");
    await page
      .getByRole("dialog", { name: "Discard unsaved changes?" })
      .getByRole("button", { name: "Discard changes" })
      .click();
    await expect(editor).toHaveCount(0);
    await expect(trigger).toBeFocused();
  });

  test("keeps preview input focus while typing", async ({ page }) => {
    await openPolicies(page);
    await page.getByRole("button", { name: "Preview decision" }).click();
    const preview = page.getByRole("dialog");
    for (const [label, value] of [
      ["Client MAC", "AA:BB:CC:DD:EE:01"],
      ["Application ID", "youtube"],
      ["Category ID", "streaming"],
    ]) {
      const input = preview.getByLabel(label, { exact: true });
      await input.clear();
      await input.pressSequentially(value, { delay: 20 });
      await expect(input).toHaveValue(value);
      await expect(input).toBeFocused();
    }
  });

  test("keeps unsafe YAML in advanced mode and localizes the standalone page", async ({
    page,
  }) => {
    await openPolicies(page);
    await page.getByRole("button", { name: "New policy" }).first().click();
    const editor = page.getByRole("dialog");
    await editor.getByRole("tab", { name: "Advanced YAML" }).click();
    const yaml = editor.getByLabel("Advanced policy YAML editor");
    await yaml.fill("name: &anchor value");
    await expect(editor.getByRole("alert")).toContainText(
      "anchors are not supported",
    );
    await editor.getByRole("tab", { name: "Visual configuration" }).click();
    await expect(
      editor.getByRole("tab", { name: "Advanced YAML" }),
    ).toHaveAttribute("aria-selected", "true");
    await editor.getByRole("button", { name: "Cancel" }).click();
    await page
      .getByRole("dialog", { name: "Discard unsaved changes?" })
      .getByRole("button", { name: "Discard changes" })
      .click();

    await page.getByRole("button", { name: "Switch language" }).first().click();
    await page.getByRole("option", { name: "简体中文" }).click();
    await expect(page.locator("html")).toHaveAttribute("lang", "zh-CN");
    await expect(page.getByRole("heading", { name: "流量策略" })).toBeVisible();
    await expect(
      page.getByRole("button", { name: "新建策略" }).first(),
    ).toBeVisible();
  });

  test("round-trips YAML through visual configuration without losing fields", async ({
    page,
  }) => {
    await openPolicies(page);
    await page.getByRole("button", { name: "New policy" }).first().click();
    const editor = page.getByRole("dialog");
    await editor.getByRole("tab", { name: "Advanced YAML" }).click();

    const yaml = editor.getByLabel("Advanced policy YAML editor");
    await yaml.fill(
      [
        "schema_version: 1",
        `gateway_id: ${gatewayId}`,
        "name: YAML round-trip policy",
        "description: Values survive both editor modes",
        "enabled: false",
        "priority: 275",
        "selectors:",
        '  clients: ["AA:BB:CC:DD:EE:01"]',
        "  applications: []",
        "  categories: []",
        "  min_application_confidence: 0.9",
        "network:",
        "  scope: agent",
        "  direction: both",
        "action:",
        "  type: limit",
        "  download_bps: 7500000",
        "  upload_bps: 1500000",
        "schedule: null",
      ].join("\n"),
    );
    await editor.getByRole("tab", { name: "Visual configuration" }).click();

    await expect(editor.getByLabel("Policy name")).toHaveValue(
      "YAML round-trip policy",
    );
    await expect(editor.getByLabel("Description")).toHaveValue(
      "Values survive both editor modes",
    );
    await expect(editor.getByLabel("Priority")).toHaveValue("275");
    await expect(
      editor.getByLabel("Minimum application confidence"),
    ).toHaveCount(0);
    await expect(editor.getByLabel("Action")).toHaveText("Limit");
    await expect(editor.getByLabel("Download ceiling")).toHaveValue("7.5");
    await expect(editor.getByLabel("Upload ceiling")).toHaveValue("1.5");
    await expect(
      editor.getByText("Client total · Both directions").first(),
    ).toBeVisible();

    await editor.getByRole("tab", { name: "Advanced YAML" }).click();
    await expect(yaml).toHaveValue(/priority: 275/);
    await expect(yaml).toHaveValue(/download_bps: 7500000/);
    await expect(yaml).toHaveValue(/upload_bps: 1500000/);
    await expect(yaml).toHaveValue(/min_application_confidence: 0.9/);
    await expect(yaml).toHaveValue(/scope: agent/);
    await editor.getByRole("button", { name: "Validate", exact: true }).click();
    await expect(editor.getByText("Policy is valid")).toBeVisible();
    const creation = page.waitForRequest(
      (request) =>
        request.method() === "POST" &&
        new URL(request.url()).pathname === "/api/policies",
    );
    await editor.getByRole("button", { name: "Save", exact: true }).click();
    expect((await creation).postDataJSON().network.scope).toBe("agent");
    const row = page.getByRole("row", { name: /YAML round-trip policy/ });
    await row.getByRole("button", { name: "Edit", exact: true }).click();
    const reopened = page.getByRole("dialog", { name: "Edit traffic policy" });
    await expect(reopened.getByLabel("Download ceiling")).toHaveValue("7.5");
    await expect(
      reopened.getByText("Client total · Both directions").first(),
    ).toBeVisible();
    await reopened.getByLabel("Description").fill("Updated client total");
    await reopened
      .getByRole("button", { name: "Validate", exact: true })
      .click();
    await expect(reopened.getByText("Policy is valid")).toBeVisible();
    await reopened.getByRole("button", { name: "Save Changes" }).click();
    const update = page.waitForRequest(
      (request) =>
        request.method() === "PUT" &&
        new URL(request.url()).pathname.startsWith("/api/policies/"),
    );
    await page
      .getByRole("dialog", { name: "Save policy changes?" })
      .getByRole("button", { name: "Save Changes" })
      .click();
    expect((await update).postDataJSON().network.scope).toBe("agent");

    await row.getByRole("button", { name: "Edit", exact: true }).click();
    const repair = page.getByRole("dialog", { name: "Edit traffic policy" });
    await repair.getByLabel("Limit scope").click();
    await page
      .getByRole("option", { name: "Internet · Both directions" })
      .click();
    await expect(repair.getByLabel("Download ceiling")).toHaveValue("7.5");
    await expect(repair.getByLabel("Upload ceiling")).toHaveValue("1.5");
    await repair.getByRole("button", { name: "Validate", exact: true }).click();
    await expect(repair.getByText("Policy is valid")).toBeVisible();
    await repair.getByRole("button", { name: "Save Changes" }).click();
    const repaired = page.waitForRequest(
      (request) =>
        request.method() === "PUT" &&
        new URL(request.url()).pathname.startsWith("/api/policies/"),
    );
    await page
      .getByRole("dialog", { name: "Save policy changes?" })
      .getByRole("button", { name: "Save Changes" })
      .click();
    const repairedSpec = (await repaired).postDataJSON();
    expect(repairedSpec.network.scope).toBe("internet");
    expect(repairedSpec.action).toMatchObject({
      download_bps: 7500000,
      upload_bps: 1500000,
    });
  });

  test("keeps client limit scope explicit when visual selectors and actions change", async ({
    page,
  }) => {
    await openPolicies(page);
    await page.getByRole("button", { name: "New policy" }).first().click();
    const editor = page.getByRole("dialog");
    await editor.getByLabel("Policy name").fill("Visual client total");
    const client = editor
      .getByRole("group", { name: "Clients" })
      .getByLabel(/Office Laptop/);
    await client.check();
    const action = editor.getByLabel("Action", { exact: true });
    const selectAction = async (name: string) => {
      await action.click();
      await page.getByRole("option", { name, exact: true }).click();
    };
    const validateScope = async (scope: "agent" | "internet") => {
      const response = page.waitForResponse(
        (response) =>
          response.request().method() === "POST" &&
          new URL(response.url()).pathname === "/api/policies/validate",
      );
      await editor
        .getByRole("button", { name: "Validate", exact: true })
        .click();
      expect((await response).request().postDataJSON().spec.network.scope).toBe(
        scope,
      );
      await expect(editor.getByText("Policy is valid")).toBeVisible();
    };
    await selectAction("Limit");
    await editor.getByLabel("Download ceiling").fill("20");
    await editor.getByLabel("Upload ceiling").fill("5");
    await expect(
      editor.getByText("Internet · Both directions").first(),
    ).toBeVisible();
    await validateScope("internet");
    await editor.getByRole("tab", { name: "Advanced YAML" }).click();
    await expect(editor.getByLabel("Advanced policy YAML editor")).toHaveValue(
      /scope: internet/,
    );
    await editor.getByRole("tab", { name: "Visual configuration" }).click();
    await validateScope("internet");
    await editor.getByLabel("Limit scope").click();
    await page
      .getByRole("option", { name: "Client total · Both directions" })
      .click();
    await expect(
      editor.getByText(
        /Client-total limits require the Agent's dedicated backend/,
      ),
    ).toBeVisible();
    await validateScope("agent");
    const app = editor
      .getByRole("group", { name: "Applications", exact: true })
      .getByLabel("YouTube", { exact: true });
    await app.check();
    await expect(
      editor.getByText("Internet · Both directions").first(),
    ).toBeVisible();
    await validateScope("internet");
    await app.uncheck();
    await validateScope("internet");
    const category = editor
      .getByRole("group", { name: "Categories", exact: true })
      .getByLabel("Streaming", { exact: true });
    await category.check();
    await validateScope("internet");
    await category.uncheck();
    await validateScope("internet");
    await selectAction("Block");
    await validateScope("internet");
    await selectAction("Allow");
    await validateScope("internet");
    await selectAction("Limit");
    await editor.getByLabel("Download ceiling").fill("20");
    await validateScope("internet");
    await client.uncheck();
    await expect(
      editor.getByText("Internet · Both directions").first(),
    ).toBeVisible();
    await client.check();
    await validateScope("internet");
  });

  test("rejects Agent scope outside client-only aggregate limits", async ({
    page,
  }) => {
    await openPolicies(page);
    await page.getByRole("button", { name: "New policy" }).first().click();
    const editor = page.getByRole("dialog");
    await editor.getByRole("tab", { name: "Advanced YAML" }).click();
    const yaml = editor.getByLabel("Advanced policy YAML editor");
    const base = {
      schema_version: 1,
      gateway_id: gatewayId,
      name: "Invalid Agent scope",
      description: "",
      enabled: false,
      priority: 500,
      selectors: {
        clients: ["AA:BB:CC:DD:EE:01"],
        applications: [],
        categories: [],
        min_application_confidence: 0.8,
      },
      network: { scope: "agent", direction: "both" },
      action: { type: "limit", download_bps: 20000000, upload_bps: null },
      schedule: null,
    };
    let validations = 0;
    page.on("request", (request) => {
      if (new URL(request.url()).pathname === "/api/policies/validate")
        validations++;
    });
    for (const spec of [
      { ...base, action: { ...base.action, type: "block" } },
      { ...base, action: { ...base.action, type: "allow" } },
      { ...base, selectors: { ...base.selectors, clients: [] } },
      { ...base, selectors: { ...base.selectors, applications: ["youtube"] } },
      { ...base, selectors: { ...base.selectors, categories: ["streaming"] } },
    ]) {
      await yaml.fill(JSON.stringify(spec));
      await editor
        .getByRole("button", { name: "Validate", exact: true })
        .click();
      await expect(editor.getByRole("alert")).toContainText(
        "The YAML does not match PolicySpecV1.",
      );
      await editor.getByRole("tab", { name: "Visual configuration" }).click();
      await expect(
        editor.getByRole("tab", { name: "Advanced YAML" }),
      ).toHaveAttribute("aria-selected", "true");
    }
    expect(validations).toBe(0);
  });

  test("preserves the visual draft after a policy save failure", async ({
    page,
  }) => {
    await openPolicies(page);
    await page.getByRole("button", { name: "New policy" }).first().click();
    const editor = page.getByRole("dialog");
    await editor.getByLabel("Policy name").fill("Draft survives failed save");
    await editor
      .getByRole("group", { name: "Clients" })
      .getByLabel(/Office Laptop/)
      .check();
    await editor.getByRole("button", { name: "Validate", exact: true }).click();
    await expect(editor.getByText("Policy is valid")).toBeVisible();

    await page.route("**/api/policies", async (route) => {
      if (route.request().method() !== "POST") {
        await route.continue();
        return;
      }
      await route.fulfill({
        status: 503,
        contentType: "application/json",
        body: JSON.stringify({
          schema_version: 1,
          error: {
            code: "policy_store_unavailable",
            message: "Policy save failed for test.",
          },
        }),
      });
    });
    await editor.getByRole("button", { name: "Save", exact: true }).click();

    await expect(editor.getByRole("alert")).toContainText(
      "Policy save failed for test.",
    );
    await expect(editor.getByLabel("Policy name")).toHaveValue(
      "Draft survives failed save",
    );
  });

  test("creates, toggles, edits and deletes through the authenticated BFF", async ({
    page,
  }) => {
    await openPolicies(page);
    const creation = page.waitForRequest(
      (request) =>
        request.method() === "POST" &&
        new URL(request.url()).pathname === "/api/policies",
    );
    await createPolicy(page, "Evening TV policy");
    expect(
      (await creation).postDataJSON().selectors.min_application_confidence,
    ).toBe(0.8);
    await expect(
      page.getByRole("button", { name: "Evening TV policy" }),
    ).toBeVisible();
    await page.getByRole("button", { name: "Evening TV policy" }).click();
    const details = page.getByRole("dialog");
    await expect(details.getByText("Change history")).toBeVisible();
    await details.getByRole("button", { name: "Close property panel" }).click();

    await page.getByRole("button", { name: "Enable", exact: true }).click();
    await page
      .getByRole("dialog", { name: "Enable policy?" })
      .getByRole("button", { name: "Enable", exact: true })
      .click();
    await expect(
      page
        .getByRole("row", { name: /Evening TV policy/ })
        .getByText("Unsupported", { exact: true }),
    ).toBeVisible();
    await expect(
      page.getByText("Desired state enabled and queued for Agent delivery."),
    ).toBeVisible();

    await page.getByRole("button", { name: "Edit", exact: true }).click();
    const editor = page.getByRole("dialog", { name: "Edit traffic policy" });
    await editor.getByLabel("Description").fill("Evening viewing only");
    await editor.getByRole("button", { name: "Validate", exact: true }).click();
    await expect(editor.getByText("Policy is valid")).toBeVisible();
    await editor.getByRole("button", { name: "Save Changes" }).click();
    await page
      .getByRole("dialog", { name: "Save policy changes?" })
      .getByRole("button", { name: "Cancel" })
      .click();
    await expect(
      page.getByRole("dialog", { name: "Save policy changes?" }),
    ).toBeHidden();
    await expect(editor.getByLabel("Description")).toHaveValue(
      "Evening viewing only",
    );
    await expect(
      editor.getByRole("button", { name: "Save Changes" }),
    ).toBeFocused();
    await editor.getByRole("button", { name: "Save Changes" }).click();
    await page.keyboard.press("Escape");
    await expect(editor.getByLabel("Description")).toHaveValue(
      "Evening viewing only",
    );
    await editor.getByRole("button", { name: "Save Changes" }).click();
    await page
      .getByRole("dialog", { name: "Save policy changes?" })
      .getByRole("button", { name: "Save Changes" })
      .click();
    await expect(
      page.getByText("Policy changes saved and queued for Agent delivery."),
    ).toBeVisible();

    await page.getByRole("button", { name: "Delete", exact: true }).click();
    const deleteConfirmation = page.getByRole("dialog");
    await expect(
      deleteConfirmation.getByRole("heading", { name: "Delete policy?" }),
    ).toBeVisible();
    await deleteConfirmation
      .getByRole("button", { name: "Delete", exact: true })
      .click();
    await expect(
      page.getByText("Evening TV policy", { exact: true }),
    ).toHaveCount(0);
  });

  test("renders per-client application block counters", async ({ page }) => {
    await page.route("**/api/policies/deployment?*", async (route) => {
      const response = await route.fetch();
      const payload = await response.json();
      payload.data.policies = payload.data.policies.map(
        (policy: { policy_id: string; [key: string]: unknown }) => ({
          ...policy,
          traffic_metrics: [
            {
              policy_id: policy.policy_id,
              mac: "AA:BB:CC:DD:EE:01",
              upload: {
                interface: "policy-block",
                bytes: 4096,
                packets: 12,
                drops: 12,
                overlimits: null,
              },
              download: null,
            },
          ],
        }),
      );
      await route.fulfill({ response, body: JSON.stringify(payload) });
    });
    await openPolicies(page);
    await createPolicy(page, "Blocked traffic metrics policy");
    await page
      .getByRole("button", { name: "Blocked traffic metrics policy" })
      .click();
    const details = page.getByRole("dialog");
    await expect(
      details.getByRole("heading", { name: "Blocked traffic", exact: true }),
    ).toBeVisible();
    const blockMetric = details.getByTestId("policy-block-metric-row");
    await expect(
      blockMetric.getByText("AA:BB:CC:DD:EE:01", { exact: true }),
    ).toBeVisible();
    await expect(details.getByText(/Dropped packets: 12/)).toBeVisible();
    await expect(details.getByText(/Dropped bytes: 4.1 KB/)).toBeVisible();
  });

  test("shows client-total capability separately from ordinary client limits", async ({
    page,
  }) => {
    let totalCapability = "unsupported";
    await page.route("**/api/policies/deployment?*", async (route) => {
      const response = await route.fetch();
      const payload = await response.json();
      payload.data.capabilities.client_limit = "supported";
      payload.data.capabilities.client_total_limit = totalCapability;
      await route.fulfill({ response, body: JSON.stringify(payload) });
    });
    await openPolicies(page);
    const deployment = page.getByRole("group", {
      name: "Policy delivery",
      exact: true,
    });
    await deployment.getByRole("status").hover();
    await expect(page.getByRole("tooltip")).toContainText(
      "Client Internet limit: Supported",
    );
    await expect(page.getByRole("tooltip")).toContainText(
      "Client total limit: Unsupported",
    );
    totalCapability = "supported";
    await page.getByRole("button", { name: "Refresh", exact: true }).click();
    await deployment.getByRole("status").hover();
    await expect(page.getByRole("tooltip")).toContainText(
      "Client total limit: Supported",
    );
  });

  test("shows delivered, acknowledged and applied revisions independently", async ({
    page,
  }) => {
    await page.route("**/api/policies/deployment?*", async (route) => {
      const response = await route.fetch();
      const payload = await response.json();
      payload.data.desired_revision = 7;
      payload.data.delivered_revision = 7;
      payload.data.delivery_status = "delivered";
      payload.data.acknowledged_revision = 6;
      payload.data.acknowledged_status = "failed";
      payload.data.status = "failed";
      payload.data.applied_revision = 5;
      await route.fulfill({ response, body: JSON.stringify(payload) });
    });

    await openPolicies(page);
    const overview = page.getByRole("region", { name: "Policy overview" });
    await expect(
      overview.getByRole("group", { name: /Sent: r7\. The Collector wrote/ }),
    ).toBeVisible();
    await expect(
      overview.getByRole("status", { name: /Failed/ }),
    ).toBeVisible();
    await expect(
      overview.getByRole("group", { name: /Acknowledged: r6/ }),
    ).toBeVisible();
    await expect(
      overview.getByRole("group", { name: /Last fully applied: r5/ }),
    ).toBeVisible();
  });

  test("localizes policy reason tooltips and preserves unknown diagnostics", async ({
    page,
  }) => {
    await openPolicies(page);
    await createPolicy(page, "Localized policy");
    let reasonCode = "one_arm_icmp_redirects_enabled";
    let reasonMessage =
      "One-arm forwarding is active and ICMP redirects are enabled";
    await page.route("**/api/policies?*", async (route) => {
      const response = await route.fetch();
      const payload = await response.json();
      payload.data.items = payload.data.items.map((record: PolicyRecord) => ({
        ...record,
        spec: { ...record.spec, enabled: true },
        execution_status: "degraded",
        execution_reason_code: reasonCode,
        execution_message: reasonMessage,
      }));
      await route.fulfill({ response, body: JSON.stringify(payload) });
    });
    await page.route("**/api/policies/deployment?*", async (route) => {
      const response = await route.fetch();
      const payload = await response.json();
      payload.data.last_error_code = "one_arm_redirects_unsafe";
      payload.data.last_error_message =
        "ICMP redirects must be confirmed disabled";
      await route.fulfill({ response, body: JSON.stringify(payload) });
    });
    await page.getByRole("button", { name: "Refresh", exact: true }).click();

    const row = page.getByRole("row", { name: /Localized policy/ });
    await row.getByText("Degraded", { exact: true }).hover();
    await expect(page.getByRole("tooltip")).toContainText(
      "Clients may learn the upstream gateway and bypass this policy.",
    );
    await expect(page.getByRole("tooltip")).toContainText(reasonCode);

    await page.getByRole("button", { name: "Switch language" }).first().click();
    await page.getByRole("option", { name: "简体中文" }).click();
    await expect(page.locator("html")).toHaveAttribute("lang", "zh-CN");
    await row.getByText("已降级", { exact: true }).focus();
    await expect(page.getByRole("tooltip")).toContainText(
      "客户端可能学习到上游网关，从而绕过此策略。",
    );
    const deployment = page.getByRole("group", {
      name: "下发状态",
      exact: true,
    });
    await deployment.getByRole("status").hover();
    await expect(
      page.getByRole("tooltip").filter({ hasText: "one_arm_redirects_unsafe" }),
    ).toContainText("必须确认 ICMP 重定向已关闭，才能执行单臂限速。");
    await expect(
      page.getByRole("tooltip").filter({ hasText: "one_arm_redirects_unsafe" }),
    ).toContainText("客户端总限速: 未验证");

    reasonCode = "priority_backend_required";
    reasonMessage = "Client totals require the verified priority backend";
    await page.getByRole("button", { name: "刷新", exact: true }).click();
    await row.getByText("已降级", { exact: true }).hover();
    await expect(
      page.getByRole("tooltip").filter({ hasText: reasonCode }),
    ).toContainText("客户端总限速需要经过验证的专用执行后端");

    reasonCode = "future_policy_reason";
    reasonMessage = "Diagnostic from a newer Agent";
    await page.getByRole("button", { name: "刷新", exact: true }).click();
    await row.getByText("已降级", { exact: true }).hover();
    await expect(
      page.getByRole("tooltip").filter({ hasText: reasonCode }),
    ).toContainText(reasonMessage);
  });

  test("rejects cross-origin policy mutations at the BFF", async ({ page }) => {
    await openPolicies(page);
    const response = await page
      .context()
      .request.post(`${PLAYWRIGHT_ORIGIN}/api/policies/validate`, {
        headers: {
          origin: "https://attacker.example",
          "content-type": "application/json",
        },
        data: { spec: { gateway_id: gatewayId } },
      });
    expect(response.status()).toBe(403);
    expect((await response.json()).error).toBe("invalid origin");
  });

  test("previews an application decision without changing policy state", async ({
    page,
  }) => {
    await openPolicies(page);
    const listResponse = await page
      .context()
      .request.get(
        `${PLAYWRIGHT_ORIGIN}/api/policies?gateway_id=openwrt-dev&page=1&page_size=100`,
      );
    const before = await listResponse.json();

    await page.getByRole("button", { name: "Preview decision" }).click();
    const panel = page.getByRole("dialog", {
      name: "Application policy preview",
    });
    await panel.getByLabel("Client MAC").fill("AA:BB:CC:DD:EE:01");
    await panel.getByLabel("Application ID").fill("youtube");
    await panel.getByLabel("Category ID").fill("streaming");
    await panel.getByRole("button", { name: "Run preview" }).click();
    await expect(
      panel.getByText("No enabled application policy matched these inputs."),
    ).toBeVisible();

    const afterResponse = await page
      .context()
      .request.get(
        `${PLAYWRIGHT_ORIGIN}/api/policies?gateway_id=openwrt-dev&page=1&page_size=100`,
      );
    const after = await afterResponse.json();
    expect(after.data.desired_revision).toBe(before.data.desired_revision);
    expect(after.data.items).toEqual(before.data.items);
  });

  test("shows the server snapshot instead of overwriting a concurrent edit", async ({
    page,
  }) => {
    await openPolicies(page);
    await createPolicy(page, "Conflict policy");

    const listResponse = await page
      .context()
      .request.get(
        `${PLAYWRIGHT_ORIGIN}/api/policies?gateway_id=openwrt-dev&page=1&page_size=100`,
      );
    const list = await listResponse.json();
    const policy = list.data.items[0];
    const revision = list.data.desired_revision;
    const localEditor = page.getByRole("button", { name: "Edit", exact: true });
    await localEditor.click();
    const editor = page.getByRole("dialog", { name: "Edit traffic policy" });
    await editor.getByLabel("Description").fill("local unsaved draft");
    await editor.getByRole("button", { name: "Validate", exact: true }).click();
    await expect(editor.getByText("Policy is valid")).toBeVisible();

    const remoteSpec = {
      ...policy.spec,
      description: "saved by another editor",
    };
    const remoteUpdate = await page
      .context()
      .request.put(
        `${PLAYWRIGHT_ORIGIN}/api/policies/${encodeURIComponent(policy.id)}`,
        {
          headers: {
            origin: PLAYWRIGHT_ORIGIN,
            "content-type": "application/json",
            "if-match": `"rev:${revision}"`,
            "x-expected-policy-version": String(policy.version),
          },
          data: remoteSpec,
        },
      );
    expect(remoteUpdate.status()).toBe(200);

    await editor.getByRole("button", { name: "Save Changes" }).click();
    await page
      .getByRole("dialog", { name: "Save policy changes?" })
      .getByRole("button", { name: "Save Changes" })
      .click();
    await expect(editor.getByText("Concurrent edit detected")).toBeVisible();
    await expect(
      editor.getByRole("textbox", { name: "Description" }),
    ).toHaveValue("local unsaved draft");
    await expect(editor.getByText("saved by another editor")).toBeVisible();
    await editor.getByRole("button", { name: "Reload server version" }).click();
    await page
      .getByRole("dialog", { name: "Replace local draft?" })
      .getByRole("button", { name: "Cancel" })
      .click();
    await expect(editor.getByLabel("Description")).toHaveValue(
      "local unsaved draft",
    );
    await editor.getByRole("button", { name: "Reload server version" }).click();
    await page
      .getByRole("dialog", { name: "Replace local draft?" })
      .getByRole("button", { name: "Reload server version" })
      .click();
    await expect(editor.getByLabel("Description")).toHaveValue(
      "saved by another editor",
    );

    // After reloadRemote, revision and version are refreshed so a subsequent Save succeeds (no 409 loop).
    await editor.getByLabel("Description").fill("merged after reload");
    await editor.getByRole("button", { name: "Validate", exact: true }).click();
    await expect(editor.getByText("Policy is valid")).toBeVisible();
    await editor.getByRole("button", { name: "Save Changes" }).click();
    await page
      .getByRole("dialog", { name: "Save policy changes?" })
      .getByRole("button", { name: "Save Changes" })
      .click();
    await expect(
      page.getByText("Policy changes saved and queued for Agent delivery."),
    ).toBeVisible();
  });

  test("supports multi-window & overnight schedules, preserves picker labels, prevents empty priority zeroing, and removes stale phase warning", async ({
    page,
  }) => {
    await openPolicies(page);
    await page.getByRole("button", { name: "New policy" }).first().click();
    const editor = page.getByRole("dialog");
    await editor.getByLabel("Policy name").fill("Overnight multi-window");

    // Clearing priority must not silently turn into 0.
    const priorityInput = editor.getByLabel("Priority");
    await priorityInput.fill("");
    await expect(priorityInput).toHaveValue("");
    await editor.getByRole("button", { name: "Validate", exact: true }).click();
    await expect(editor.getByRole("alert")).toContainText(
      "Enter an integer priority from 0 through 1000.",
    );
    await priorityInput.fill("200");

    // Select client, then search something else: chip must keep human-readable name.
    const clientsGroup = editor.getByRole("group", { name: "Clients" });
    await clientsGroup.getByLabel(/Office Laptop/).check();
    await editor.getByLabel("Search Clients").fill("Living Room");
    await expect(
      editor.getByText("Office Laptop · AA:BB:CC:DD:EE:01"),
    ).toBeVisible();

    // Enable schedule with 2 windows including end-of-day (24:00) and overnight window.
    await editor.getByLabel("Use schedule").check();
    await editor.getByLabel("End of day (24:00)").check();
    await editor.getByRole("button", { name: "Add window" }).click();
    await expect(editor.getByText("Window 2")).toBeVisible();

    // Round-trip through YAML and back to Visual without visualUnsupportedPath rejection.
    await editor.getByRole("tab", { name: "Advanced YAML" }).click();
    const yaml = editor.getByLabel("Advanced policy YAML editor");
    await expect(yaml).toHaveValue(/end: '24:00'/);
    await editor.getByRole("tab", { name: "Visual configuration" }).click();
    await expect(
      editor.getByRole("tab", { name: "Visual configuration" }),
    ).toHaveAttribute("aria-selected", "true");

    // Validate succeeds without stale "not deployed in this phase" warning.
    await editor.getByRole("button", { name: "Validate", exact: true }).click();
    await expect(editor.getByText("Policy is valid")).toBeVisible();
    await expect(
      editor.getByText("Saved policies remain not deployed in this phase."),
    ).toHaveCount(0);

    await editor.getByRole("button", { name: "Save", exact: true }).click();
    await expect(
      page.getByText("Overnight multi-window", { exact: true }),
    ).toBeVisible();
  });

  test("distinguishes limit_overlap_unsupported 409 from concurrent edit conflicts", async ({
    page,
  }) => {
    await openPolicies(page);
    await page.getByRole("button", { name: "New policy" }).first().click();
    const editor = page.getByRole("dialog");
    await editor.getByLabel("Policy name").fill("Overlapping app limit");
    await editor
      .getByRole("group", { name: "Clients" })
      .getByLabel(/Office Laptop/)
      .check();
    await editor.getByRole("button", { name: "Validate", exact: true }).click();
    await expect(editor.getByText("Policy is valid")).toBeVisible();

    await page.route("**/api/policies", async (route) => {
      if (route.request().method() !== "POST") {
        await route.continue();
        return;
      }
      await route.fulfill({
        status: 409,
        contentType: "application/json",
        body: JSON.stringify({
          schema_version: 1,
          error: {
            code: "limit_overlap_unsupported",
            message:
              "application-level limits must not overlap for the same client",
          },
        }),
      });
    });

    await editor.getByRole("button", { name: "Save", exact: true }).click();
    await expect(editor.getByText("Concurrent edit detected")).toHaveCount(0);
    await expect(editor.getByRole("alert")).toContainText(
      "limit_overlap_unsupported",
    );
  });

  test("merges live deployment poll into table, detail drawer diagnostics, anomaly banner, flow stats, and gateway audit log", async ({
    page,
  }) => {
    let pollPhase = 0;
    await openPolicies(page);
    await createPolicy(page, "Live status policy");

    await page.route("**/api/policies/deployment?*", async (route) => {
      const response = await route.fetch();
      const payload = await response.json();
      pollPhase += 1;
      payload.data.agent_connected = true;
      payload.data.status = pollPhase >= 2 ? "failed" : "applied";
      payload.data.last_error_code =
        pollPhase >= 2 ? "emergency_disabled" : null;
      payload.data.last_error_message =
        pollPhase >= 2
          ? "policies are locally disabled by the emergency marker"
          : null;
      payload.data.capabilities = {
        enforcement_supported: true,
        status: "supported",
        reason: "client_block_available",
        client_block: "supported",
        client_limit: "supported",
        client_total_limit: "supported",
        application_block: "supported",
        application_limit: "supported",
      };
      payload.data.policies = payload.data.policies.map(
        (policy: { policy_id: string; [key: string]: unknown }) => ({
          ...policy,
          status: pollPhase >= 2 ? "failed" : "applied",
          reason_code: pollPhase >= 2 ? "emergency_disabled" : null,
          message:
            pollPhase >= 2
              ? "policies are locally disabled by the emergency marker"
              : null,
          traffic_metrics: [
            {
              policy_id: policy.policy_id,
              mac: "AA:BB:CC:DD:EE:01",
              client_name: "Office Laptop",
              sampled_at_ms: Date.now(),
              upload: {
                interface: "policy-block",
                bytes: 2048,
                packets: 5,
                drops: 5,
                overlimits: null,
              },
              download: null,
            },
          ],
        }),
      );
      payload.data.flow_enforcement = {
        active_enforced_flows: 3,
        in_flight_commands: 1,
        pending_commands: 0,
        partial_alias_retries: 0,
        ack_applied: 12,
        ack_partial: 2,
        ack_unsupported: 0,
        ack_failed: 1,
        ack_expired: 0,
        partial_alias_coverage_count: 2,
        failure_breakdown: {
          partial_alias_coverage: 2,
          bpf_map_write_failed: 1,
        },
        last_flow_ack_at_ms: Date.now(),
      };
      await route.fulfill({ response, body: JSON.stringify(payload) });
    });

    // Enable policy so execution status renders
    await page.getByRole("button", { name: "Enable", exact: true }).click();
    await page
      .getByRole("dialog", { name: "Enable policy?" })
      .getByRole("button", { name: "Enable", exact: true })
      .click();

    await expect(
      page.getByTestId("policy-flow-enforcement-stats"),
    ).toBeVisible();
    await expect(
      page.getByTestId("policy-flow-enforcement-stats"),
    ).toContainText("partial_alias_coverage: 2");

    // Open detail drawer before the next 5s poll to verify live deployment merge into both
    // the open detail drawer and the background table / anomaly banner.
    await page.getByRole("button", { name: "Live status policy" }).click();
    const detail = page.getByRole("dialog");
    await expect(detail.getByTestId("policy-detail-diagnostic")).toContainText(
      "emergency_disabled",
      { timeout: 10_000 },
    );
    await expect(detail.getByTestId("policy-block-metric-row")).toContainText(
      "Office Laptop",
    );
    await detail.getByRole("button", { name: "Close property panel" }).click();

    await expect(page.getByTestId("policy-anomaly-banner")).toBeVisible();
    await expect(page.getByTestId("policy-anomaly-banner")).toContainText(
      "rm -f /etc/netqmon/policy.disabled",
    );

    // Gateway audit log lists events including republish
    await page.getByRole("button", { name: "Republish after restore" }).click();
    await page
      .getByRole("dialog", { name: "Republish policies?" })
      .getByRole("button", { name: "Republish", exact: true })
      .click();
    await page.getByRole("button", { name: "Audit log" }).click();
    const audit = page.getByRole("dialog", {
      name: "Gateway policy audit log",
    });
    await expect(audit.getByText("Gateway policies republished")).toBeVisible();
    await audit.getByRole("button", { name: "Close property panel" }).click();
  });

  test("previews unsaved drafts and supports cross-page limit/block deep-link", async ({
    page,
  }) => {
    await openPolicies(page);
    await page.goto(
      "/policies?create=1&client=AA:BB:CC:DD:EE:01&application=youtube&action=limit&name=YouTube+cap",
    );
    const editor = page.getByRole("dialog", { name: "Create traffic policy" });
    await expect(editor.getByLabel("Policy name")).toHaveValue("YouTube cap");
    await expect(
      editor.getByLabel("Minimum application confidence"),
    ).toBeVisible();
    await editor.getByRole("button", { name: "Preview draft" }).click();
    const preview = page.getByRole("dialog", {
      name: "Application policy preview",
    });
    await expect(
      preview.getByText(/Previewing unsaved draft: YouTube cap/),
    ).toBeVisible();
    await preview.getByRole("button", { name: "Run preview" }).click();
    await expect(preview.getByText(/YouTube cap \(Draft\)/)).toBeVisible();
  });

  test("keeps import dialog open with error and refreshes table on partial batch failure", async ({
    page,
  }) => {
    await openPolicies(page);

    let postCount = 0;
    await page.route("**/api/policies", async (route) => {
      if (route.request().method() !== "POST") {
        await route.continue();
        return;
      }
      postCount += 1;
      if (postCount === 2) {
        await route.fulfill({
          status: 409,
          contentType: "application/json",
          body: JSON.stringify({
            error: {
              code: "limit_overlap_unsupported",
              message:
                "application-level limits must not overlap for the same client",
            },
          }),
        });
        return;
      }
      await route.continue();
    });

    await page.getByRole("button", { name: "Import YAML" }).click();
    const dialog = page.getByRole("dialog", {
      name: "Import policies from YAML",
    });
    const batchYaml = [
      "schema_version: 1",
      "gateway_id: openwrt-dev",
      "name: Imported first policy",
      'description: ""',
      "enabled: false",
      "priority: 500",
      "network:",
      "  scope: internet",
      "  direction: both",
      "selectors:",
      "  clients:",
      "    - AA:BB:CC:DD:EE:01",
      "  applications: []",
      "  categories: []",
      "  min_application_confidence: 0.8",
      "action:",
      "  type: block",
      "  download_bps: null",
      "  upload_bps: null",
      "schedule: null",
      "---",
      "schema_version: 1",
      "gateway_id: openwrt-dev",
      "name: Imported overlapping policy",
      'description: ""',
      "enabled: true",
      "priority: 500",
      "network:",
      "  scope: internet",
      "  direction: both",
      "selectors:",
      "  clients:",
      "    - AA:BB:CC:DD:EE:01",
      "  applications:",
      "    - youtube",
      "  categories: []",
      "  min_application_confidence: 0.8",
      "action:",
      "  type: limit",
      "  download_bps: 10000000",
      "  upload_bps: null",
      "schedule: null",
    ].join("\n");

    await dialog.locator("textarea").fill(batchYaml);
    await dialog.getByRole("button", { name: "Validate documents" }).click();
    await expect(dialog.getByText("Valid", { exact: true })).toHaveCount(2);
    await dialog.getByRole("button", { name: "Import 2 valid" }).click();

    // Dialog stays open showing partial failure error; success notice must NOT appear.
    await expect(dialog).toBeVisible();
    await expect(dialog.getByRole("alert")).toContainText(
      "limit_overlap_unsupported",
    );
    await expect(dialog.getByRole("alert")).toContainText("1");
    await expect(page.getByText("Imported 1 policy(ies).")).toHaveCount(0);

    // Close dialog and confirm the first policy was refreshed into the background table.
    await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(dialog).toHaveCount(0);
    await expect(
      page.getByText("Imported first policy", { exact: true }),
    ).toBeVisible();

    // Reopening the import dialog starts with clean reset state.
    await page.getByRole("button", { name: "Import YAML" }).click();
    const reopened = page.getByRole("dialog", {
      name: "Import policies from YAML",
    });
    await expect(reopened.locator("textarea")).toHaveValue("");
    await expect(reopened.getByRole("alert")).toHaveCount(0);
  });

  test("refreshes policy list after closing editor when a remote revision bump occurred", async ({
    page,
  }) => {
    await openPolicies(page);
    await page.getByRole("button", { name: "New policy" }).first().click();
    const editor = page.getByRole("dialog", { name: "Create traffic policy" });
    await expect(editor).toBeVisible();

    const deploymentPollPromise = page.waitForResponse(
      (response) =>
        response.request().method() === "GET" &&
        new URL(response.url()).pathname === "/api/policies/deployment",
    );

    // Create a policy remotely while the editor is open to bump desired_revision.
    const createResp = await page
      .context()
      .request.post(`${PLAYWRIGHT_ORIGIN}/api/policies`, {
        headers: {
          origin: PLAYWRIGHT_ORIGIN,
          "content-type": "application/json",
          "if-match": '"rev:0"',
        },
        data: {
          schema_version: 1,
          gateway_id: gatewayId,
          name: "Remote background policy",
          description: "created while editor open",
          enabled: false,
          priority: 500,
          network: { scope: "internet", direction: "both" },
          selectors: {
            clients: ["AA:BB:CC:DD:EE:01"],
            applications: [],
            categories: [],
            min_application_confidence: 0.8,
          },
          action: { type: "block", download_bps: null, upload_bps: null },
          schedule: null,
        },
      });
    expect(createResp.status()).toBe(201);

    // Wait for a 5s deployment poll to observe the bumped desired_revision while editor is open.
    const pollResp = await deploymentPollPromise;
    const pollJson = await pollResp.json();
    expect(pollJson.data.desired_revision).toBe(1);

    // Closing the editor must reload the list so the remote policy appears automatically.
    await editor.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(editor).toHaveCount(0);
    await expect(
      page.getByText("Remote background policy", { exact: true }),
    ).toBeVisible();
  });
});
