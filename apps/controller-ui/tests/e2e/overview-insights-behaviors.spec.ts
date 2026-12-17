import { expect, test, type Page } from "@playwright/test";
import { login, setCollectorScenario } from "./support/session";

const OVERVIEW_PAGE = "/netqmon";
const INSIGHTS_PAGE = "/insights";
const SUMMARY_API = "/api/insights/behaviors";
const INSIGHTS_API = "/api/insights";

const WINDOW_FROM = Date.UTC(2026, 11, 13, 12, 0, 0);
const WINDOW_TO = WINDOW_FROM + 10 * 60_000;
const COMPUTED_AT = WINDOW_TO + 5_000;

function makeDetailLoss(overrides: Record<string, unknown> = {}) {
  return {
    known: true,
    rows: 0,
    bytes: 0,
    first_ms: null,
    last_ms: null,
    since_ms: WINDOW_FROM - 86_400_000,
    overlaps_window: false,
    ...overrides,
  };
}

function makeCoverage(overrides: Record<string, unknown> = {}) {
  return {
    basis: "contribution_minute",
    requested: { from_ms: WINDOW_FROM, to_ms: WINDOW_TO },
    effective: { from_ms: WINDOW_FROM, to_ms: WINDOW_TO },
    retained_from: WINDOW_FROM - 86_400_000,
    retention_clipped: false,
    confirmed_from: WINDOW_FROM - 86_400_000,
    history_unconfirmed: false,
    complete: true,
    scan_partial: false,
    detail_loss: makeDetailLoss(),
    completeness: "complete",
    reason_codes: [],
    ...overrides,
  };
}

function makeSummaryEnvelope(dataOverrides: Record<string, unknown> = {}) {
  return {
    schema_version: 1,
    data: {
      contract: "insights-behaviors-summary-v1",
      availability_state: "ready",
      scope: "internet",
      window: { from_ms: WINDOW_FROM, to_ms: WINDOW_TO },
      computed_at_ms: COMPUTED_AT,
      coverage: makeCoverage(),
      active_count: 0,
      truncated: false,
      items: [],
      ...dataOverrides,
    },
  };
}

function makeMultiPeerItem(
  clientId: number,
  clientName: string,
  clientIp: string,
  port: number,
  state: "active" | "observing" | "stale" = "active",
) {
  return {
    client: {
      id: clientId,
      name: clientName,
      mac: `02:00:00:00:00:${String(clientId % 100).padStart(2, "0")}`,
      ip: clientIp,
    },
    behavior_id: "multi_peer_upload",
    state,
    rule_version: "tb-v1",
    stable_group_id: `port:${clientIp}:6:${port}`,
    group: {
      kind: "port",
      gateway_id: 1,
      device_id: clientId,
      client_ip: clientIp,
      protocol: 6,
      client_port: port,
      scope: "internet",
    },
    window: { from_ms: WINDOW_FROM, to_ms: WINDOW_TO },
    consecutive_hits: state === "active" ? 3 : 1,
    consecutive_misses: 0,
    active_since_window_end_ms: state === "active" ? WINDOW_TO - 120_000 : null,
    last_evaluated_window_end_ms: WINDOW_TO,
    evidence: {
      upload_bytes: 94_371_840,
      download_bytes: 12_582_912,
      active_upload_minutes: 8,
      active_download_minutes: 3,
      distinct_remote_ips: 612,
      distinct_remote_ports: 540,
      unique_sessions: 780,
      bidirectional_peers: 84,
      top10_peer_upload_bytes: 18_874_368,
      unknown_bytes: 73_400_320,
    },
    coverage: makeCoverage(),
  };
}

function makeSustainedItem(
  clientId: number,
  clientName: string,
  clientIp: string,
  behaviorId: "sustained_upload" | "sustained_download" = "sustained_upload",
  state: "active" | "observing" = "active",
) {
  return {
    client: {
      id: clientId,
      name: clientName,
      mac: `02:00:00:00:00:${String(clientId % 100).padStart(2, "0")}`,
      ip: clientIp,
    },
    behavior_id: behaviorId,
    state,
    rule_version: "tb-v1",
    stable_group_id: "device",
    group: {
      kind: "device",
      gateway_id: 1,
      device_id: clientId,
      scope: "internet",
    },
    window: { from_ms: WINDOW_FROM, to_ms: WINDOW_TO },
    consecutive_hits: state === "active" ? 2 : 1,
    consecutive_misses: 0,
    active_since_window_end_ms: state === "active" ? WINDOW_TO - 60_000 : null,
    last_evaluated_window_end_ms: WINDOW_TO,
    evidence: {
      upload_bytes: behaviorId === "sustained_upload" ? 104_857_600 : 8_388_608,
      download_bytes:
        behaviorId === "sustained_download" ? 104_857_600 : 10_485_760,
      active_upload_minutes: behaviorId === "sustained_upload" ? 9 : 2,
      active_download_minutes: behaviorId === "sustained_download" ? 9 : 2,
      distinct_remote_ips: 36,
      distinct_remote_ports: 14,
      unique_sessions: 96,
      bidirectional_peers: 12,
      top10_peer_upload_bytes: 90_000_000,
      unknown_bytes: 12_000_000,
    },
    coverage: makeCoverage(),
  };
}

async function setLocale(page: Page, locale: "en" | "zh-CN") {
  await page.evaluate((target) => {
    document.cookie = `netqmon_locale=${target}; path=/; max-age=31536000; samesite=lax`;
  }, locale);
}

async function setTheme(page: Page, mode: "light" | "dark") {
  await page.evaluate((target) => {
    localStorage.setItem("netqmon_theme", target);
    window.dispatchEvent(new Event("netqmon-theme-change"));
  }, mode);
  if (mode === "dark") {
    await expect(page.locator("html")).toHaveClass(/\bdark\b/);
  } else {
    await expect(page.locator("html")).not.toHaveClass(/\bdark\b/);
  }
}

test.describe("Overview & Insights neutral traffic behavior linkage (TB-33)", () => {
  test.beforeEach(async ({ page, request }) => {
    await setCollectorScenario(request, "live");
    await login(page);
    await setLocale(page, "en");
    await setTheme(page, "light");
  });

  test("renders zero layout takeover on Overview and Insights when disabled, unsupported, not_ready, or empty", async ({
    page,
  }) => {
    const emptyCases = [
      {
        label: "disabled",
        body: makeSummaryEnvelope({
          availability_state: "disabled",
          window: null,
          computed_at_ms: null,
          coverage: makeCoverage({
            requested: null,
            effective: null,
            complete: false,
            completeness: "unavailable",
            reason_codes: [],
          }),
          items: [],
        }),
      },
      {
        label: "unsupported_backend",
        body: makeSummaryEnvelope({
          availability_state: "unsupported_backend",
          window: null,
          computed_at_ms: null,
          coverage: makeCoverage({
            requested: null,
            effective: null,
            complete: false,
            completeness: "unavailable",
            reason_codes: ["unsupported_backend"],
          }),
          items: [],
        }),
      },
      {
        label: "not_ready",
        body: makeSummaryEnvelope({
          availability_state: "not_ready",
          window: null,
          computed_at_ms: null,
          coverage: makeCoverage({
            requested: null,
            effective: null,
            complete: false,
            completeness: "unavailable",
            reason_codes: ["not_ready"],
          }),
          items: [],
        }),
      },
      {
        label: "ready-empty",
        body: makeSummaryEnvelope({
          availability_state: "ready",
          items: [],
        }),
      },
    ];

    for (const testCase of emptyCases) {
      await page.unroute(`**${SUMMARY_API}`);
      await page.route(`**${SUMMARY_API}`, (route) =>
        route.fulfill({
          status: 200,
          contentType: "application/json",
          body: JSON.stringify(testCase.body),
        }),
      );

      await page.goto(OVERVIEW_PAGE);
      await expect(
        page.getByRole("heading", { name: "Overview" }),
      ).toBeVisible();
      await expect(
        page.getByTestId("overview-behaviors-card"),
        `Overview must not render behavior card for ${testCase.label}`,
      ).toHaveCount(0);

      await page.goto(INSIGHTS_PAGE);
      await expect(
        page.getByRole("heading", { name: "Insights" }),
      ).toBeVisible();
      await expect(
        page.getByTestId("insights-behaviors-section"),
        `Insights default tab must not render behavior section for ${testCase.label}`,
      ).toHaveCount(0);
      await expect(
        page.getByTestId("insights-tab-behaviors-count"),
        `Insights behaviors tab must not show active badge for ${testCase.label}`,
      ).toHaveCount(0);
      await expect(
        page.getByTestId("insight-fanout-behavior-badge"),
      ).toHaveCount(0);

      // Explicitly opening the Traffic Behaviors sub-tab shows the appropriate empty/status state.
      await page.getByTestId("insights-tab-behaviors").click();
      const expectedTestId =
        testCase.label === "disabled"
          ? "insights-behaviors-disabled"
          : testCase.label === "unsupported_backend"
            ? "insights-behaviors-unsupported"
            : testCase.label === "not_ready"
              ? "insights-behaviors-not-ready"
              : "insights-behaviors-empty";
      await expect(page.getByTestId(expectedTestId)).toBeVisible();
    }
  });

  test("Overview renders compact capped neutral behavior card with partial coverage and links to client behaviors tab", async ({
    page,
  }) => {
    const items = [
      makeMultiPeerItem(101, "Lab Client A", "192.0.2.10", 51413, "active"),
      makeSustainedItem(
        102,
        "Lab Client B",
        "192.0.2.20",
        "sustained_upload",
        "active",
      ),
      makeSustainedItem(
        103,
        "Lab Client C",
        "192.0.2.30",
        "sustained_download",
        "active",
      ),
      makeMultiPeerItem(104, "Lab Client D", "192.0.2.40", 52001, "active"),
      makeSustainedItem(
        105,
        "Lab Client E",
        "192.0.2.50",
        "sustained_upload",
        "active",
      ),
      makeSustainedItem(
        106,
        "Lab Client F",
        "192.0.2.60",
        "sustained_download",
        "observing",
      ),
    ];

    await page.route(`**${SUMMARY_API}`, (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(
          makeSummaryEnvelope({
            availability_state: "ready",
            active_count: 5,
            truncated: true,
            coverage: makeCoverage({
              complete: false,
              scan_partial: true,
              completeness: "partial",
              reason_codes: ["budget_candidates_exceeded"],
            }),
            items,
          }),
        ),
      }),
    );

    await page.goto(OVERVIEW_PAGE);

    const card = page.getByTestId("overview-behaviors-card");
    await expect(card).toBeVisible();
    await expect(card).toContainText("Traffic Behaviors (10m Internet)");
    await expect(card).toContainText("Neutral observation");
    await expect(card).toContainText("not alerts or application labels");
    await expect(page.getByTestId("overview-behavior-item")).toHaveCount(5);
    await expect(
      page.getByTestId("overview-behaviors-more-badge"),
    ).toContainText("+1+ more");
    await expect(
      page.getByTestId("overview-behaviors-coverage-notice"),
    ).toBeVisible();
    await expect(
      page.getByTestId("overview-behavior-reason-budget_candidates_exceeded"),
    ).toBeVisible();

    // Clicking the first entry navigates directly to /clients/101?tab=behaviors.
    await page.getByTestId("overview-behavior-item").first().click();
    await expect(page).toHaveURL(/\/clients\/101\?tab=behaviors$/);
    await expect(page.getByTestId("behaviors-header")).toBeVisible();
  });

  test("Insights renders coexistence & deduplication with destination.fanout_spike across en/zh-CN and light/dark modes", async ({
    page,
  }) => {
    const pageErrors: string[] = [];
    page.on("pageerror", (error) => pageErrors.push(error.message));

    const insightsBody = {
      schema_version: 1,
      data: [
        {
          id: "fanout-spike-192.0.2.10-window",
          category: "destination",
          code: "destination.fanout_spike",
          severity: "warning",
          time: WINDOW_TO - 10_000,
          source: "flow-history",
          affected_client: {
            id: 101,
            name: "Lab Client A",
            mac: "02:00:00:00:00:01",
            ip: "192.0.2.10",
          },
          params: {
            name: "Lab Client A",
            client: "Lab Client A",
            count: 128,
            destination_count: 128,
          },
          evidence: {
            client_ip: "192.0.2.10",
            destination_count: 128,
            window_from: WINDOW_FROM - 3_600_000,
            window_to: WINDOW_TO,
          },
        },
        {
          id: "unknown-ratio-window",
          category: "classification",
          code: "classification.unknown_ratio_high",
          severity: "warning",
          time: WINDOW_TO - 20_000,
          source: "classifier",
          affected_client: null,
          params: {
            ratio: 0.25,
            unknown_bytes: 250,
            total_bytes: 1_000,
            threshold: 0.2,
          },
          evidence: {
            ratio: 0.25,
            unknown_bytes: 250,
            total_bytes: 1_000,
          },
        },
      ],
      pagination: null,
    };

    const summaryBody = makeSummaryEnvelope({
      availability_state: "ready",
      active_count: 2,
      truncated: false,
      items: [
        makeMultiPeerItem(101, "Lab Client A", "192.0.2.10", 51413, "active"),
        makeSustainedItem(
          102,
          "Lab Client B",
          "192.0.2.20",
          "sustained_upload",
          "active",
        ),
      ],
    });

    await page.route(`**${INSIGHTS_API}?*`, (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(insightsBody),
      }),
    );
    await page.route(`**${SUMMARY_API}`, (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(summaryBody),
      }),
    );

    // 1. English + Light mode — default "all" tab keeps behaviors tucked into its own sub-tab.
    await setLocale(page, "en");
    await page.goto(INSIGHTS_PAGE);
    await setTheme(page, "light");

    await expect(page.getByTestId("insights-behaviors-section")).toHaveCount(0);
    await expect(page.getByTestId("insights-tab-behaviors")).toBeVisible();
    await expect(page.getByTestId("insights-tab-behaviors-count")).toHaveText(
      "2",
    );

    // Existing destination.fanout_spike insight card remains intact on the default tab and carries the neutral coexistence badge.
    const insightLedger = page.getByLabel("Insight evidence ledger");
    await expect(insightLedger).toContainText(
      "Client destination fanout anomaly",
    );
    await expect(
      page.getByTestId("insight-fanout-behavior-badge"),
    ).toContainText("Also observed in 10m Multi-Peer Upload behavior");

    // Existing Insight summary count stays unchanged (2 Insights, not 4).
    const insightSummary = page.getByLabel("Insight summary");
    await expect(insightSummary).toContainText("2");

    // Inspecting the fanout insight opens the side panel with the coexistence link.
    await page
      .getByRole("button", { name: /Inspect evidence for .*fanout anomaly/i })
      .click();
    await expect(
      page.getByTestId("sidepanel-fanout-coexistence"),
    ).toBeVisible();
    await expect(
      page.getByTestId("sidepanel-fanout-coexistence"),
    ).toContainText(">= 500");
    await page.keyboard.press("Escape");

    // Switching to the Traffic Behaviors sub-tab displays the full behavior section and updates ?tab=behaviors.
    await page.getByTestId("insights-tab-behaviors").click();
    await expect(page).toHaveURL(/\/insights\?tab=behaviors$/);

    const section = page.getByTestId("insights-behaviors-section");
    await expect(section).toBeVisible();
    await expect(section).toContainText("Traffic Behaviors (10m Internet)");
    await expect(section).toContainText("Neutral observation");

    // Overlapping multi_peer_upload is grouped into the coexistence banner instead of duplicated in non-overlapping rows.
    const banner = page.getByTestId("fanout-coexistence-banner");
    await expect(banner).toBeVisible();
    await expect(page.getByTestId("fanout-coexistence-item")).toHaveCount(1);
    await expect(page.getByTestId("fanout-coexistence-item")).toContainText(
      "Lab Client A",
    );
    await expect(page.getByTestId("insights-behavior-item")).toHaveCount(1);
    await expect(page.getByTestId("insights-behavior-item")).toContainText(
      "Lab Client B",
    );

    const distinction = page.getByTestId("fanout-scope-distinction-note");
    await expect(distinction).toBeVisible();
    await expect(distinction).toContainText(">= 50/100");
    await expect(distinction).toContainText(">= 500");
    await expect(distinction).toContainText("64 MiB");
    await expect(distinction).toContainText("70%");
    await expect(distinction).toContainText("50%");

    // 2. zh-CN + Dark mode — reloading preserves ?tab=behaviors sub-tab selection.
    await setLocale(page, "zh-CN");
    await page.reload();
    await setTheme(page, "dark");

    await expect(page.getByTestId("insights-tab-behaviors")).toContainText(
      "流量行为观测",
    );
    await expect(page.getByTestId("insights-behaviors-section")).toContainText(
      "流量行为观测（10 分钟 Internet）",
    );
    await expect(page.getByTestId("insights-behaviors-section")).toContainText(
      "中性观测",
    );
    await expect(page.getByTestId("fanout-coexistence-banner")).toContainText(
      "已与目标扇出异常关联分组",
    );
    await expect(
      page.getByTestId("fanout-scope-distinction-note"),
    ).toContainText("口径区分");
    await expect(
      page.getByTestId("fanout-scope-distinction-note"),
    ).toContainText(">= 50/100");
    await expect(
      page.getByTestId("fanout-scope-distinction-note"),
    ).toContainText(">= 500");

    // Switching back to "All evidence" in zh-CN shows the coexistence badge on the insight row.
    await page.getByRole("tab", { name: "全部证据" }).click();
    await expect(page.getByTestId("insights-behaviors-section")).toHaveCount(0);
    await expect(
      page.getByTestId("insight-fanout-behavior-badge"),
    ).toContainText("同时在 10 分钟多节点上传行为中观测到");

    expect(pageErrors).toEqual([]);
  });
});
