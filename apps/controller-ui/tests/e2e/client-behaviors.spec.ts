import fs from "node:fs";
import path from "node:path";
import { expect, test, type Page, type Request } from "@playwright/test";
import { login, setCollectorScenario } from "./support/session";

const CLIENT_PAGE = "/clients/101";
const BEHAVIORS_PATH = "/api/clients/101/behaviors";
const EVIDENCE_DIR = process.env.TB32_EVIDENCE_DIR || "";

const WINDOW_FROM = Date.UTC(2026, 11, 13, 12, 0, 0);
const WINDOW_TO = WINDOW_FROM + 10 * 60_000;
const COMPUTED_AT = WINDOW_TO + 5_000;

function requestPath(request: Request) {
  return new URL(request.url()).pathname;
}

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

function makeBehaviorsEnvelope(dataOverrides: Record<string, unknown> = {}) {
  return {
    schema_version: 1,
    data: {
      contract: "client-behaviors-v1",
      availability_state: "ready",
      scope: "internet",
      window: { from_ms: WINDOW_FROM, to_ms: WINDOW_TO },
      computed_at_ms: COMPUTED_AT,
      coverage: makeCoverage(),
      truncated: false,
      items: [],
      ...dataOverrides,
    },
  };
}

function makePopulatedItems() {
  const windowBounds = { from_ms: WINDOW_FROM, to_ms: WINDOW_TO };
  const completeCov = makeCoverage();
  const staleCov = makeCoverage({
    complete: false,
    scan_partial: true,
    completeness: "stale",
    reason_codes: ["budget_candidates_exceeded"],
  });

  return [
    {
      behavior_id: "multi_peer_upload",
      state: "active",
      rule_version: "tb-v1",
      stable_group_id: "port:192.0.2.10:6:51413",
      group: {
        kind: "port",
        gateway_id: 1,
        device_id: 101,
        client_ip: "192.0.2.10",
        protocol: 6,
        client_port: 51413,
        scope: "internet",
      },
      window: windowBounds,
      consecutive_hits: 3,
      consecutive_misses: 0,
      active_since_window_end_ms: WINDOW_TO - 120_000,
      last_evaluated_window_end_ms: WINDOW_TO,
      evidence: {
        upload_bytes: 94_371_840,
        download_bytes: 12_582_912,
        active_upload_minutes: 8,
        active_download_minutes: 4,
        distinct_remote_ips: 612,
        distinct_remote_ports: 540,
        unique_sessions: 780,
        bidirectional_peers: 84,
        top10_peer_upload_bytes: 18_874_368,
        unknown_bytes: 73_400_320,
      },
      coverage: completeCov,
    },
    {
      behavior_id: "sustained_upload",
      state: "observing",
      rule_version: "tb-v1",
      stable_group_id: "device",
      group: {
        kind: "device",
        gateway_id: 1,
        device_id: 101,
        scope: "internet",
      },
      window: windowBounds,
      consecutive_hits: 1,
      consecutive_misses: 0,
      active_since_window_end_ms: null,
      last_evaluated_window_end_ms: WINDOW_TO,
      evidence: {
        upload_bytes: 104_857_600,
        download_bytes: 10_485_760,
        active_upload_minutes: 9,
        active_download_minutes: 3,
        distinct_remote_ips: 42,
        distinct_remote_ports: 16,
        unique_sessions: 128,
        bidirectional_peers: 12,
        top10_peer_upload_bytes: 92_274_688,
        unknown_bytes: 15_728_640,
      },
      coverage: completeCov,
    },
    {
      behavior_id: "sustained_download",
      state: "resolved",
      rule_version: "tb-v1",
      stable_group_id: "device",
      group: {
        kind: "device",
        gateway_id: 1,
        device_id: 101,
        scope: "internet",
      },
      window: windowBounds,
      consecutive_hits: 0,
      consecutive_misses: 3,
      active_since_window_end_ms: null,
      last_evaluated_window_end_ms: WINDOW_TO,
      evidence: null,
      coverage: staleCov,
    },
  ];
}

async function captureEvidence(page: Page, filename: string) {
  if (!EVIDENCE_DIR) return;
  fs.mkdirSync(EVIDENCE_DIR, { recursive: true });
  await page.screenshot({
    path: path.join(EVIDENCE_DIR, filename),
    fullPage: true,
  });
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
  await page.waitForTimeout(250);
}

test.describe("Client Detail Behaviors Tab", () => {
  test.beforeEach(async ({ page, request }) => {
    await setCollectorScenario(request, "live");
    await login(page);
  });

  test("lazy-loads with zero query params, caches across tab switches, and aborts on rapid tab leave", async ({
    page,
  }) => {
    const behaviorRequests: string[] = [];
    const firstRequestRelease: { current: (() => void) | null } = {
      current: null,
    };
    let attempt = 0;

    await page.route(`**${BEHAVIORS_PATH}*`, async (route) => {
      behaviorRequests.push(route.request().url());
      attempt += 1;
      if (attempt === 1) {
        await new Promise<void>((resolve) => {
          firstRequestRelease.current = resolve;
          setTimeout(resolve, 1_500);
        });
      }
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(
          makeBehaviorsEnvelope({ items: makePopulatedItems() }),
        ),
      });
    });

    await page.goto(CLIENT_PAGE);
    await expect(page.getByText("Known addresses")).toBeVisible();
    // Never fetched before opening Behaviors tab.
    expect(behaviorRequests).toHaveLength(0);

    // Open Behaviors tab while response is delayed, then immediately leave to exercise AbortController.
    await page.getByRole("tab", { name: "Behaviors" }).click();
    await expect(page.getByTestId("behaviors-loading")).toBeVisible();
    await page.getByRole("tab", { name: "Overview" }).click();
    await expect(page.getByText("Known addresses")).toBeVisible();
    firstRequestRelease.current?.();

    // Return to Behaviors tab -> completes cleanly with zero query params.
    const behaviorsLoaded = page.waitForResponse(
      (response) => requestPath(response.request()) === BEHAVIORS_PATH,
    );
    await page.getByRole("tab", { name: "Behaviors" }).click();
    await behaviorsLoaded;
    await expect(
      page.getByTestId("behavior-card-multi_peer_upload"),
    ).toBeVisible();

    expect(behaviorRequests.length).toBeGreaterThanOrEqual(1);
    for (const rawUrl of behaviorRequests) {
      const parsed = new URL(rawUrl);
      expect(parsed.pathname).toBe(BEHAVIORS_PATH);
      expect(parsed.search).toBe("");
    }

    const countAfterLoad = behaviorRequests.length;
    // Switching away and back uses the cached result without refetching.
    await page.getByRole("tab", { name: "Overview" }).click();
    await page.getByRole("tab", { name: "Behaviors" }).click();
    await expect(
      page.getByTestId("behavior-card-multi_peer_upload"),
    ).toBeVisible();
    expect(behaviorRequests).toHaveLength(countAfterLoad);
  });

  test("shows scope notice for internal, tunnel, and all without refetching /behaviors", async ({
    page,
  }) => {
    const behaviorRequests: string[] = [];
    await page.route(`**${BEHAVIORS_PATH}*`, async (route) => {
      behaviorRequests.push(route.request().url());
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(
          makeBehaviorsEnvelope({ items: makePopulatedItems() }),
        ),
      });
    });

    await page.goto(`${CLIENT_PAGE}?tab=behaviors`);
    await expect(
      page.getByTestId("behavior-card-multi_peer_upload"),
    ).toBeVisible();
    expect(behaviorRequests).toHaveLength(1);
    expect(new URL(behaviorRequests[0]).search).toBe("");
    await expect(page.getByTestId("behaviors-scope-notice")).toHaveCount(0);

    for (const [currentLabel, nextLabel] of [
      ["Internet", "Internal"],
      ["Internal", "Tunnel"],
      ["Tunnel", "All"],
    ] as const) {
      await page.getByRole("button", { name: currentLabel }).click();
      await page.getByRole("option", { name: nextLabel }).click();
      const notice = page.getByTestId("behaviors-scope-notice");
      await expect(notice).toBeVisible();
      await expect(
        notice.getByText(
          "Behavior analysis currently covers Internet scope only",
        ),
      ).toBeVisible();
      // Still exactly 1 request — never refetched with a non-internet scope.
      expect(behaviorRequests).toHaveLength(1);
    }

    // Switching back to Internet hides the scope notice, still without refetching.
    await page.getByRole("button", { name: "All" }).click();
    await page.getByRole("option", { name: "Internet" }).click();
    await expect(page.getByTestId("behaviors-scope-notice")).toHaveCount(0);
    expect(behaviorRequests).toHaveLength(1);
  });

  test("handles error + retry and all availability & coverage states cleanly", async ({
    page,
  }) => {
    // 1. Error + Retry -> Ready complete-empty
    let callCount = 0;
    await page.route(`**${BEHAVIORS_PATH}*`, async (route) => {
      callCount += 1;
      if (callCount === 1) {
        await route.fulfill({
          status: 503,
          contentType: "application/json",
          body: JSON.stringify({
            schema_version: 1,
            error: {
              code: "storage_unavailable",
              message: "Simulated behavior cache error",
            },
          }),
        });
        return;
      }
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(makeBehaviorsEnvelope({ items: [] })),
      });
    });

    await page.goto(`${CLIENT_PAGE}?tab=behaviors`);
    await expect(page.getByTestId("behaviors-error")).toBeVisible();
    await expect(
      page.getByText("Simulated behavior cache error"),
    ).toBeVisible();

    await page.getByRole("button", { name: "Retry" }).click();
    await expect(
      page.getByTestId("behaviors-state-empty-complete"),
    ).toBeVisible();
    await expect(
      page.getByText(
        "No sustained or multi-peer behaviors observed in the latest completed 10-minute Internet window",
      ),
    ).toBeVisible();
    await setTheme(page, "light");
    await captureEvidence(page, "05-desktop-light-en-empty-complete.png");
    await page.unroute(`**${BEHAVIORS_PATH}*`);

    // 2. Disabled
    await page.route(`**${BEHAVIORS_PATH}*`, async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(
          makeBehaviorsEnvelope({
            availability_state: "disabled",
            window: null,
            computed_at_ms: null,
            coverage: makeCoverage({
              requested: null,
              effective: null,
              retained_from: null,
              confirmed_from: null,
              history_unconfirmed: true,
              complete: false,
              completeness: "unavailable",
              detail_loss: makeDetailLoss({ known: false, since_ms: null }),
              reason_codes: [],
            }),
          }),
        ),
      });
    });
    await page.goto(`${CLIENT_PAGE}?tab=behaviors`);
    await expect(page.getByTestId("behaviors-state-disabled")).toBeVisible();
    await expect(page.getByText("Behavior analysis is disabled")).toBeVisible();
    await page.unroute(`**${BEHAVIORS_PATH}*`);

    // 3. Unsupported backend
    await page.route(`**${BEHAVIORS_PATH}*`, async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(
          makeBehaviorsEnvelope({
            availability_state: "unsupported_backend",
            window: null,
            computed_at_ms: null,
            coverage: makeCoverage({
              requested: null,
              effective: null,
              retained_from: null,
              confirmed_from: null,
              history_unconfirmed: true,
              complete: false,
              completeness: "unavailable",
              detail_loss: makeDetailLoss({ known: false, since_ms: null }),
              reason_codes: ["unsupported_backend"],
            }),
          }),
        ),
      });
    });
    await page.goto(`${CLIENT_PAGE}?tab=behaviors`);
    await expect(page.getByTestId("behaviors-state-unsupported")).toBeVisible();
    await expect(
      page.getByText(
        "Behavior analysis is not supported on this storage backend",
      ),
    ).toBeVisible();
    await page.unroute(`**${BEHAVIORS_PATH}*`);

    // 4. Not ready (warmup)
    await page.route(`**${BEHAVIORS_PATH}*`, async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(
          makeBehaviorsEnvelope({
            availability_state: "not_ready",
            coverage: makeCoverage({
              complete: false,
              history_unconfirmed: true,
              scan_partial: true,
              completeness: "partial",
              reason_codes: ["not_ready"],
            }),
          }),
        ),
      });
    });
    await page.goto(`${CLIENT_PAGE}?tab=behaviors`);
    await expect(page.getByTestId("behaviors-state-not-ready")).toBeVisible();
    await expect(
      page.getByText(
        "Waiting for 10 complete minutes of Internet observations after startup",
      ),
    ).toBeVisible();
    await page.unroute(`**${BEHAVIORS_PATH}*`);

    // 5. Ready + Partial empty (must NOT show complete-empty wording!)
    await page.route(`**${BEHAVIORS_PATH}*`, async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(
          makeBehaviorsEnvelope({
            availability_state: "ready",
            coverage: makeCoverage({
              complete: false,
              scan_partial: true,
              completeness: "partial",
              detail_loss: makeDetailLoss({
                rows: 42,
                bytes: 2_097_152,
                overlaps_window: true,
              }),
              reason_codes: [
                "budget_candidates_exceeded",
                "detail_loss_overlap",
              ],
            }),
            items: [],
          }),
        ),
      });
    });
    await page.goto(`${CLIENT_PAGE}?tab=behaviors`);
    await expect(page.getByTestId("behaviors-coverage-notice")).toBeVisible();
    await expect(
      page.getByTestId("behavior-reason-budget_candidates_exceeded"),
    ).toBeVisible();
    await expect(
      page.getByTestId("behavior-reason-detail_loss_overlap"),
    ).toBeVisible();
    await expect(
      page.getByTestId("behaviors-state-empty-incomplete"),
    ).toBeVisible();
    await expect(
      page.getByTestId("behaviors-state-empty-complete"),
    ).toHaveCount(0);
    await captureEvidence(page, "04-desktop-light-en-partial-stale.png");
    await page.unroute(`**${BEHAVIORS_PATH}*`);

    // 6. Ready + Stale lifecycle state item
    await page.route(`**${BEHAVIORS_PATH}*`, async (route) => {
      const staleCoverage = makeCoverage({
        complete: false,
        scan_partial: true,
        completeness: "stale",
        reason_codes: ["budget_candidates_exceeded"],
      });
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(
          makeBehaviorsEnvelope({
            coverage: staleCoverage,
            items: [
              {
                ...makePopulatedItems()[0],
                state: "stale",
                coverage: staleCoverage,
              },
            ],
          }),
        ),
      });
    });
    await page.goto(`${CLIENT_PAGE}?tab=behaviors`);
    const staleCard = page.getByTestId("behavior-card-multi_peer_upload");
    await expect(staleCard).toHaveAttribute("data-behavior-state", "stale");
    await expect(staleCard.getByTestId("behavior-state-badge")).toContainText(
      "Stale",
    );
  });

  test("renders populated cards, methodological disclosures, truncation, related-traffic drilldown, themes & bilingual i18n", async ({
    page,
  }) => {
    await page.route(`**${BEHAVIORS_PATH}*`, async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(
          makeBehaviorsEnvelope({
            truncated: true,
            items: makePopulatedItems(),
          }),
        ),
      });
    });

    await setTheme(page, "light");
    await page.goto(`${CLIENT_PAGE}?tab=behaviors`);

    // Cards, truncation banner, methodology disclosures
    await expect(page.getByTestId("behaviors-truncated-notice")).toBeVisible();
    await expect(
      page.getByTestId("behaviors-methodology-notice"),
    ).toBeVisible();

    const multiPeerCard = page.getByTestId("behavior-card-multi_peer_upload");
    await expect(multiPeerCard).toBeVisible();
    await expect(multiPeerCard).toHaveAttribute(
      "data-behavior-state",
      "active",
    );
    await expect(multiPeerCard.getByText("Multi-Peer Upload")).toBeVisible();
    await expect(
      multiPeerCard.getByTestId("behavior-group-meta"),
    ).toContainText("TCP");
    await expect(
      multiPeerCard.getByTestId("behavior-group-meta"),
    ).toContainText("192.0.2.10:51413");
    await expect(multiPeerCard.getByText("612", { exact: true })).toBeVisible();
    await expect(multiPeerCard.getByText("780", { exact: true })).toBeVisible();
    await expect(
      multiPeerCard.getByText("84 / 612", { exact: true }),
    ).toBeVisible();

    const sustainedUpCard = page.getByTestId("behavior-card-sustained_upload");
    await expect(sustainedUpCard).toBeVisible();
    await expect(sustainedUpCard).toHaveAttribute(
      "data-behavior-state",
      "observing",
    );
    await expect(
      sustainedUpCard.getByTestId("behavior-group-meta"),
    ).toContainText("Device scope");

    const sustainedDownCard = page.getByTestId(
      "behavior-card-sustained_download",
    );
    await expect(sustainedDownCard).toBeVisible();
    await expect(sustainedDownCard).toHaveAttribute(
      "data-behavior-state",
      "resolved",
    );
    await expect(
      sustainedDownCard.getByTestId(
        "behavior-item-coverage-sustained_download",
      ),
    ).toBeVisible();

    await captureEvidence(page, "01-desktop-light-en-active-cards.png");

    // Dark theme
    await setTheme(page, "dark");
    await captureEvidence(page, "02-desktop-dark-en-active-cards.png");

    // Switch to Simplified Chinese & non-internet scope notice
    await page.getByRole("button", { name: "Switch language" }).click();
    await page.getByRole("option", { name: "简体中文" }).click();
    await expect(page.locator("html")).toHaveAttribute("lang", "zh-CN");
    await expect(
      page.getByText("最近完成的 10 分钟 Internet 行为分析"),
    ).toBeVisible();
    await expect(multiPeerCard.getByText("多节点上传")).toBeVisible();

    // Switch scope to Internal in Chinese
    await page.getByRole("button", { name: "互联网" }).click();
    await page.getByRole("option", { name: "内部网络" }).click();
    await expect(
      page.getByText("行为分析当前仅覆盖 Internet 范围"),
    ).toBeVisible();
    await captureEvidence(
      page,
      "03-desktop-dark-zh-active-cards-scope-notice.png",
    );

    // Verify drilldown link label in Chinese and href contract (NO client_port filter!)
    const drilldownLink = multiPeerCard.getByTestId("behavior-drilldown-link");
    await expect(drilldownLink).toContainText("窗口内相关流量");
    const href = await drilldownLink.getAttribute("href");
    expect(href).toBeTruthy();
    const drilldownUrl = new URL(href!, "http://127.0.0.1");
    expect(drilldownUrl.pathname).toBe("/flows");
    expect(drilldownUrl.searchParams.get("scope")).toBe("internet");
    expect(drilldownUrl.searchParams.get("range")).toBe("custom");
    expect(drilldownUrl.searchParams.get("from")).toBe(
      new Date(WINDOW_FROM).toISOString(),
    );
    expect(drilldownUrl.searchParams.get("to")).toBe(
      new Date(WINDOW_TO).toISOString(),
    );
    expect(drilldownUrl.searchParams.get("client")).toBe("AA:BB:CC:DD:EE:01");
    expect(drilldownUrl.searchParams.has("port")).toBe(false);

    // Click drilldown link -> navigates to /flows
    await drilldownLink.click();
    await expect(page).toHaveURL(/\/flows\?/);
    await expect(page.getByRole("heading", { name: "连接流" })).toBeVisible();
  });

  test("supports desktop keyboard navigation (ArrowRight, Enter, Space)", async ({
    page,
  }) => {
    await page.route(`**${BEHAVIORS_PATH}*`, async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(
          makeBehaviorsEnvelope({ items: makePopulatedItems() }),
        ),
      });
    });

    await page.goto(CLIENT_PAGE);
    await expect(page.getByText("Known addresses")).toBeVisible();

    const overviewTab = page.getByRole("tab", { name: "Overview" });
    await overviewTab.focus();
    await expect(overviewTab).toBeFocused();

    // Move across the 6 tabs to Behaviors using End key, then activate with Enter.
    await page.keyboard.press("End");
    const behaviorsTab = page.getByRole("tab", { name: "Behaviors" });
    await expect(behaviorsTab).toBeFocused();
    await page.keyboard.press("Enter");

    await expect(behaviorsTab).toHaveAttribute("aria-selected", "true");
    await expect(
      page.getByTestId("behavior-card-multi_peer_upload"),
    ).toBeVisible();

    // ArrowLeft moves focus to Flows; ArrowRight returns to Behaviors; Space activates.
    await behaviorsTab.focus();
    await page.keyboard.press("ArrowLeft");
    await expect(page.getByRole("tab", { name: "Flows" })).toBeFocused();
    await page.keyboard.press("ArrowRight");
    await expect(behaviorsTab).toBeFocused();
    await page.keyboard.press("Space");
    await expect(behaviorsTab).toHaveAttribute("aria-selected", "true");
  });

  test("renders cleanly on touch/mobile viewport (390x844) without horizontal overflow", async ({
    browser,
    request,
    baseURL,
  }) => {
    await setCollectorScenario(request, "live");
    const context = await browser.newContext({
      baseURL,
      viewport: { width: 390, height: 844 },
      hasTouch: true,
      isMobile: true,
    });
    const page = await context.newPage();

    try {
      await login(page);
      await page.route(`**${BEHAVIORS_PATH}*`, async (route) => {
        await route.fulfill({
          status: 200,
          contentType: "application/json",
          body: JSON.stringify(
            makeBehaviorsEnvelope({ items: makePopulatedItems() }),
          ),
        });
      });

      await setTheme(page, "dark");
      await page.goto(CLIENT_PAGE);
      const behaviorsTab = page.getByRole("tab", { name: "Behaviors" });
      await behaviorsTab.scrollIntoViewIfNeeded();
      await behaviorsTab.tap();

      await expect(
        page.getByTestId("behavior-card-multi_peer_upload"),
      ).toBeVisible();

      // Switch to Chinese on mobile
      await page.getByRole("button", { name: "Switch language" }).tap();
      await page.getByRole("option", { name: "简体中文" }).tap();
      await expect(
        page.getByText("最近完成的 10 分钟 Internet 行为分析"),
      ).toBeVisible();

      // Verify main content container does not overflow horizontally on 390px viewport.
      const overflow = await page.evaluate(() => {
        const main = document.querySelector("main");
        return {
          mainScroll: main ? main.scrollWidth : 0,
          mainClient: main ? main.clientWidth : 0,
          docScroll: document.documentElement.scrollWidth,
          docClient: document.documentElement.clientWidth,
        };
      });
      expect(overflow.mainScroll).toBeLessThanOrEqual(overflow.mainClient + 1);
      expect(overflow.docScroll).toBeLessThanOrEqual(overflow.docClient + 1);

      await captureEvidence(page, "06-mobile-390x844-dark-zh.png");
    } finally {
      await context.close();
    }
  });

  test("renders last matched window features and drilldown link when latest window has no evidence", async ({
    page,
  }) => {
    const lastHitWindow = {
      from_ms: WINDOW_FROM - 180_000,
      to_ms: WINDOW_TO - 180_000,
    };
    const resolvedWithFallback = {
      ...makePopulatedItems()[2],
      last_hit_window: lastHitWindow,
      last_hit_evidence: {
        upload_bytes: 2_000_000,
        download_bytes: 835_896_469,
        active_upload_minutes: 0,
        active_download_minutes: 10,
        distinct_remote_ips: 34,
        distinct_remote_ports: 6,
        unique_sessions: 1_178,
        bidirectional_peers: 12,
        top10_peer_upload_bytes: 1_900_000,
        unknown_bytes: 12_000_000,
      },
    };

    await page.route(`**${BEHAVIORS_PATH}*`, async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(
          makeBehaviorsEnvelope({ items: [resolvedWithFallback] }),
        ),
      });
    });

    await page.goto(CLIENT_PAGE);
    await page.getByRole("tab", { name: "Behaviors" }).click();

    const card = page.getByTestId("behavior-card-sustained_download");
    await expect(card).toBeVisible();
    await expect(card.getByTestId("behavior-last-hit-notice")).toBeVisible();
    await expect(card).toContainText("1,178");

    const href = await card
      .getByTestId("behavior-drilldown-link")
      .getAttribute("href");
    expect(href).toContain(
      `from=${encodeURIComponent(new Date(lastHitWindow.from_ms).toISOString())}`,
    );
    expect(href).toContain(
      `to=${encodeURIComponent(new Date(lastHitWindow.to_ms).toISOString())}`,
    );
  });

  test("renders persisted behavior history and switches 24h/7d windows cleanly", async ({
    page,
  }) => {
    const historyWindowsRequested: string[] = [];
    const peakWindow = {
      from_ms: WINDOW_FROM - 3_600_000,
      to_ms: WINDOW_TO - 3_600_000,
    };

    await page.route(`**${BEHAVIORS_PATH}*`, async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(makeBehaviorsEnvelope({ items: [] })),
      });
    });
    await page.route("**/api/clients/101/behavior-history*", async (route) => {
      const url = new URL(route.request().url());
      const win = url.searchParams.get("window") ?? "24h";
      historyWindowsRequested.push(win);
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          schema_version: 1,
          data: {
            contract: "client-behaviors-history-v1",
            availability_state: "ready",
            scope: "internet",
            window: { from_ms: WINDOW_TO - 86_400_000, to_ms: WINDOW_TO },
            retention_days: 30,
            truncated: false,
            items:
              win === "7d"
                ? [
                    {
                      behavior_id: "sustained_download",
                      state: "resolved",
                      rule_version: "tb-v1",
                      stable_group_id: "device",
                      group: { kind: "device" },
                      started_at_ms: peakWindow.from_ms,
                      ended_at_ms: peakWindow.to_ms + 180_000,
                      active_since_window_end_ms: peakWindow.to_ms,
                      last_evaluated_window_end_ms: peakWindow.to_ms + 180_000,
                      peak_consecutive_hits: 7,
                      peak_window: peakWindow,
                      peak_evidence: {
                        upload_bytes: 1_500_000,
                        download_bytes: 900_000_000,
                        active_upload_minutes: 0,
                        active_download_minutes: 10,
                        distinct_remote_ips: 25,
                        distinct_remote_ports: 4,
                        unique_sessions: 420,
                        bidirectional_peers: 8,
                        top10_peer_upload_bytes: 1_200_000,
                        unknown_bytes: 0,
                      },
                    },
                  ]
                : [],
          },
          pagination: null,
        }),
      });
    });

    await page.goto(CLIENT_PAGE);
    await page.getByRole("tab", { name: "Behaviors" }).click();

    await expect(page.getByTestId("behavior-history-section")).toBeVisible();
    await expect(page.getByTestId("behavior-history-empty")).toBeVisible();

    await page.getByTestId("behavior-history-window-7d").click();
    const item = page.getByTestId("behavior-history-item");
    await expect(item).toBeVisible();
    await expect(item).toContainText("Peak 7 consecutive windows");

    const href = await item
      .getByTestId("behavior-history-drilldown")
      .getAttribute("href");
    expect(href).toContain(
      `from=${encodeURIComponent(new Date(peakWindow.from_ms).toISOString())}`,
    );
    expect(historyWindowsRequested).toEqual(["24h", "7d"]);
  });

  test("renders tb-v2 sustained_bidirectional and device_multi_peer_upload cards and history in en and zh-CN", async ({
    page,
    request,
  }) => {
    await setCollectorScenario(request, "live");
    await login(page);

    const win = {
      from_ms: 1_760_000_000_000,
      to_ms: 1_760_000_600_000,
    };

    await page.route(`**${BEHAVIORS_PATH}*`, async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(
          makeBehaviorsEnvelope({
            window: win,
            items: [
              {
                behavior_id: "sustained_bidirectional",
                state: "active",
                rule_version: "tb-v2",
                stable_group_id: "device",
                group: {
                  kind: "device",
                  gateway_id: 1,
                  device_id: 101,
                  scope: "internet",
                },
                window: win,
                consecutive_hits: 4,
                consecutive_misses: 0,
                active_since_window_end_ms: win.to_ms - 180_000,
                last_evaluated_window_end_ms: win.to_ms,
                evidence: {
                  upload_bytes: 80_000_000,
                  download_bytes: 95_000_000,
                  active_upload_minutes: 9,
                  active_download_minutes: 8,
                  distinct_remote_ips: 35,
                  distinct_remote_ports: 12,
                  unique_sessions: 140,
                  bidirectional_peers: 30,
                  top10_peer_upload_bytes: 70_000_000,
                  unknown_bytes: 0,
                },
                coverage: makeCoverage({ requested: win, effective: win }),
              },
              {
                behavior_id: "device_multi_peer_upload",
                state: "observing",
                rule_version: "tb-v2",
                stable_group_id: "device",
                group: {
                  kind: "device",
                  gateway_id: 1,
                  device_id: 101,
                  scope: "internet",
                },
                window: win,
                consecutive_hits: 1,
                consecutive_misses: 0,
                active_since_window_end_ms: null,
                last_evaluated_window_end_ms: win.to_ms,
                evidence: {
                  upload_bytes: 75_000_000,
                  download_bytes: 12_000_000,
                  active_upload_minutes: 6,
                  active_download_minutes: 3,
                  distinct_remote_ips: 260,
                  distinct_remote_ports: 88,
                  unique_sessions: 410,
                  bidirectional_peers: 220,
                  top10_peer_upload_bytes: 15_000_000,
                  unknown_bytes: 0,
                },
                coverage: makeCoverage({ requested: win, effective: win }),
              },
            ],
          }),
        ),
      });
    });

    await page.route("**/api/clients/101/behavior-history*", async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          data: {
            contract: "client-behaviors-history-v1",
            availability_state: "ready",
            retention_days: 30,
            window: { from_ms: win.from_ms - 86_400_000, to_ms: win.to_ms },
            truncated: false,
            items: [
              {
                behavior_id: "sustained_bidirectional",
                state: "active",
                rule_version: "tb-v2",
                stable_group_id: "device",
                group: { kind: "device" },
                started_at_ms: win.from_ms,
                ended_at_ms: null,
                active_since_window_end_ms: win.to_ms - 180_000,
                last_evaluated_window_end_ms: win.to_ms,
                peak_consecutive_hits: 4,
                peak_window: win,
                peak_evidence: {
                  upload_bytes: 80_000_000,
                  download_bytes: 95_000_000,
                  active_upload_minutes: 9,
                  active_download_minutes: 8,
                  distinct_remote_ips: 35,
                  distinct_remote_ports: 12,
                  unique_sessions: 140,
                  bidirectional_peers: 30,
                  top10_peer_upload_bytes: 70_000_000,
                  unknown_bytes: 0,
                },
              },
            ],
          },
          pagination: null,
        }),
      });
    });

    await page.goto(CLIENT_PAGE);
    await page.getByRole("tab", { name: "Behaviors" }).click();

    await expect(
      page.getByTestId("behavior-card-sustained_bidirectional"),
    ).toContainText("Sustained Bidirectional Traffic");
    await expect(
      page.getByTestId("behavior-card-device_multi_peer_upload"),
    ).toContainText("Cross-Port Multi-Peer Upload");
    await expect(page.getByTestId("behavior-history-item")).toContainText(
      "Sustained Bidirectional Traffic",
    );

    await page.getByRole("button", { name: "Switch language" }).click();
    await page.getByRole("option", { name: "简体中文" }).click();
    await expect(
      page.getByTestId("behavior-card-sustained_bidirectional"),
    ).toContainText("持续双向大流量");
    await expect(
      page.getByTestId("behavior-card-device_multi_peer_upload"),
    ).toContainText("跨端口多节点上传");
  });

  test("records interactive walkthrough video when TB32_EVIDENCE_DIR is configured", async ({
    browser,
    request,
    baseURL,
  }) => {
    test.skip(
      !EVIDENCE_DIR,
      "Set TB32_EVIDENCE_DIR to capture walkthrough video evidence",
    );
    fs.mkdirSync(EVIDENCE_DIR, { recursive: true });
    await setCollectorScenario(request, "live");

    const context = await browser.newContext({
      baseURL,
      viewport: { width: 1280, height: 800 },
      recordVideo: {
        dir: EVIDENCE_DIR,
        size: { width: 1280, height: 800 },
      },
    });
    const page = await context.newPage();
    const video = page.video();

    try {
      await login(page);
      await page.route(`**${BEHAVIORS_PATH}*`, async (route) => {
        await route.fulfill({
          status: 200,
          contentType: "application/json",
          body: JSON.stringify(
            makeBehaviorsEnvelope({
              truncated: true,
              items: makePopulatedItems(),
            }),
          ),
        });
      });

      await setTheme(page, "light");
      await page.goto(CLIENT_PAGE);
      await expect(page.getByText("Known addresses")).toBeVisible();

      // Open Behaviors tab
      await page.getByRole("tab", { name: "Behaviors" }).click();
      await expect(
        page.getByTestId("behavior-card-multi_peer_upload"),
      ).toBeVisible();

      // Trigger scope notice
      await page.getByRole("button", { name: "Internet" }).click();
      await page.getByRole("option", { name: "Internal" }).click();
      await expect(page.getByTestId("behaviors-scope-notice")).toBeVisible();

      // Switch to dark theme & Chinese
      await setTheme(page, "dark");
      await page.getByRole("button", { name: "Switch language" }).click();
      await page.getByRole("option", { name: "简体中文" }).click();
      await expect(
        page.getByText("行为分析当前仅覆盖 Internet 范围"),
      ).toBeVisible();

      // Drill down to /flows
      await page
        .getByTestId("behavior-card-multi_peer_upload")
        .getByTestId("behavior-drilldown-link")
        .click();
      await expect(page).toHaveURL(/\/flows\?/);
      await expect(page.getByRole("heading", { name: "连接流" })).toBeVisible();
    } finally {
      await context.close();
      if (video) {
        const videoPath = await video.path();
        const targetPath = path.join(EVIDENCE_DIR, "tb32-walkthrough.webm");
        if (fs.existsSync(videoPath)) {
          fs.renameSync(videoPath, targetPath);
        }
      }
    }
  });
});
