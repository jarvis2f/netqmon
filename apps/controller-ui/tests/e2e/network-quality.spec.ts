import { expect, test, type Page } from "@playwright/test";
import { login, setCollectorScenario } from "./support/session";

const PLAYWRIGHT_HOST = process.env.PLAYWRIGHT_HOST ?? "127.0.0.1";
const PLAYWRIGHT_PORT = process.env.PLAYWRIGHT_PORT ?? "3100";
const API_BASE = `http://${PLAYWRIGHT_HOST}:${PLAYWRIGHT_PORT}`;
const GATEWAY_ID = "openwrt-dev";
const PRO_LICENSE_KEY = "valid-pro-license-key";

const QUALITY_ENDPOINTS = [
  "status",
  "overview",
  "series",
  "congestion",
  "targets",
  "config",
  "clients",
  "applications",
  "interfaces",
  "events",
] as const;

const OVERVIEW_FIELDS = [
  "attempts",
  "successes",
  "timeouts",
  "latency_ms",
  "jitter_ms",
  "loss_pct",
  "availability_pct",
  "coverage_pct",
] as const;

const NEXT_TARGET = {
  id: "quality-check",
  label: "Quality Check",
  host: "198.51.100.10",
  family: "ipv4",
  method: "icmp",
  port: 0,
  path: "",
  interval_seconds: 30,
  timeout_ms: 1000,
  enabled: true,
  confirmed: true,
};

function expectOverviewMetrics(value: Record<string, unknown>) {
  for (const field of OVERVIEW_FIELDS) {
    expect(typeof value[field], `overview.${field}`).toBe("number");
  }
}

function expectEnvelope(body: {
  schema_version?: unknown;
  data?: unknown;
  truncated?: unknown;
  pagination?: unknown;
}) {
  expect(body.schema_version).toBe(1);
  expect(body).toHaveProperty("data");
  expect(body.truncated).toBe(false);
  expect(body).not.toHaveProperty("pagination");
}

function expectRowItem(rawItem: unknown, label: string) {
  const item = rawItem as Record<string, unknown>;
  expect(typeof item.id, `${label}.id`).toBe("string");
  expect(typeof item.label, `${label}.label`).toBe("string");
  expect(typeof item.method, `${label}.method`).toBe("string");
  expect(typeof item.family, `${label}.family`).toBe("string");
  expect(typeof item.path, `${label}.path`).toBe("string");
  expectOverviewMetrics(item);
}

function expectRowList(data: unknown, label: string) {
  expect(data).toBeTruthy();
  const items = (data as { items?: unknown[] }).items;
  expect(Array.isArray(items)).toBe(true);
  expect((items ?? []).length).toBeGreaterThan(0);
  for (const rawItem of items ?? []) {
    expectRowItem(rawItem, label);
  }
}

function expectEventList(data: unknown) {
  expect(data).toBeTruthy();
  const items = (data as { items?: unknown[] }).items;
  expect(Array.isArray(items)).toBe(true);
  expect((items ?? []).length).toBeGreaterThan(0);
  for (const rawItem of items ?? []) {
    const item = rawItem as Record<string, unknown>;
    expect(typeof item.id).toBe("string");
    expect(typeof item.kind).toBe("string");
    expect(["open", "closed", "uncertain"]).toContain(item.state);
    expect(Number.isInteger(item.confidence)).toBe(true);
    expect(item.confidence as number).toBeGreaterThanOrEqual(0);
    expect(item.confidence as number).toBeLessThanOrEqual(100);
    expect(typeof item.started_at_ms).toBe("number");
    expect(typeof item.updated_at_ms).toBe("number");
    expect(
      item.ended_at_ms === null || typeof item.ended_at_ms === "number",
    ).toBe(true);
    expect(typeof item.contributor_scope).toBe("string");
    expect(typeof item.path).toBe("string");
    expect(typeof item.family).toBe("string");
    expect(typeof item.direction).toBe("string");
    expect(item).toHaveProperty("evidence");
    expect(item).toHaveProperty("contributors");
  }
}

function expectQualityFailure(
  body: { error?: unknown; code?: unknown },
  code: string,
) {
  expect(body).toEqual({ error: code, code });
}

async function loginAndReset(
  page: Page,
  request: Parameters<typeof setCollectorScenario>[0],
) {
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

async function configureProMonitoring(page: Page) {
  const config = await fetchConfig(page);
  const desired = config.data.desired as Record<string, unknown>;
  const configured = await putConfig(page, {
    ...desired,
    active_enabled: true,
    deep_enabled: true,
    congestion_enabled: true,
    targets: [NEXT_TARGET],
  });
  expect(configured.status()).toBe(200);
}

test.beforeEach(async ({ request }) => {
  await setCollectorScenario(request, "live");
});

test.describe("network quality API", () => {
  test("rejects unauthenticated requests", async ({ request }) => {
    for (const endpoint of QUALITY_ENDPOINTS) {
      const response = await request.get(`${API_BASE}/api/quality/${endpoint}`);
      expect(response.status(), endpoint).toBe(401);
      expect(await response.json()).toEqual({ error: "unauthorized" });
    }

    const applicationDetail = await request.get(
      `${API_BASE}/api/quality/applications/protocol:https`,
    );
    expect(applicationDetail.status()).toBe(401);
    expect(await applicationDetail.json()).toEqual({ error: "unauthorized" });

    const eventDetail = await request.get(
      `${API_BASE}/api/quality/events/quality-event-1`,
    );
    expect(eventDetail.status()).toBe(401);
    expect(await eventDetail.json()).toEqual({ error: "unauthorized" });

    const mutation = await request.put(`${API_BASE}/api/quality/config`, {
      headers: {
        origin: API_BASE,
        "content-type": "application/json",
      },
      data: {},
    });
    expect(mutation.status()).toBe(401);
    expect(await mutation.json()).toEqual({ error: "unauthorized" });
  });

  test("requires Pro for application quality, events and application_id filters", async ({
    page,
    request,
  }) => {
    await loginAndReset(page, request);

    const status = await (
      await page.context().request.get(`${API_BASE}/api/quality/status`)
    ).json();
    expect(status.data.pro).toBe(false);
    expect(status.data.attribution_pending).toBeNull();
    expect(status.data.rule_lag_ms).toBeNull();

    for (const path of [
      "applications",
      "applications/protocol:https",
      "events",
      "events/quality-event-1",
      "congestion",
    ]) {
      const response = await page
        .context()
        .request.get(`${API_BASE}/api/quality/${path}`);
      expect(response.status(), path).toBe(403);
      expectQualityFailure(await response.json(), "quality_pro_required");
    }

    for (const endpoint of [
      "overview",
      "series",
      "clients",
      "interfaces",
      "targets",
    ]) {
      const response = await page
        .context()
        .request.get(
          `${API_BASE}/api/quality/${endpoint}?application_id=protocol:https`,
        );
      expect(response.status(), endpoint).toBe(403);
      expectQualityFailure(await response.json(), "quality_pro_required");
    }

    const basic = await page
      .context()
      .request.get(`${API_BASE}/api/quality/targets`);
    expect(basic.status()).toBe(200);

    await activatePro(page);

    const applicationsResponse = await page
      .context()
      .request.get(`${API_BASE}/api/quality/applications`);
    expect(applicationsResponse.status()).toBe(200);
    const applicationsBody = await applicationsResponse.json();
    expectEnvelope(applicationsBody);
    expectRowList(applicationsBody.data, "applications");
    expect(
      applicationsBody.data.items.some(
        (item: { id: string }) => item.id === "protocol:https",
      ),
    ).toBe(true);

    const eventsResponse = await page
      .context()
      .request.get(`${API_BASE}/api/quality/events`);
    expect(eventsResponse.status()).toBe(200);
    const eventsBody = await eventsResponse.json();
    expectEnvelope(eventsBody);
    expectEventList(eventsBody.data);

    const detailResponse = await page
      .context()
      .request.get(`${API_BASE}/api/quality/applications/protocol:https`);
    expect(detailResponse.status()).toBe(200);
    const detailBody = await detailResponse.json();
    expectEnvelope(detailBody);
    expect(detailBody.data.items).toHaveLength(1);
    expect(detailBody.data.items[0].id).toBe("protocol:https");

    const filteredResponse = await page
      .context()
      .request.get(
        `${API_BASE}/api/quality/overview?application_id=protocol:https`,
      );
    expect(filteredResponse.status()).toBe(200);
    const filteredBody = await filteredResponse.json();
    expectEnvelope(filteredBody);
    expectOverviewMetrics(filteredBody.data);
  });

  test("returns data envelopes and stable shapes for every quality endpoint", async ({
    page,
    request,
  }) => {
    await loginAndReset(page, request);
    await activatePro(page);

    const responses = new Map<string, unknown>();
    for (const endpoint of QUALITY_ENDPOINTS) {
      const response = await page
        .context()
        .request.get(`${API_BASE}/api/quality/${endpoint}`);
      expect(response.status(), endpoint).toBe(200);
      const body = await response.json();
      expectEnvelope(body);
      responses.set(endpoint, body.data);
    }

    const status = responses.get("status") as Record<string, unknown>;
    expect(status.gateway_id).toBe(GATEWAY_ID);
    expect(typeof status.status).toBe("string");
    expect(typeof status.pro).toBe("boolean");
    expect(status.pro).toBe(true);
    expect(Array.isArray(status.reason_codes)).toBe(true);
    for (const reason of status.reason_codes as unknown[]) {
      expect(typeof reason).toBe("string");
    }
    expect(
      status.last_seen_ms === null || typeof status.last_seen_ms === "number",
    ).toBe(true);
    expect(typeof status.storage_bytes).toBe("number");
    expect(
      status.dropped_windows === null ||
        typeof status.dropped_windows === "number",
    ).toBe(true);
    expect(
      status.last_report_ms === null ||
        typeof status.last_report_ms === "number",
    ).toBe(true);
    expect(typeof status.attribution_drops).toBe("number");
    expect(typeof status.physical_bytes).toBe("number");
    expect(typeof status.wal_bytes).toBe("number");
    expect(
      status.retained_days === null || typeof status.retained_days === "number",
    ).toBe(true);
    expect(
      status.sampling_level === null || Number.isInteger(status.sampling_level),
    ).toBe(true);
    expect(
      status.attribution_pending === null ||
        Number.isInteger(status.attribution_pending),
    ).toBe(true);
    expect(
      status.rule_lag_ms === null || typeof status.rule_lag_ms === "number",
    ).toBe(true);

    const overview = responses.get("overview") as Record<
      string,
      unknown
    > | null;
    expect(overview).not.toBeNull();
    expectOverviewMetrics(overview as Record<string, unknown>);
    expect(typeof overview?.latency_p50_ms).toBe("number");
    expect(typeof overview?.latency_p95_ms).toBe("number");
    expect(typeof overview?.latency_p99_ms).toBe("number");
    const phaseMs = overview?.phase_ms as Record<string, unknown>;
    for (const phase of ["dns", "connect", "tls", "ttfb", "total"]) {
      expect(typeof phaseMs?.[phase], `phase_ms.${phase}`).toBe("number");
    }

    const seriesShapes = new Map<string, unknown>();
    for (const endpoint of ["series", "congestion"] as const) {
      const series = responses.get(endpoint) as {
        points?: unknown[];
        step_ms?: unknown;
      };
      expect(typeof series.step_ms, endpoint).toBe("number");
      expect(Array.isArray(series.points), endpoint).toBe(true);
      expect((series.points ?? []).length, endpoint).toBeGreaterThan(0);
      for (const rawPoint of series.points ?? []) {
        const point = rawPoint as Record<string, unknown>;
        expect(typeof point.at_ms).toBe("number");
        expectOverviewMetrics(point);
      }
      seriesShapes.set(endpoint, series);
    }
    const series = seriesShapes.get("series") as {
      points?: Record<string, unknown>[];
      step_ms?: unknown;
    };
    const congestion = seriesShapes.get("congestion") as {
      points?: Record<string, unknown>[];
      step_ms?: unknown;
    };
    expect(Object.keys(congestion).sort()).toEqual(Object.keys(series).sort());
    expect(Object.keys(congestion.points?.[0] ?? {}).sort()).toEqual(
      Object.keys(series.points?.[0] ?? {}).sort(),
    );

    for (const listEndpoint of [
      "targets",
      "clients",
      "applications",
      "interfaces",
    ] as const) {
      expectRowList(responses.get(listEndpoint), listEndpoint);
    }
    expectEventList(responses.get("events"));

    const config = responses.get("config") as {
      desired?: Record<string, unknown>;
      effective?: Record<string, unknown>;
      ack_status?: unknown;
      reasons?: unknown;
      targets?: unknown[];
    };
    expect(typeof config.ack_status).toBe("string");
    expect(Array.isArray(config.reasons)).toBe(true);
    for (const reason of config.reasons as unknown[]) {
      expect(typeof reason).toBe("string");
    }
    expect(config.effective).toBeTruthy();
    const desired = config.desired as Record<string, unknown>;
    expect(desired).toEqual({
      enabled: true,
      passive_enabled: true,
      active_enabled: false,
      deep_enabled: false,
      retransmission_enabled: false,
      congestion_enabled: false,
      upload_bps: 0,
      download_bps: 0,
      targets: [],
    });

    const withGateway = await page
      .context()
      .request.get(`${API_BASE}/api/quality/status?gateway_id=${GATEWAY_ID}`);
    expect(withGateway.status()).toBe(200);

    const protocolApplication = await page
      .context()
      .request.get(`${API_BASE}/api/quality/applications/protocol:https`);
    expect(protocolApplication.status()).toBe(200);
    const protocolApplicationBody = await protocolApplication.json();
    expectEnvelope(protocolApplicationBody);
    expect(protocolApplicationBody.data.items).toHaveLength(1);
    expect(protocolApplicationBody.data.items[0].id).toBe("protocol:https");

    for (const uri of [
      "/api/quality/clients/protocol%3Atls",
      "/api/quality/applications/protocol%3Atls%2Fevil",
      "/api/quality/applications/protocol%3A",
    ]) {
      const response = await page.context().request.get(`${API_BASE}${uri}`);
      expect(response.status(), uri).toBe(404);
      expect(await response.json()).toEqual({
        error: "unknown API resource",
      });
    }

    const wrongGateway = await page
      .context()
      .request.get(`${API_BASE}/api/quality/status?gateway_id=other-gateway`);
    expect(wrongGateway.status()).toBe(403);
    expect(await wrongGateway.text()).toBe("");
  });

  test("returns Pro event details by id, 404 for missing events and no cross-gateway leak", async ({
    page,
    request,
  }) => {
    await loginAndReset(page, request);
    await activatePro(page);

    const listResponse = await page
      .context()
      .request.get(`${API_BASE}/api/quality/events`);
    expect(listResponse.status()).toBe(200);
    const listBody = await listResponse.json();
    expectEnvelope(listBody);
    expectEventList(listBody.data);
    const listed = listBody.data.items[0] as Record<string, unknown>;

    const detailResponse = await page
      .context()
      .request.get(
        `${API_BASE}/api/quality/events/${encodeURIComponent(String(listed.id))}?gateway_id=${GATEWAY_ID}`,
      );
    expect(detailResponse.status()).toBe(200);
    const detailBody = await detailResponse.json();
    expectEnvelope(detailBody);
    expect(Array.isArray(detailBody.data)).toBe(false);
    const detail = detailBody.data as Record<string, unknown>;
    expect(detail).not.toHaveProperty("items");
    expect(detail.id).toBe(listed.id);
    expect(detail.kind).toBe(listed.kind);
    expect(detail.state).toBe(listed.state);
    expect(detail.evidence).toEqual(listed.evidence);
    expect(detail.contributors).toEqual(listed.contributors);
    expect(detail.contributor_scope).toBe("gateway_wide");
    expect(typeof detail.updated_at_ms).toBe("number");

    const missing = await page
      .context()
      .request.get(`${API_BASE}/api/quality/events/quality-event-missing`);
    expect(missing.status()).toBe(404);
    expectQualityFailure(await missing.json(), "quality_event_not_found");

    const wrongGateway = await page
      .context()
      .request.get(
        `${API_BASE}/api/quality/events/${encodeURIComponent(String(listed.id))}?gateway_id=other-gateway`,
      );
    expect(wrongGateway.status()).toBe(403);
    expect(await wrongGateway.text()).toBe("");

    const wrongGatewayMissing = await page
      .context()
      .request.get(
        `${API_BASE}/api/quality/events/quality-event-missing?gateway_id=other-gateway`,
      );
    expect(wrongGatewayMissing.status()).toBe(403);
    expect(await wrongGatewayMissing.text()).toBe("");
  });

  test("rejects invalid quality query parameters with invalid_quality_request", async ({
    page,
    request,
  }) => {
    await loginAndReset(page, request);
    const now = Date.now();
    for (const query of [
      "unknown=1",
      "from_ms=bad",
      `from_ms=${now}&to_ms=${now}`,
      `from_ms=${now - 90 * 86_400_000 - 1_000}&to_ms=${now}`,
      `from_ms=${now - 60_000}&to_ms=${now + 400_000}`,
      "limit=0",
      "limit=101",
      "page=0",
      "points=721",
      `method=${"m".repeat(257)}`,
    ]) {
      const response = await page
        .context()
        .request.get(`${API_BASE}/api/quality/overview?${query}`);
      expect(response.status(), query).toBe(400);
      expectQualityFailure(await response.json(), "invalid_quality_request");
    }
  });

  test("returns a nullable overview and empty series while the gateway is offline", async ({
    page,
    request,
  }) => {
    await setCollectorScenario(request, "offline");
    await login(page);

    const statusResponse = await page
      .context()
      .request.get(`${API_BASE}/api/quality/status`);
    const statusBody = await statusResponse.json();
    expectEnvelope(statusBody);
    expect(statusBody.data.status).toBe("stale");

    const overviewResponse = await page
      .context()
      .request.get(`${API_BASE}/api/quality/overview`);
    const overviewBody = await overviewResponse.json();
    expectEnvelope(overviewBody);
    expect(overviewBody.data).toBeNull();

    const seriesResponse = await page
      .context()
      .request.get(`${API_BASE}/api/quality/series`);
    const seriesBody = await seriesResponse.json();
    expectEnvelope(seriesBody);
    expect(seriesBody.data.points).toEqual([]);

    const configResponse = await page
      .context()
      .request.get(`${API_BASE}/api/quality/config`);
    const configBody = await configResponse.json();
    expectEnvelope(configBody);
    expect(configBody.data.ack_status).toBe("offline");
    expect(configBody.data.reasons).toContain("gateway_offline");
  });

  test("rejects cross-origin quality config mutations", async ({
    page,
    request,
  }) => {
    await loginAndReset(page, request);

    const beforeResponse = await page
      .context()
      .request.get(`${API_BASE}/api/quality/config`);
    const before = await beforeResponse.json();
    const nextDesired = {
      ...before.data.desired,
      enabled: false,
    };

    for (const origin of [
      "https://attacker.example",
      `http://${PLAYWRIGHT_HOST}:9`,
      null,
    ]) {
      const headers: Record<string, string> = {
        "content-type": "application/json",
      };
      if (origin) headers.origin = origin;
      const response = await page
        .context()
        .request.put(`${API_BASE}/api/quality/config`, {
          headers,
          data: nextDesired,
        });
      expect(response.status(), String(origin)).toBe(403);
      expect((await response.json()).error).toBe("invalid origin");
    }

    const afterResponse = await page
      .context()
      .request.get(`${API_BASE}/api/quality/config`);
    const after = await afterResponse.json();
    expect(after.data.desired).toEqual(before.data.desired);
  });

  test("accepts a direct desired payload", async ({ page, request }) => {
    await loginAndReset(page, request);

    const configResponse = await page
      .context()
      .request.get(`${API_BASE}/api/quality/config`);
    const config = await configResponse.json();
    expectEnvelope(config);
    const desired = config.data.desired as Record<string, unknown>;

    expect(desired.enabled).toBe(true);
    expect(desired.passive_enabled).toBe(true);
    expect(desired.active_enabled).toBe(false);
    expect(desired.deep_enabled).toBe(false);
    expect(desired.retransmission_enabled).toBe(false);
    expect(desired.congestion_enabled).toBe(false);
    expect(desired.upload_bps).toBe(0);
    expect(desired.download_bps).toBe(0);

    const nextDesired = {
      ...desired,
      active_enabled: true,
      targets: [...(desired.targets as Record<string, unknown>[]), NEXT_TARGET],
    };

    const updatedResponse = await putConfig(page, nextDesired);
    expect(updatedResponse.status()).toBe(200);
    const updated = await updatedResponse.json();
    expectEnvelope(updated);
    expect(updated.data.desired).toEqual(nextDesired);
    expect(updated.data.effective).toEqual(nextDesired);

    const secondDesired = { ...nextDesired, passive_enabled: false };
    const secondResponse = await putConfig(page, secondDesired);
    expect(secondResponse.status()).toBe(200);
    const second = await secondResponse.json();
    expect(second.data.desired).toEqual(secondDesired);
  });

  test("rejects a save based on stale settings", async ({ page, request }) => {
    await loginAndReset(page, request);
    const previous = (await fetchConfig(page)).data.desired;
    const changed = { ...previous, passive_enabled: !previous.passive_enabled };
    expect((await putConfig(page, changed)).status()).toBe(200);
    const stale = await putConfig(page, { ...previous, previous });
    expect(stale.status()).toBe(409);
    expectQualityFailure(await stale.json(), "settings_changed");
    expect((await fetchConfig(page)).data.desired).toEqual(changed);
  });

  test("accepts capacity fields without Pro and returns protocol validation codes", async ({
    page,
    request,
  }) => {
    await loginAndReset(page, request);

    const config = await fetchConfig(page);
    const desired = config.data.desired as Record<string, unknown>;
    const capacity = {
      ...desired,
      upload_bps: 10_000_000,
      download_bps: 20_000_000,
    };
    const capacityResponse = await putConfig(page, capacity);
    expect(capacityResponse.status()).toBe(200);
    const capacityBody = await capacityResponse.json();
    expectEnvelope(capacityBody);
    expect(capacityBody.data.desired).toEqual(capacity);

    const invalidCases = [
      {
        desired: { ...capacity, unknown_field: true },
        status: 400,
        code: "invalid_quality_request",
      },
      {
        desired: {
          ...capacity,
          active_enabled: true,
          targets: [{ ...NEXT_TARGET, confirmed: false }],
        },
        status: 422,
        code: "invalid_target",
      },
      {
        desired: {
          ...capacity,
          targets: Array.from({ length: 9 }, (_, index) => ({
            ...NEXT_TARGET,
            id: `target-${index}`,
          })),
        },
        status: 422,
        code: "target_limit",
      },
      {
        desired: { ...capacity, congestion_enabled: true },
        status: 422,
        code: "active_targets_required",
      },
    ];
    for (const testCase of invalidCases) {
      const response = await putConfig(
        page,
        testCase.desired as Record<string, unknown>,
      );
      expect(response.status(), testCase.code).toBe(testCase.status);
      expectQualityFailure(await response.json(), testCase.code);
    }

    const latest = await fetchConfig(page);
    expect(latest.data.desired).toEqual(capacity);
  });

  test("rejects Pro field writes without a Pro license and unlocks them afterwards", async ({
    page,
    request,
  }) => {
    await loginAndReset(page, request);

    const statusBefore = await (
      await page.context().request.get(`${API_BASE}/api/quality/status`)
    ).json();
    expect(statusBefore.data.pro).toBe(false);

    const config = await fetchConfig(page);
    const desired = config.data.desired as Record<string, unknown>;
    const activeDesired = {
      ...desired,
      active_enabled: true,
      targets: [...(desired.targets as Record<string, unknown>[]), NEXT_TARGET],
    };

    const proMutations = [
      { deep_enabled: true },
      { retransmission_enabled: true },
      { congestion_enabled: true },
    ];

    for (const mutation of proMutations) {
      const response = await putConfig(page, { ...activeDesired, ...mutation });
      expect(response.status(), JSON.stringify(mutation)).toBe(403);
      expectQualityFailure(await response.json(), "quality_pro_required");
    }

    const unchanged = await fetchConfig(page);
    expect(unchanged.data.desired).toEqual(desired);

    await activatePro(page);
    const statusAfter = await (
      await page.context().request.get(`${API_BASE}/api/quality/status`)
    ).json();
    expect(statusAfter.data.pro).toBe(true);

    const unlockedDesired = {
      ...activeDesired,
      deep_enabled: true,
      retransmission_enabled: true,
      congestion_enabled: true,
      upload_bps: 10_000_000,
      download_bps: 20_000_000,
    };
    const unlocked = await putConfig(page, unlockedDesired);
    expect(unlocked.status()).toBe(200);
    const unlockedBody = await unlocked.json();
    expect(unlockedBody.data.desired).toEqual(unlockedDesired);
  });
});

test.describe("network quality page", () => {
  test("loads the /network-quality route and requests the quality API", async ({
    page,
    request,
  }) => {
    await loginAndReset(page, request);

    const qualityRequests: string[] = [];
    page.on("request", (req) => {
      const pathname = new URL(req.url()).pathname;
      if (pathname.startsWith("/api/quality/")) qualityRequests.push(pathname);
    });
    const firstQualityResponse = page.waitForResponse((res) =>
      new URL(res.url()).pathname.startsWith("/api/quality/"),
    );

    await page.goto("/network-quality");
    const response = await firstQualityResponse;
    expect(response.status()).toBe(200);
    await expect(page).toHaveURL(/\/network-quality$/);
    await expect(page.getByRole("heading", { level: 1 })).toHaveText(
      /Network Quality|网络质量|Quality|质量/i,
    );
    await expect(page.getByText("404", { exact: true })).toHaveCount(0);
    await expect(
      page.getByRole("main").getByText("OpenWrt Dev Gateway"),
    ).toBeVisible();
    await expect(
      page.getByRole("main").getByRole("status").filter({ hasText: "Healthy" }),
    ).toBeVisible();
    await expect
      .poll(() => qualityRequests.includes("/api/quality/status"))
      .toBe(true);
    await expect
      .poll(() => qualityRequests.includes("/api/quality/config"))
      .toBe(true);
  });

  test("renders the quality route in English and Simplified Chinese", async ({
    page,
    request,
  }) => {
    await loginAndReset(page, request);

    await page.goto("/network-quality");
    const heading = page.getByRole("heading", { level: 1 });
    await expect(page.locator("html")).toHaveAttribute("lang", "en");
    await expect(heading).toHaveText(/Network Quality|Quality/i);

    await page.getByRole("button", { name: "Switch language" }).first().click();
    await page.getByRole("option", { name: "简体中文" }).click();
    await expect(page.locator("html")).toHaveAttribute("lang", "zh-CN");
    await expect(heading).toHaveText(/[\u4e00-\u9fff]/);

    await page.reload();
    await expect(page.locator("html")).toHaveAttribute("lang", "zh-CN");
    await expect(heading).toHaveText(/[\u4e00-\u9fff]/);
  });

  test("shows Pro lock affordances on locked quality tabs and application quality", async ({
    page,
    request,
  }) => {
    await loginAndReset(page, request);

    const statusResponse = page.waitForResponse(
      (res) => new URL(res.url()).pathname === "/api/quality/status",
    );
    await page.goto("/network-quality");
    const statusBody = await (await statusResponse).json();
    expect(statusBody.data.pro).toBe(false);

    const main = page.getByRole("main");
    await expect(main).toBeVisible();

    for (const name of ["Applications", "Congestion", "Events"]) {
      const tab = page.getByRole("tab", { name: new RegExp(`^${name}`) });
      await expect(tab).toBeVisible();
      await expect(tab.locator('[aria-label="Pro"]')).toBeVisible();
    }

    await page.getByRole("tab", { name: /^Applications/ }).click();
    await expect(page).toHaveURL(/\/network-quality\?tab=applications$/);
    await expect(
      main.getByText(
        "Pro is required for this view. Basic client summaries and interface health remain available.",
      ),
    ).toBeVisible();

    const applicationStatus = page.waitForResponse(
      (res) => new URL(res.url()).pathname === "/api/quality/status",
    );
    await page.goto("/applications/youtube?tab=quality");
    await applicationStatus;
    await expect(
      main.getByText(
        "Pro is required for this view. Basic client summaries and interface health remain available.",
      ),
    ).toBeVisible();
    await expect(
      main.getByRole("link", { name: "Network Quality" }),
    ).toBeVisible();
  });

  test("keeps the summary and trends on the same explicit measurement source", async ({
    page,
    request,
  }) => {
    await loginAndReset(page, request);
    const requestsFor = (measurements: string) =>
      Promise.all(
        ["overview", "series"].map((resource) =>
          page.waitForRequest((req) => {
            const url = new URL(req.url());
            return (
              url.pathname === `/api/quality/${resource}` &&
              url.searchParams.get("measurements") === measurements
            );
          }),
        ),
      );
    const passive = requestsFor("passive");
    await page.goto("/network-quality");
    for (const req of await passive) {
      expect(new URL(req.url()).searchParams.get("method")).toBe("passive_tcp");
    }
    await expect(
      page.getByRole("img", { name: "Success rate", exact: true }),
    ).toBeVisible();

    const wan = requestsFor("wan");
    await page.getByRole("button", { name: "Measurement source" }).click();
    await page
      .getByRole("option", { name: "WAN availability", exact: true })
      .click();
    await wan;
    await expect(
      page.getByRole("img", { name: "WAN availability", exact: true }),
    ).toBeVisible();
    await expect(
      page.getByRole("img", { name: "Latency", exact: true }),
    ).toHaveCount(0);

    const active = requestsFor("active");
    await page.getByRole("tab", { name: /^Connectivity/ }).click();
    for (const req of await active) {
      const query = new URL(req.url()).searchParams;
      expect(query.get("target_id")).toBe("gateway");
      expect(query.get("method")).toBe("icmp");
      expect(query.get("family")).toBe("ipv4");
      expect(query.get("path")).toBe("wan");
    }
    await expect(
      page.getByRole("img", { name: "Latency", exact: true }),
    ).toBeVisible();
  });

  test("selects one path for mixed passive measurements and follows a family change", async ({
    page,
    request,
  }) => {
    await loginAndReset(page, request);
    const sources = ["ipv4", "ipv6"].map((family) => ({
      id: "",
      method: "passive_tcp",
      family,
      path: "if-2",
    }));
    await page.route("**/api/quality/overview*", (route) => {
      const params = new URL(route.request().url()).searchParams;
      const family = params.get("family");
      return route.fulfill({
        json: {
          schema_version: 1,
          truncated: false,
          data: family
            ? {
                source_status: "single",
                latency_ms: family === "ipv4" ? 11 : 29,
              }
            : { source_status: "mixed", source_options: sources },
        },
      });
    });
    const seriesFor = (family: string) =>
      page.waitForRequest((req) => {
        const url = new URL(req.url());
        return (
          url.pathname === "/api/quality/series" &&
          url.searchParams.get("family") === family &&
          url.searchParams.get("path") === "if-2" &&
          url.searchParams.get("id") === ""
        );
      });
    const first = seriesFor("ipv4");
    await page.goto("/network-quality");
    await first;
    const selector = page.getByRole("button", { name: "Observation path" });
    await expect(selector).toContainText("IPV4");
    await expect(selector).toContainText("Interface 2");
    const second = seriesFor("ipv6");
    await selector.click();
    await page.getByRole("option", { name: /IPV6/ }).click();
    await second;
    await expect(selector).toContainText("IPV6");
    await expect(page.getByText("29 ms", { exact: true })).toBeVisible();
  });

  test("labels both DNS scopes on one interface and filters by the original path", async ({
    page,
    request,
  }) => {
    await loginAndReset(page, request);
    const sources = ["client_to_router", "forwarded_dns"].map((id) => ({
      id,
      method: "passive_dns",
      family: "ipv4",
      path: "if-2",
      interface_name: "br-lan",
    }));
    await page.route("**/api/quality/overview*", (route) => {
      const params = new URL(route.request().url()).searchParams;
      return route.fulfill({
        json: {
          schema_version: 1,
          truncated: false,
          data: params.has("id")
            ? { source_status: "single" }
            : { source_status: "mixed", source_options: sources },
        },
      });
    });
    await page.goto("/network-quality");
    const selector = page.getByRole("button", { name: "Observation path" });
    await expect(selector).toContainText(
      "Queries to gateway · DNS response (passive) · IPV4 · br-lan",
    );
    await selector.click();
    const selected = page.waitForRequest((req) => {
      const url = new URL(req.url());
      return (
        url.pathname === "/api/quality/series" &&
        url.searchParams.get("id") === "forwarded_dns"
      );
    });
    await page
      .getByRole("option", { name: /Forwarded queries .*br-lan/ })
      .click();
    expect(new URL((await selected).url()).searchParams.get("path")).toBe(
      "if-2",
    );
    await expect(selector).toContainText("Forwarded queries");
  });

  test("shows one interface row and loads its link and queue details", async ({
    page,
    request,
  }) => {
    await loginAndReset(page, request);
    const grouped = page.waitForRequest(
      (req) => new URL(req.url()).pathname === "/api/quality/interfaces",
    );
    await page.goto("/network-quality");
    expect(new URL((await grouped).url()).searchParams.get("group_by")).toBe(
      "path",
    );
    const wan = page
      .getByRole("main")
      .getByRole("button", { name: "wan", exact: true });
    await expect(wan).toHaveCount(1);
    await page.getByRole("columnheader", { name: "Drops" }).hover();
    await expect(
      page.getByText(
        "Packets dropped by the link or queue during the selected period.",
      ),
    ).toBeVisible();
    await wan.click();
    const details = page.getByRole("dialog");
    await expect(
      details.getByRole("cell", { name: "Link", exact: true }),
    ).toBeVisible();
    await expect(
      details.getByRole("row", { name: /^fq_codel · 1:/ }),
    ).toBeVisible();
    await expect(
      details.getByText(/Sample generation|4294967295|noqueue/),
    ).toHaveCount(0);
  });

  test("shows only link metrics when an interface has no real queues", async ({
    page,
    request,
  }) => {
    await loginAndReset(page, request);
    await page.route("**/api/quality/interfaces*", async (route) => {
      const url = new URL(route.request().url());
      if (url.searchParams.get("group_by") === "path") return route.continue();
      expect(url.searchParams.get("group_by")).toBe("source");
      expect(url.searchParams.get("path")).toBe("wan");
      await route.fulfill({
        json: {
          schema_version: 1,
          truncated: false,
          data: {
            items: [
              {
                id: "link",
                path: "wan",
                rx_bps: 2000000,
                tx_bps: 1000000,
                drops: 0,
              },
            ],
            has_more: false,
          },
        },
      });
    });
    await page.goto("/network-quality");
    await page.getByRole("button", { name: "wan", exact: true }).click();
    const dialog = page.getByRole("dialog");
    await expect(
      dialog.getByRole("cell", { name: "Link", exact: true }),
    ).toHaveCount(1);
    await expect(
      dialog.getByRole("columnheader", {
        name: /Queue backlog|Queued packets/,
      }),
    ).toHaveCount(0);
  });

  test("explains local errors for automatic targets without reporting network loss", async ({
    page,
    request,
  }) => {
    await loginAndReset(page, request);
    const targets = [
      {
        ...NEXT_TARGET,
        id: "auto-gw",
        label: "Upstream gateway",
        host: "upstream-gateway.invalid",
      },
      {
        ...NEXT_TARGET,
        id: "auto-dns",
        label: "System DNS",
        host: "system-dns.invalid",
        method: "dns",
        port: 53,
      },
    ];
    const before = await fetchConfig(page);
    expect(
      (
        await putConfig(page, {
          ...before.data.desired,
          active_enabled: true,
          targets,
        })
      ).status(),
    ).toBe(200);
    await page.route("**/api/quality/targets*", (route) =>
      route.fulfill({
        json: {
          schema_version: 1,
          truncated: false,
          data: {
            items: targets.map(({ id, method, family }) => ({
              id,
              method,
              family,
              path: "wan",
              attempts: 0,
              results: { local_error: 3 },
            })),
          },
        },
      }),
    );
    await page.goto("/network-quality?tab=connectivity");
    await expect(page.getByText("3 local errors")).toHaveCount(2);
    await expect(page.getByText(/a unique default gateway/)).toBeVisible();
    await page.getByRole("button", { name: "System DNS", exact: true }).click();
    await expect(
      page.getByText(/a matching system DNS resolver/),
    ).toBeVisible();
    await expect(page.getByText(/a unique default gateway/)).toHaveCount(0);
  });

  for (const width of [390, 1280]) {
    test(`saves distinct Google HTTPS and TCP presets after consent at ${width}px`, async ({
      page,
      request,
    }) => {
      await page.setViewportSize({ width, height: 844 });
      await loginAndReset(page, request);
      await page.goto("/network-quality");
      await page
        .getByRole("button", { name: "Monitoring settings", exact: true })
        .click();
      const dialog = page.getByRole("dialog");
      await dialog
        .getByRole("switch", { name: "Active checks", exact: true })
        .click();
      const save = dialog.getByRole("button", { name: "Save Changes" });
      for (const method of ["HTTPS", "TCP"]) {
        await dialog
          .getByRole("button", { name: `Add Google ${method}`, exact: true })
          .click();
        const consent = dialog
          .getByRole("checkbox", { name: "I authorize checks to this target" })
          .last();
        await expect(consent).not.toBeChecked();
        await expect(save).toBeDisabled();
        await consent.check();
      }
      await save.click();
      await expect(dialog).toHaveCount(0);
      const { targets } = (await fetchConfig(page)).data.desired;
      expect(targets).toEqual(
        ["https", "tcp"].map((method) =>
          expect.objectContaining({
            label: `Google ${method.toUpperCase()}`,
            host: "www.google.com",
            method,
            port: 443,
            interval_seconds: 30,
            confirmed: true,
          }),
        ),
      );
      expect(targets[0].id).not.toBe(targets[1].id);
    });
  }

  test("saves automatic gateway and system DNS targets without an address entry", async ({
    page,
    request,
  }) => {
    await loginAndReset(page, request);
    await page.goto("/network-quality");
    await page
      .getByRole("button", { name: "Monitoring settings", exact: true })
      .click();
    const dialog = page.getByRole("dialog");
    await dialog
      .getByRole("button", { name: "Add Upstream gateway (automatic)" })
      .click();
    await dialog
      .getByRole("button", { name: "Add System DNS (automatic)" })
      .click();
    await expect(
      dialog.getByText("Upstream gateway · Automatic address"),
    ).toBeVisible();
    await expect(
      dialog.getByText("System DNS · Automatic address"),
    ).toBeVisible();
    await expect(dialog.getByLabel("Host or IP", { exact: true })).toHaveCount(
      0,
    );
    await expect(
      dialog.getByRole("button", { name: "Method", exact: true }).first(),
    ).toBeDisabled();
    await expect(dialog.getByLabel("Port", { exact: true }).last()).toHaveValue(
      "53",
    );
    const save = dialog.getByRole("button", { name: "Save Changes" });
    await expect(save).toBeDisabled();
    await dialog
      .getByRole("switch", { name: "Active checks", exact: true })
      .click();
    for (const confirmation of await dialog
      .getByRole("checkbox", { name: "I authorize checks to this target" })
      .all()) {
      await confirmation.check();
    }
    await save.click();
    await expect(dialog).toHaveCount(0);
    const saved = await fetchConfig(page);
    expect(saved.data.desired.active_enabled).toBe(true);
    expect(saved.data.desired.targets).toEqual([
      expect.objectContaining({
        host: "upstream-gateway.invalid",
        method: "icmp",
        confirmed: true,
      }),
      expect.objectContaining({
        host: "system-dns.invalid",
        method: "dns",
        port: 53,
        confirmed: true,
      }),
    ]);
  });

  test("edits monitoring settings while Pro-only fields stay locked", async ({
    page,
    request,
  }) => {
    await loginAndReset(page, request);

    const configResponse = page.waitForResponse(
      (res) => new URL(res.url()).pathname === "/api/quality/config",
    );
    await page.goto("/network-quality");
    await configResponse;

    const main = page.getByRole("main");
    const settings = main.getByRole("button", {
      name: "Monitoring settings",
    });
    await expect(settings).toBeVisible();
    await settings.click();
    const dialog = page.getByRole("dialog", { name: "Monitoring settings" });
    await expect(dialog).toBeVisible();

    for (const label of [
      "Client and application detail",
      "Retransmissions",
      "Congestion monitoring",
    ]) {
      await expect(dialog.getByRole("switch", { name: label })).toBeDisabled();
    }
    for (const label of ["Upload capacity", "Download capacity"]) {
      await expect(dialog.getByLabel(label, { exact: true })).toBeDisabled();
    }
    const activeSwitch = dialog.getByRole("switch", { name: "Active checks" });
    await expect(activeSwitch).toBeEnabled();
    await expect(dialog.getByText("· Pro").first()).toBeVisible();

    await activeSwitch.click();
    await expect(dialog.getByRole("alert")).toHaveText(
      "Confirm each enabled target before active monitoring. Congestion monitoring also needs an active target.",
    );
    const save = dialog.getByRole("button", { name: "Save Changes" });
    await expect(save).toBeDisabled();

    await dialog.getByRole("button", { name: "Add 1.1.1.1" }).click();
    await expect(save).toBeDisabled();
    const port = dialog.getByLabel("Port", { exact: true });
    await expect(port).toBeDisabled();
    await dialog.getByRole("button", { name: "Method", exact: true }).click();
    await page.getByRole("option", { name: "DNS", exact: true }).click();
    await expect(port).toBeEnabled();
    await expect(port).toHaveValue("53");
    await dialog.getByRole("button", { name: "Method", exact: true }).click();
    await page.getByRole("option", { name: "TCP", exact: true }).click();
    await expect(port).toHaveValue("443");
    const family = dialog.getByRole("button", {
      name: "Address family",
      exact: true,
    });
    await family.click();
    await page.getByRole("option", { name: "IPV6", exact: true }).click();
    await expect(family).toContainText("IPV6");
    await dialog
      .getByRole("checkbox", { name: "I authorize checks to this target" })
      .last()
      .check();
    await expect(dialog.getByRole("alert")).toHaveCount(0);
    await expect(save).toBeEnabled();

    const putResponse = page.waitForResponse(
      (res) =>
        new URL(res.url()).pathname === "/api/quality/config" &&
        res.request().method() === "PUT",
    );
    await save.click();
    expect((await putResponse).status()).toBe(200);
    await expect(dialog).toHaveCount(0);
    await expect(
      page.getByRole("main").getByText(/Gateway ACK applied/),
    ).toBeVisible();

    const saved = await fetchConfig(page);
    expect(saved.data.desired.active_enabled).toBe(true);
    const added = (
      saved.data.desired.targets as Record<string, unknown>[]
    ).find((target) => target.host === "1.1.1.1");
    expect(added).toBeTruthy();
    expect(added?.enabled).toBe(true);
    expect(added?.confirmed).toBe(true);
    expect(added?.path).toBe("");
    expect(added?.family).toBe("ipv6");
    expect(added?.method).toBe("tcp");
    expect(added?.port).toBe(443);
    expect(added?.interval_seconds).toBe(30);

    await page.getByRole("tab", { name: /^Connectivity/ }).click();
    await page.getByRole("button", { name: "Targets" }).click();
    await page.getByRole("option", { name: "1.1.1.1", exact: true }).click();
    await settings.click();
    await port.fill("8443");
    await dialog
      .getByRole("checkbox", { name: "I authorize checks to this target" })
      .check();
    await save.click();
    await expect(dialog).toHaveCount(0);
    const replaced = (await fetchConfig(page)).data.desired.targets as Record<
      string,
      unknown
    >[];
    expect(replaced).toHaveLength(1);
    expect(replaced[0].port).toBe(8443);
    expect(replaced[0].id).not.toBe(added?.id);
    await expect(page.getByRole("button", { name: "Targets" })).toHaveText(
      "1.1.1.1",
    );
  });

  test("reloads settings after a concurrent edit", async ({
    page,
    request,
  }) => {
    await loginAndReset(page, request);

    const configResponse = page.waitForResponse(
      (res) => new URL(res.url()).pathname === "/api/quality/config",
    );
    await page.goto("/network-quality");
    await configResponse;

    const before = await fetchConfig(page);
    const external = await putConfig(page, {
      ...before.data.desired,
      passive_enabled: false,
    });
    expect(external.status()).toBe(200);

    await page.getByRole("button", { name: "Monitoring settings" }).click();
    const dialog = page.getByRole("dialog", { name: "Monitoring settings" });
    await expect(dialog).toBeVisible();

    const conflictResponse = page.waitForResponse(
      (res) =>
        new URL(res.url()).pathname === "/api/quality/config" &&
        res.request().method() === "PUT",
    );
    await dialog.getByRole("button", { name: "Save Changes" }).click();
    expect((await conflictResponse).status()).toBe(409);
    await expect(dialog.getByRole("alert")).toHaveText(
      "Settings have changed. Reload to discard your edits and review the current settings.",
    );

    const reloadResponse = page.waitForResponse(
      (res) =>
        new URL(res.url()).pathname === "/api/quality/config" &&
        res.request().method() === "GET",
    );
    await dialog.getByRole("button", { name: "Reload settings" }).click();
    const reloaded = await (await reloadResponse).json();
    expect(reloaded.data.desired.passive_enabled).toBe(false);
    await expect(dialog.getByRole("alert")).toHaveCount(0);

    const save = dialog.getByRole("button", { name: "Save Changes" });
    await expect(save).toBeEnabled();
    const retryResponse = page.waitForResponse(
      (res) =>
        new URL(res.url()).pathname === "/api/quality/config" &&
        res.request().method() === "PUT",
    );
    await save.click();
    expect((await retryResponse).status()).toBe(200);
    await expect(dialog).toHaveCount(0);

    const saved = await fetchConfig(page);
    expect(saved.data.desired.passive_enabled).toBe(false);
  });

  test("explains why monitoring settings are read-only without a gateway", async ({
    page,
    request,
  }) => {
    await loginAndReset(page, request);
    await page.route("**/api/quality/**", async (route) => {
      const url = new URL(route.request().url());
      url.searchParams.delete("gateway_id");
      const response = await route.fetch({ url: url.href });
      const body = await response.json();
      if (url.pathname.endsWith("/status")) body.data.gateway_id = "";
      await route.fulfill({ response, json: body });
    });
    await page.goto("/network-quality");
    await page.getByRole("button", { name: "Monitoring settings" }).click();
    const dialog = page.getByRole("dialog", { name: "Monitoring settings" });
    await expect(dialog.getByRole("alert")).toHaveText(
      "Connect a gateway before editing monitoring settings.",
    );
    await expect(
      dialog.getByRole("button", { name: "Save Changes" }),
    ).toBeDisabled();
    await expect(
      dialog.getByRole("button", { name: "Reload settings" }),
    ).toHaveCount(0);
  });

  test("disables settings when the gateway reports a local lock", async ({
    page,
    request,
  }) => {
    await loginAndReset(page, request);

    await page.route("**/api/quality/config*", async (route) => {
      if (route.request().method() !== "GET") {
        await route.continue();
        return;
      }
      const response = await route.fetch();
      const body = await response.json();
      if (body?.data) {
        body.data = {
          ...body.data,
          reasons: ["local_operator_lock"],
        };
      }
      await route.fulfill({ response, json: body });
    });

    await page.goto("/network-quality");
    await page.getByRole("button", { name: "Monitoring settings" }).click();
    const dialog = page.getByRole("dialog", { name: "Monitoring settings" });
    await expect(dialog).toBeVisible();
    await expect(dialog.getByRole("alert")).toHaveText(
      "Settings are locked on the gateway.",
    );
    await expect(
      dialog.getByRole("button", { name: "Save Changes" }),
    ).toBeDisabled();
    await expect(
      dialog.getByRole("switch", { name: "Active checks" }),
    ).toBeDisabled();
    await expect(
      dialog.getByLabel("Upload capacity", { exact: true }),
    ).toBeDisabled();
  });

  test("renders empty observations", async ({ page, request }) => {
    await loginAndReset(page, request);
    await page.route("**/api/quality/interfaces*", (route) =>
      route.fulfill({
        json: { schema_version: 1, data: { items: [] }, truncated: false },
      }),
    );

    await page.goto("/network-quality");
    const main = page.getByRole("main");
    await expect(main).toBeVisible();
    await expect(main.getByText("No observations in this range")).toBeVisible();
  });

  test("shows offline status and a nullable overview without a load error", async ({
    page,
    request,
  }) => {
    await setCollectorScenario(request, "offline");
    await login(page);

    const statusResponse = page.waitForResponse(
      (res) => new URL(res.url()).pathname === "/api/quality/status",
    );
    await page.goto("/network-quality");
    expect((await (await statusResponse).json()).data.status).toBe("stale");

    const main = page.getByRole("main");
    await expect(main).toBeVisible();
    const reasonsBanner = main.locator("[data-quality-reasons]");
    await expect(reasonsBanner).toBeVisible();
    await expect(reasonsBanner).toContainText("Observation limits");
    await expect(reasonsBanner).toContainText("Gateway offline");
    await expect(
      main.getByText(
        "Could not refresh network quality data. Check the gateway and retry.",
      ),
    ).toHaveCount(0);
    await expect(
      main.getByRole("heading", { name: "Connectivity over time" }),
    ).toHaveCount(0);
  });

  test("renders null metric gaps in trends without dropping the chart", async ({
    page,
    request,
  }) => {
    await loginAndReset(page, request);
    const now = Date.now();
    const metric = {
      attempts: 12,
      successes: 12,
      timeouts: 0,
      latency_ms: 20,
      jitter_ms: 1.2,
      loss_pct: 0,
      availability_pct: 100,
      coverage_pct: 100,
    };
    await page.route("**/api/quality/series*", (route) =>
      route.fulfill({
        json: {
          schema_version: 1,
          data: {
            step_ms: 60_000,
            points: [
              { at_ms: now - 240_000, ...metric },
              {
                at_ms: now - 180_000,
                ...metric,
                latency_ms: null,
                jitter_ms: null,
              },
              { at_ms: now - 120_000, ...metric, latency_ms: 24 },
              {
                at_ms: now - 60_000,
                ...metric,
                latency_ms: null,
                jitter_ms: null,
              },
            ],
          },
          truncated: false,
        },
      }),
    );

    await page.goto("/network-quality");
    const main = page.getByRole("main");
    const trendHeading = main.getByRole("heading", {
      name: "Connectivity over time",
    });
    await expect(trendHeading).toBeVisible();
    const trendCard = trendHeading.locator("..").locator("..");
    const latencyLabel = trendCard.getByText("Latency", { exact: true });
    await expect(latencyLabel).toBeVisible();
    await expect(
      latencyLabel.locator("..").getByText("—", { exact: true }),
    ).toBeVisible();
    await expect(
      page.locator('main svg[role="img"][aria-label="Latency"] path'),
    ).toHaveAttribute("d", /M[^M]*M/);
  });

  test("breaks trend lines at gaps wider than step_ms and marks isolated points", async ({
    page,
    request,
  }) => {
    await loginAndReset(page, request);
    const now = Date.now();
    const metric = {
      attempts: 12,
      successes: 12,
      timeouts: 0,
      latency_ms: 20,
      jitter_ms: 1.2,
      loss_pct: 0,
      availability_pct: 100,
      coverage_pct: 100,
    };
    const stepMs = 60_000;
    await page.route("**/api/quality/series*", (route) =>
      route.fulfill({
        json: {
          schema_version: 1,
          data: {
            step_ms: stepMs,
            points: [
              { at_ms: now - 600_000, ...metric, latency_ms: 20 },
              { at_ms: now - 540_000, ...metric, latency_ms: 24 },
              { at_ms: now - 300_000, ...metric, latency_ms: 40 },
              { at_ms: now - 240_000, ...metric, latency_ms: 36 },
              { at_ms: now - 60_000, ...metric, latency_ms: 10 },
            ],
          },
          truncated: false,
        },
      }),
    );

    await page.goto("/network-quality");
    const chart = page.locator('main svg[role="img"][aria-label="Latency"]');
    await expect(chart).toBeVisible();
    const path = chart.locator("path");
    await expect(path).toHaveAttribute("d", /M[^M]*L[^M]*M/);
    const d = await path.getAttribute("d");
    expect(d?.match(/M/g)?.length).toBe(3);
    expect(d?.match(/L/g)?.length).toBe(2);
    expect(d?.match(/h-?4/g)?.length).toBe(1);
    await expect(chart.locator("circle")).toHaveCount(0);
  });

  test("renders latency percentiles and probe phases from the overview", async ({
    page,
    request,
  }) => {
    await loginAndReset(page, request);
    const overview = {
      attempts: 120,
      successes: 117,
      timeouts: 3,
      latency_ms: 21.5,
      jitter_ms: 2.4,
      loss_pct: 2.5,
      availability_pct: 97.5,
      coverage_pct: 96,
      latency_p50_ms: 18.25,
      latency_p95_ms: 42.5,
      latency_p99_ms: 88.75,
      phase_ms: {
        dns: 1.5,
        connect: 4,
        tls: 6.25,
        ttfb: 9.5,
        total: 21.75,
      },
    };
    await page.route("**/api/quality/overview*", (route) =>
      route.fulfill({
        json: {
          schema_version: 1,
          data: overview,
          truncated: false,
        },
      }),
    );

    await page.goto("/network-quality");
    const main = page.getByRole("main");
    await expect(
      main.getByRole("heading", { name: "Connectivity over time" }),
    ).toBeVisible();
    const entries = [
      ["Latency p50", "18.25 ms"],
      ["Latency p95", "42.5 ms"],
      ["Latency p99", "88.75 ms"],
      ["DNS lookup", "1.5 ms"],
      ["TCP connect", "4 ms"],
      ["TLS handshake", "6.25 ms"],
      ["Time to first byte", "9.5 ms"],
      ["Total duration", "21.75 ms"],
    ] as const;
    for (const [label, value] of entries) {
      const item = main.locator("dl > div").filter({
        has: page.locator("dt", { hasText: new RegExp(`^${label}$`) }),
      });
      await expect(item.locator("dt"), label).toHaveText(label);
      await expect(item.locator("dd"), label).toHaveText(value);
    }
  });

  test("shows an explicit unavailable message when the quality store is unavailable", async ({
    page,
    request,
  }) => {
    await loginAndReset(page, request);
    await page.route("**/api/quality/status*", (route) =>
      route.fulfill({
        json: {
          schema_version: 1,
          data: {
            gateway_id: GATEWAY_ID,
            status: "unavailable",
            pro: false,
            reason_codes: ["storage_unavailable"],
            last_seen_ms: null,
            storage_bytes: 0,
          },
          truncated: false,
        },
      }),
    );

    await page.goto("/network-quality");
    const main = page.getByRole("main");
    const alert = main.getByRole("alert");
    await expect(alert).toBeVisible();
    await expect(alert).toContainText(
      "Network quality is temporarily unavailable. Check the collector and its quality database.",
    );
    await expect(
      main.getByText(
        "Could not refresh network quality data. Check the gateway and retry.",
      ),
    ).toHaveCount(0);
    await expect(
      main.getByRole("heading", { name: "Connectivity over time" }),
    ).toHaveCount(0);
    await expect(alert.getByRole("button", { name: "Retry" })).toBeVisible();
  });

  test("renders Pro quality events, event details and empty events", async ({
    page,
    request,
  }) => {
    await loginAndReset(page, request);
    await activatePro(page);

    const config = await fetchConfig(page);
    const desired = config.data.desired as Record<string, unknown>;
    const proConfig = {
      ...desired,
      active_enabled: true,
      deep_enabled: true,
      congestion_enabled: true,
      targets: [NEXT_TARGET],
    };
    const configured = await putConfig(page, proConfig);
    expect(configured.status()).toBe(200);

    await page.goto("/network-quality?tab=events");
    const main = page.getByRole("main");
    await expect(main.getByRole("heading", { name: "Events" })).toBeVisible();
    const eventButton = main.getByRole("button", {
      name: /latency.*open/i,
    });
    await expect(eventButton).toBeVisible();
    await expect(eventButton).toContainText("Confidence 87%");
    await expect(eventButton).toContainText("Ongoing");

    await eventButton.click();
    const panel = page.getByRole("dialog");
    await expect(
      panel.getByRole("heading", { name: "High latency" }),
    ).toBeVisible();
    await expect(panel.getByText("Open", { exact: true })).toBeVisible();
    await expect(panel.getByText("Confidence")).toBeVisible();
    await expect(panel.getByText("Public HTTPS")).toBeVisible();
    await panel.getByRole("button", { name: "Close property panel" }).click();
    await expect(panel).toHaveCount(0);

    await page.route("**/api/quality/events*", (route) =>
      route.fulfill({
        json: {
          schema_version: 1,
          data: { items: [], next_cursor: null, status: null },
          truncated: false,
        },
      }),
    );
    const emptyEvents = page.waitForResponse(
      (res) => new URL(res.url()).pathname === "/api/quality/events",
    );
    await page.getByRole("tab", { name: "7d" }).click();
    await emptyEvents;
    await expect(main.getByText("No observations in this range")).toBeVisible();
    await expect(
      main.getByRole("button", { name: /latency.*open/i }),
    ).toHaveCount(0);
  });

  test("pins congestion to a probe without narrowing interface health", async ({
    page,
    request,
  }) => {
    await loginAndReset(page, request);
    await activatePro(page);

    const config = await fetchConfig(page);
    const desired = config.data.desired as Record<string, unknown>;
    const configured = await putConfig(page, {
      ...desired,
      active_enabled: true,
      congestion_enabled: true,
      targets: [NEXT_TARGET],
    });
    expect(configured.status()).toBe(200);

    const qualityRequests: Array<{
      resource: string;
      targetId: string | null;
    }> = [];
    page.on("request", (req) => {
      const url = new URL(req.url());
      if (!url.pathname.startsWith("/api/quality/")) return;
      qualityRequests.push({
        resource: url.pathname.slice("/api/quality/".length),
        targetId: url.searchParams.get("target_id"),
      });
    });

    await page.goto("/network-quality?tab=congestion");
    const targetSelect = page.getByRole("button", { name: "Targets" });
    await expect(targetSelect).toBeVisible();
    await expect
      .poll(() =>
        qualityRequests.some(
          (entry) =>
            entry.resource === "congestion" && entry.targetId === "gateway",
        ),
      )
      .toBe(true);
    await expect
      .poll(() =>
        qualityRequests.some(
          (entry) => entry.resource === "interfaces" && entry.targetId === null,
        ),
      )
      .toBe(true);
    qualityRequests.length = 0;

    const congestionRequest = page.waitForRequest((req) => {
      const url = new URL(req.url());
      return (
        url.pathname === "/api/quality/congestion" &&
        url.searchParams.get("target_id") === "quality-check"
      );
    });
    const interfacesRequest = page.waitForRequest((req) => {
      const url = new URL(req.url());
      return url.pathname === "/api/quality/interfaces";
    });
    await targetSelect.click();
    await page
      .getByRole("option", { name: NEXT_TARGET.label, exact: true })
      .click();
    await Promise.all([congestionRequest, interfacesRequest]);
    await expect
      .poll(() =>
        qualityRequests.some((entry) => entry.resource === "interfaces"),
      )
      .toBe(true);

    const congestion = qualityRequests.filter(
      (entry) => entry.resource === "congestion",
    );
    const interfaces = qualityRequests.filter(
      (entry) => entry.resource === "interfaces",
    );
    expect(congestion.length).toBeGreaterThan(0);
    expect(interfaces.length).toBeGreaterThan(0);
    expect(
      congestion.every((entry) => entry.targetId === "quality-check"),
    ).toBe(true);
    expect(interfaces.every((entry) => entry.targetId === null)).toBe(true);
    for (const entry of qualityRequests) {
      if (entry.resource === "targets") {
        expect(entry.targetId).toBe("quality-check");
      } else if (entry.resource !== "congestion") {
        expect(entry.targetId, entry.resource).toBeNull();
      }
    }
  });

  test("shows measurement details for zero and null status values", async ({
    page,
    request,
  }) => {
    await loginAndReset(page, request);
    await activatePro(page);
    const baseStatus = {
      gateway_id: GATEWAY_ID,
      status: "healthy",
      pro: true,
      reason_codes: [],
      last_seen_ms: Date.now() - 1_500,
      storage_bytes: 100,
      physical_bytes: 4_096,
      attribution_drops: 0,
      dropped_windows: 0,
      last_report_ms: Date.now() - 1_500,
      wal_bytes: 0,
      retained_days: 0,
      sampling_level: 0,
      attribution_pending: 0,
      rule_lag_ms: 0,
    };
    let statusData: Record<string, unknown> = baseStatus;
    await page.route("**/api/quality/status*", (route) =>
      route.fulfill({
        json: {
          schema_version: 1,
          data: statusData,
          truncated: false,
        },
      }),
    );

    await page.goto("/network-quality");
    const main = page.getByRole("main");
    await expect(main.getByText("OpenWrt Dev Gateway")).toBeVisible();
    await expect(
      main.getByRole("status").filter({ hasText: "Healthy" }),
    ).toBeVisible();
    await expect(main.getByText(/^Storage/)).toContainText("4.0 KB");
    await expect(main.getByRole("button", { name: "Refresh" })).toHaveCount(0);
    await expect(main.getByText(GATEWAY_ID, { exact: true })).toHaveCount(0);
    await expect(main.getByText("Measurement details")).toHaveCount(0);
    const details = main.locator("[data-quality-diagnostics]");
    await expect(details).toBeVisible();
    const diagnostic = (label: string) =>
      details.locator("dl > div").filter({
        has: page.locator("dt", {
          hasText: new RegExp(
            `^${label.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`,
          ),
        }),
      });
    for (const [label, value] of [
      ["Write-ahead log", "0 B"],
      ["History (days)", "0.00"],
      ["Sampling level", "0"],
      ["Pending attribution", "0"],
      ["Rule lag (s)", "0"],
    ] as const) {
      await expect(diagnostic(label).locator("dd"), label).toHaveText(value);
    }

    statusData = {
      ...baseStatus,
      wal_bytes: null,
      retained_days: null,
      sampling_level: null,
      attribution_pending: null,
      rule_lag_ms: null,
    };
    const refreshed = page.waitForResponse(
      (res) => new URL(res.url()).pathname === "/api/quality/status",
    );
    await page.getByRole("tab", { name: "7d" }).click();
    await refreshed;
    for (const label of [
      "Write-ahead log",
      "History (days)",
      "Sampling level",
      "Pending attribution",
      "Rule lag (s)",
    ]) {
      await expect(diagnostic(label).locator("dd"), label).toHaveText("—");
    }
  });

  test("refreshes event details by ID within the gateway scope", async ({
    page,
    request,
  }) => {
    await loginAndReset(page, request);
    await activatePro(page);
    await configureProMonitoring(page);

    const detailRequests: URL[] = [];
    await page.route(/\/api\/quality\/events\/[^/?#]+/, async (route) => {
      detailRequests.push(new URL(route.request().url()));
      const response = await route.fetch();
      const body = await response.json();
      body.data = {
        ...body.data,
        evidence: {
          latency_ms: 241.5,
          baseline_ms: 21.7,
          target_id: "public-https",
        },
        contributor_scope: "gateway_wide",
      };
      await route.fulfill({ response, json: body });
    });

    await page.goto("/network-quality?tab=events");
    const main = page.getByRole("main");
    const eventButton = main.getByRole("button", {
      name: /latency.*open/i,
    });
    await expect(eventButton).toBeVisible();
    expect(detailRequests).toHaveLength(0);

    const detailResponse = page.waitForResponse(
      (res) =>
        new URL(res.url()).pathname === "/api/quality/events/quality-event-1",
    );
    await eventButton.click();
    await detailResponse;
    const panel = page.getByRole("dialog");
    await expect(panel).toBeVisible();
    await expect(panel.getByText("241.5", { exact: true })).toBeVisible();
    await expect(panel.getByText("88.4", { exact: true })).toHaveCount(0);
    await expect(
      panel.getByText(
        "Contributors cover the entire gateway. Traffic volume alone does not establish the cause.",
      ),
    ).toBeVisible();
    expect(detailRequests).toHaveLength(1);
    expect(detailRequests[0].pathname).toBe(
      "/api/quality/events/quality-event-1",
    );
    expect([...detailRequests[0].searchParams.keys()]).toEqual(["gateway_id"]);
    expect(detailRequests[0].searchParams.get("gateway_id")).toBe(GATEWAY_ID);
  });

  test("shows denied for event details without revealing evidence", async ({
    page,
    request,
  }) => {
    await loginAndReset(page, request);
    await activatePro(page);
    await configureProMonitoring(page);
    await page.route(/\/api\/quality\/events\/[^/?#]+/, (route) =>
      route.fulfill({ status: 403, body: "" }),
    );

    await page.goto("/network-quality?tab=events");
    const main = page.getByRole("main");
    const eventButton = main.getByRole("button", {
      name: /latency.*open/i,
    });
    await expect(eventButton).toBeVisible();
    await eventButton.click();
    const panel = page.getByRole("dialog");
    await expect(panel.getByRole("alert")).toHaveText(
      "Access denied. Check your permissions and Pro entitlement.",
    );
    await expect(panel.getByText("Evidence", { exact: true })).toHaveCount(0);
    await expect(panel.getByText("Contributors", { exact: true })).toHaveCount(
      0,
    );
    await expect(panel.getByText("88.4", { exact: true })).toHaveCount(0);
    await expect(panel.getByText("Public HTTPS", { exact: true })).toHaveCount(
      0,
    );
  });

  test("renders structured congestion event details with resolved contributors", async ({
    page,
    request,
  }) => {
    await loginAndReset(page, request);
    await activatePro(page);
    await configureProMonitoring(page);

    const startedMs = Date.now() - 120_000;
    const endedMs = startedMs + 40_000;
    const congestionEvent = {
      id: "congestion-event-structured",
      kind: "latency_under_load",
      state: "closed",
      confidence: 50,
      started_at_ms: startedMs,
      updated_at_ms: endedMs,
      ended_at_ms: endedMs,
      evidence: ["high_utilization", "rtt_inflation"],
      contributors: {
        clients: [
          { id: "aa:bb:cc:dd:ee:01", bytes: 107_992_372 },
          { id: "aa:bb:cc:dd:ee:99", bytes: 2_634_269 },
        ],
        applications: [
          { id: "protocol:https", bytes: 62_808_602 },
          { id: "unknown", bytes: 11_786_376 },
        ],
      },
      contributor_scope: "gateway_wide",
      path: "br-lan",
      family: "ipv4",
      direction: "upload",
    };

    await page.route(/\/api\/quality\/events(\?|$)/, async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        json: {
          schema_version: 1,
          data: {
            items: [congestionEvent],
            next_cursor: null,
            status: "ready",
          },
          truncated: false,
        },
      });
    });

    await page.route(
      /\/api\/quality\/events\/congestion-event-structured(\?|$)/,
      async (route) => {
        await route.fulfill({
          status: 200,
          contentType: "application/json",
          json: {
            schema_version: 1,
            data: congestionEvent,
            truncated: false,
          },
        });
      },
    );

    await page.goto("/network-quality?tab=events");
    const main = page.getByRole("main");
    const eventButton = main.getByRole("button", {
      name: /Latency under load.*Closed/i,
    });
    await expect(eventButton).toBeVisible();
    await expect(eventButton).toContainText("Upload · br-lan · IPv4");
    await expect(eventButton).toContainText("High link utilization");
    await expect(eventButton).toContainText("RTT inflation");
    await expect(eventButton).toContainText("Duration 40s");
    await expect(eventButton).toContainText("50%");
    await expect(eventButton).toContainText("Office Laptop");
    await expect(eventButton).not.toContainText("latency_under_load");

    await eventButton.click();
    const panel = page.getByRole("dialog");
    await expect(panel).toBeVisible();
    await expect(
      panel.getByRole("heading", { name: "Latency under load" }),
    ).toBeVisible();
    await expect(panel).toContainText("Upload · br-lan · IPv4");
    await expect(panel).toContainText("High link utilization");
    await expect(panel).toContainText("RTT inflation");
    await expect(panel).toContainText("Top clients");
    await expect(panel).toContainText("Top applications");
    await expect(panel).toContainText("Office Laptop");
    await expect(panel).toContainText("103.0 MB");
    await expect(panel).toContainText("59.9 MB");
    await expect(panel).toContainText("11.2 MB");
    await expect(panel).not.toContainText("107992372");
    await expect(panel).not.toContainText("high_utilization");
    await expect(panel).not.toContainText("rtt_inflation");
  });

  test("renders localized observation limit reasons with drop counts", async ({
    page,
    request,
  }) => {
    await loginAndReset(page, request);
    await page.route(/\/api\/quality\/status(\?|$)/, async (route) => {
      const response = await route.fetch();
      const body = await response.json();
      body.data = {
        ...body.data,
        status: "partial",
        reason_codes: ["attribution_drop"],
        attribution_drops: 128,
      };
      await route.fulfill({ response, json: body });
    });

    await page.goto("/network-quality");
    const banner = page.getByRole("main").locator("[data-quality-reasons]");
    await expect(banner).toBeVisible();
    await expect(banner).toContainText("Attribution updates dropped");
    await expect(banner).toContainText("128 dropped");
    await expect(banner).not.toContainText("attribution_drop");
  });

  test("does not request Pro quality endpoints in Community edition", async ({
    page,
    request,
  }) => {
    await loginAndReset(page, request);
    const qualityRequests: string[] = [];
    page.on("request", (req) => {
      const url = new URL(req.url());
      if (url.pathname.startsWith("/api/quality/")) {
        qualityRequests.push(url.pathname);
      }
    });

    for (const tab of ["congestion", "events", "applications"]) {
      await page.goto(`/network-quality?tab=${tab}`);
      await expect(
        page
          .getByRole("main")
          .getByText(
            "Pro is required for this view. Basic client summaries and interface health remain available.",
          ),
      ).toBeVisible();
    }

    expect(
      qualityRequests.filter(
        (path) =>
          path === "/api/quality/congestion" ||
          path === "/api/quality/events" ||
          path.startsWith("/api/quality/events/") ||
          path === "/api/quality/applications",
      ),
    ).toEqual([]);
    expect(
      qualityRequests.every(
        (path) =>
          path === "/api/quality/status" || path === "/api/quality/config",
      ),
    ).toBe(true);

    const main = page.getByRole("main");
    const details = main.locator("[data-quality-diagnostics]");
    await expect(details).toBeVisible();
    await expect(details.locator("dt")).toHaveText([
      "Write-ahead log",
      "History (days)",
      "Sampling level",
    ]);
    await expect(details.getByText("Pending attribution")).toHaveCount(0);
    await expect(details.getByText("Rule lag (s)")).toHaveCount(0);
  });

  test("stays usable on mobile without horizontal page overflow", async ({
    page,
    request,
  }) => {
    await page.setViewportSize({ width: 375, height: 667 });
    await loginAndReset(page, request);

    const qualityResponse = page.waitForResponse((res) =>
      new URL(res.url()).pathname.startsWith("/api/quality/"),
    );
    await page.goto("/network-quality");
    await qualityResponse;
    await expect(page.locator("header h1")).toHaveText("Network Quality");
    const main = page.getByRole("main");
    await expect(main).toBeVisible();
    await expect(
      main.getByRole("heading", { name: "Connectivity over time" }),
    ).toBeVisible();
    await expect(main.getByText("OpenWrt Dev Gateway")).toBeVisible();
    await expect(
      main.getByRole("status").filter({ hasText: "Healthy" }),
    ).toBeVisible();

    await page.getByRole("button", { name: "Open navigation menu" }).click();
    const mobileNav = page.getByRole("dialog", { name: "Mobile navigation" });
    await expect(mobileNav).toBeVisible();
    const activeLink = mobileNav.getByRole("link", { name: "Network Quality" });
    await expect(activeLink).toBeVisible();
    await expect(activeLink).toHaveClass(/text-accent/);
    await mobileNav
      .getByRole("button", { name: "Close navigation menu" })
      .click();
    await expect(mobileNav).toHaveCount(0);
    await page.waitForTimeout(500);

    const hasHorizontalOverflow = await page.evaluate(
      () =>
        document.documentElement.scrollWidth >
        document.documentElement.clientWidth,
    );
    expect(hasHorizontalOverflow).toBe(false);
  });

  test("aggregates composite interface rows and enriches targets, clients and applications", async ({
    page,
    request,
  }) => {
    await loginAndReset(page, request);
    await activatePro(page);

    const before = await fetchConfig(page);
    const desired = before.data.desired as Record<string, unknown>;
    const updated = await putConfig(page, {
      ...desired,
      enabled: true,
      passive_enabled: true,
      active_enabled: true,
      deep_enabled: true,
      targets: [
        {
          id: "a1b2c3d4e5f60718293a4b5c6d7e8f90",
          label: "Cloudflare DNS",
          host: "1.1.1.1",
          family: "ipv4",
          method: "tcp",
          port: 443,
          path: "",
          interval_seconds: 30,
          timeout_ms: 2000,
          enabled: true,
          confirmed: true,
        },
      ],
    });
    expect(updated.status()).toBe(200);

    await page.route("**/api/quality/interfaces*", (route) => {
      const query = new URL(route.request().url()).searchParams;
      expect(query.get("group_by")).toBe("path");
      return route.fulfill({
        json: {
          schema_version: 1,
          data: {
            items: [
              {
                id: "br-lan",
                label: "br-lan",
                method: "netlink",
                family: "",
                path: "br-lan",
                rx_bps: 2_400_000,
                tx_bps: 1_850_000,
                drops: 1857,
              },
            ],
          },
          truncated: false,
        },
      });
    });

    await page.goto("/network-quality");
    const main = page.getByRole("main");
    await expect(main.getByText("OpenWrt Dev Gateway")).toBeVisible();

    // The interface summary uses the collector’s grouped row.
    const rows = main.locator("tbody tr");
    await expect(rows).toHaveCount(1);
    await expect(rows.first()).toContainText("br-lan");
    await expect(rows.first()).toContainText("1,857");
    await expect(rows.first()).not.toContainText("4294967295");

    // Connectivity tab shows target label, host:port and schedule instead of raw hex ID
    await page.route("**/api/quality/targets*", (route) =>
      route.fulfill({
        json: {
          schema_version: 1,
          data: {
            items: [
              {
                id: "a1b2c3d4e5f60718293a4b5c6d7e8f90",
                label: "a1b2c3d4e5f60718293a4b5c6d7e8f90",
                method: "tcp",
                family: "ipv4",
                path: "",
                latency_ms: 14.2,
                jitter_ms: 1.1,
                loss_pct: 0,
                availability_pct: 100,
                coverage_pct: 100,
                attempts: 100,
                successes: 100,
                timeouts: 0,
              },
            ],
          },
          truncated: false,
        },
      }),
    );

    await page.getByRole("tab", { name: /^Connectivity/ }).click();
    const targetRow = main.locator("tbody tr").first();
    await expect(targetRow).toContainText("Cloudflare DNS");
    await expect(targetRow).toContainText("1.1.1.1:443");
    await expect(targetRow).toContainText("Every 30s");
    await expect(targetRow).not.toContainText(
      "a1b2c3d4e5f60718293a4b5c6d7e8f90",
    );

    // Bandwidth unit selector in Monitoring settings converts Mbps/Gbps cleanly to bps
    await main.getByRole("button", { name: "Monitoring settings" }).click();
    const dialog = page.getByRole("dialog", { name: "Monitoring settings" });
    await expect(dialog).toBeVisible();
    const uploadInput = dialog.getByLabel("Upload capacity", { exact: true });
    const downloadInput = dialog.getByLabel("Download capacity", {
      exact: true,
    });
    await uploadInput.fill("50");
    await downloadInput.fill("1.5");
    await dialog
      .getByRole("button", { name: "Download capacity unit", exact: true })
      .click();
    await page.getByRole("option", { name: "Gbps", exact: true }).click();
    const putBandwidth = page.waitForResponse(
      (res) =>
        new URL(res.url()).pathname === "/api/quality/config" &&
        res.request().method() === "PUT",
    );
    await dialog.getByRole("button", { name: "Save Changes" }).click();
    expect((await putBandwidth).status()).toBe(200);
    const savedBandwidth = await fetchConfig(page);
    expect(savedBandwidth.data.desired.upload_bps).toBe(50_000_000);
    expect(savedBandwidth.data.desired.download_bps).toBe(1_500_000_000);
  });
});
