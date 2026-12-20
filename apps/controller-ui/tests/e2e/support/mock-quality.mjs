import { isIP } from "node:net";

function json(response, status, body, headers = {}) {
  response.writeHead(status, {
    "content-type": "application/json",
    ...headers,
  });
  response.end(JSON.stringify(body));
}

function envelope(data) {
  return { schema_version: 1, data, truncated: false };
}

function failure(response, status, code, headers = {}) {
  json(response, status, { error: code, code }, headers);
}

function empty(response, status) {
  response.writeHead(status);
  response.end();
}

function textBody(request) {
  return new Promise((resolve, reject) => {
    let body = "";
    request.setEncoding("utf8");
    request.on("data", (chunk) => {
      body += chunk;
    });
    request.on("end", () => resolve(body));
    request.on("error", reject);
  });
}

function clone(value) {
  return JSON.parse(JSON.stringify(value));
}

function headerValue(value) {
  return Array.isArray(value) ? value[0] : value;
}

function byteLength(value) {
  return Buffer.byteLength(value, "utf8");
}

function overviewMetrics(seed = 0) {
  const attempts = 120 + (seed % 6) * 24;
  const timeouts = 2 + (seed % 3);
  const successes = attempts - timeouts;
  const latency = 18.4 + (seed % 7) * 3.25;
  const round = (value, digits) => Number(value.toFixed(digits));
  return {
    sample_count: attempts,
    eligible_count: attempts,
    observed_count: attempts - (seed % 3),
    excluded_count: 0,
    drop_count: 0,
    results: {},
    coverage_status: "healthy",
    attempts,
    successes,
    timeouts,
    latency_ms: Number(latency.toFixed(1)),
    latency_min_ms: Number((latency * 0.5).toFixed(1)),
    latency_max_ms: Number((latency * 2.8).toFixed(1)),
    jitter_ms: Number((2.1 + (seed % 5) * 0.65).toFixed(1)),
    loss_pct: Number(((timeouts / attempts) * 100).toFixed(2)),
    availability_pct: Number(((successes / attempts) * 100).toFixed(2)),
    coverage_pct: Number((94.5 + (seed % 4) * 0.9).toFixed(1)),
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
    rx_bps: null,
    tx_bps: null,
    drops: null,
    backlog_bytes: null,
    qlen: null,
    retransmission_pct: null,
    utilization_pct: null,
  };
}

function interfaceMetrics(seed = 0) {
  return {
    ...overviewMetrics(seed),
    rx_bps: 1_200_000 + seed * 25_000,
    tx_bps: 280_000 + seed * 12_500,
    drops: seed,
    backlog_bytes: 2048 + seed * 512,
    qlen: seed + 1,
    utilization_pct: Number((6.5 + seed * 1.25).toFixed(1)),
  };
}

function defaultDesired(pro = false) {
  if (pro) {
    return {
      enabled: true,
      passive_enabled: true,
      active_enabled: true,
      deep_enabled: true,
      retransmission_enabled: true,
      congestion_enabled: true,
      upload_bps: 50_000_000,
      download_bps: 500_000_000,
      targets: [
        {
          id: "cloudflare-dns",
          label: "Cloudflare DNS",
          host: "1.1.1.1",
          family: "ipv4",
          method: "icmp",
          port: 0,
          path: "wan",
          interval_seconds: 5,
          timeout_ms: 2000,
          enabled: true,
          confirmed: true,
        },
        {
          id: "google-dns",
          label: "Google DNS",
          host: "8.8.8.8",
          family: "ipv4",
          method: "dns",
          port: 53,
          path: "wan",
          interval_seconds: 30,
          timeout_ms: 2000,
          enabled: true,
          confirmed: true,
        },
        {
          id: "public-https",
          label: "Public HTTPS",
          host: "example.com",
          family: "ipv4",
          method: "https",
          port: 443,
          path: "",
          interval_seconds: 30,
          timeout_ms: 2000,
          enabled: true,
          confirmed: true,
        },
      ],
    };
  }
  return {
    enabled: true,
    passive_enabled: true,
    active_enabled: false,
    deep_enabled: false,
    retransmission_enabled: false,
    congestion_enabled: false,
    upload_bps: 0,
    download_bps: 0,
    targets: [],
  };
}

export function createQualityState({ pro = false } = {}) {
  const desired = defaultDesired(pro);
  return {
    config_epoch: "00000000-0000-4000-8000-000000000001",
    revision: pro ? 1 : 0,
    desired,
    effective: clone(desired),
  };
}

function isPro(state) {
  return state.license?.edition === "pro" && state.license?.activated === true;
}

function parseRevisionHeader(value) {
  const raw = headerValue(value);
  if (typeof raw !== "string") return null;
  const normalized = raw.replace(/^"+|"+$/g, "");
  return /^\d+$/.test(normalized) ? normalized : null;
}

function expectedRevision(request) {
  const ifMatch = headerValue(request.headers["if-match"]);
  const selected =
    ifMatch !== undefined
      ? ifMatch
      : headerValue(request.headers["x-expected-quality-revision"]);
  if (selected === undefined) return null;
  return parseRevisionHeader(selected);
}

const BOOLEAN_FIELDS = [
  "enabled",
  "passive_enabled",
  "active_enabled",
  "deep_enabled",
  "retransmission_enabled",
  "congestion_enabled",
];

const DESIRED_FIELDS = new Set([
  ...BOOLEAN_FIELDS,
  "upload_bps",
  "download_bps",
  "targets",
]);

const TARGET_FIELDS = new Set([
  "id",
  "label",
  "host",
  "family",
  "method",
  "port",
  "path",
  "interval_seconds",
  "timeout_ms",
  "enabled",
  "confirmed",
]);

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isUint(value) {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function normalizeTarget(target) {
  if (!isPlainObject(target)) return null;
  const raw = { ...target };
  if (raw.path === null) delete raw.path;
  if (!Object.keys(raw).every((key) => TARGET_FIELDS.has(key))) return null;
  const strings = {};
  for (const key of ["id", "label", "host", "family", "method", "path"]) {
    if (key in raw) {
      if (typeof raw[key] !== "string") return null;
      strings[key] = raw[key];
    } else {
      strings[key] = "";
    }
  }
  const numbers = {};
  for (const key of ["port", "interval_seconds", "timeout_ms"]) {
    if (key in raw) {
      if (!isUint(raw[key])) return null;
      numbers[key] = raw[key];
    } else {
      numbers[key] = 0;
    }
  }
  const booleans = {};
  for (const key of ["enabled", "confirmed"]) {
    if (key in raw) {
      if (typeof raw[key] !== "boolean") return null;
      booleans[key] = raw[key];
    } else {
      booleans[key] = false;
    }
  }
  return { ...strings, ...numbers, ...booleans };
}

function normalizeDesired(input) {
  if (!isPlainObject(input)) return null;
  const raw = { ...input };
  for (const field of ["upload_bps", "download_bps"]) {
    if (raw[field] === null) delete raw[field];
  }
  if (!Object.keys(raw).every((key) => DESIRED_FIELDS.has(key))) return null;
  const desired = {};
  for (const field of BOOLEAN_FIELDS) {
    if (field in raw) {
      if (typeof raw[field] !== "boolean") return null;
      desired[field] = raw[field];
    } else {
      desired[field] = false;
    }
  }
  for (const field of ["upload_bps", "download_bps"]) {
    if (field in raw) {
      if (!isUint(raw[field])) return null;
      desired[field] = raw[field];
    } else {
      desired[field] = 0;
    }
  }
  if ("targets" in raw) {
    if (!Array.isArray(raw.targets)) return null;
    const targets = [];
    for (const target of raw.targets) {
      const normalized = normalizeTarget(target);
      if (!normalized) return null;
      targets.push(normalized);
    }
    desired.targets = targets;
  } else {
    desired.targets = [];
  }
  return desired;
}

function validId(value) {
  return (
    value.length > 0 && value.length <= 128 && /^[A-Za-z0-9._-]+$/.test(value)
  );
}

function hasControlCharacters(value) {
  return Array.from(value).some((char) => {
    const code = char.codePointAt(0);
    return code <= 0x1f || (code >= 0x7f && code <= 0x9f);
  });
}

function validHost(host) {
  if (!host || byteLength(host) > 253) return false;
  if (isIP(host) !== 0) return true;
  return host
    .split(".")
    .every(
      (label) =>
        label.length > 0 &&
        byteLength(label) <= 63 &&
        !label.startsWith("-") &&
        !label.endsWith("-") &&
        /^[A-Za-z0-9-]+$/.test(label),
    );
}

function validateDesired(desired) {
  if (desired.targets.length > 8) return "target_limit";
  const seen = new Set();
  for (const target of desired.targets) {
    if (
      !validId(target.id) ||
      seen.has(target.id) ||
      byteLength(target.label) > 128 ||
      hasControlCharacters(target.label) ||
      (target.host === "upstream-gateway.invalid" &&
        target.method !== "icmp") ||
      (target.host === "system-dns.invalid" &&
        (target.method !== "dns" || target.port !== 53)) ||
      !validHost(target.host) ||
      !["ipv4", "ipv6"].includes(target.family) ||
      (target.path !== "" &&
        (!validId(target.path) || byteLength(target.path) > 15)) ||
      !["icmp", "tcp", "dns", "https"].includes(target.method) ||
      (target.method !== "icmp" &&
        !(target.port >= 1 && target.port <= 65535)) ||
      target.interval_seconds < (target.method === "icmp" ? 2 : 10) ||
      target.interval_seconds > 86400 ||
      target.timeout_ms < 200 ||
      target.timeout_ms > 10000 ||
      (target.enabled && !target.confirmed)
    ) {
      return "invalid_target";
    }
    seen.add(target.id);
  }
  if (
    desired.congestion_enabled &&
    (!desired.active_enabled ||
      !desired.targets.some((target) => target.enabled && target.confirmed))
  ) {
    return "active_targets_required";
  }
  return null;
}

function statusPayload(state, gatewayId, scenario, now) {
  const offline = scenario === "offline";
  const hfo = scenario === "hfo";
  const pro = isPro(state);
  const storageBytes = offline ? 0 : 1_572_864;
  return {
    gateway_id: gatewayId,
    status: offline ? "stale" : "healthy",
    pro,
    reason_codes: offline ? ["gateway_offline"] : [],
    last_seen_ms: offline ? now - 180_000 : hfo ? now - 4_000 : now - 1_500,
    storage_bytes: storageBytes,
    attribution_drops: 0,
    dropped_windows: offline ? null : 0,
    last_report_ms: offline ? null : now - 1_500,
    physical_bytes: storageBytes,
    wal_bytes: offline ? 0 : 65_536,
    retained_days: offline ? null : 14.25,
    sampling_level: offline ? null : 2,
    attribution_pending: pro ? (offline ? 0 : 3) : null,
    rule_lag_ms: pro ? (offline ? null : 4_000) : null,
  };
}

function seriesPoints(now, scenario) {
  if (scenario === "offline") return [];
  const bucket = Math.floor(now / 60_000) * 60_000;
  return Array.from({ length: 12 }, (_, index) => ({
    at_ms: bucket - (11 - index) * 60_000,
    ...overviewMetrics(index + 1),
  }));
}

function targetItems() {
  return [
    {
      id: "gateway",
      label: "Upstream Gateway",
      method: "icmp",
      family: "ipv4",
      path: "wan",
      config_revision: "0",
      ...overviewMetrics(2),
    },
    {
      id: "public-https",
      label: "Public HTTPS",
      method: "https",
      family: "ipv4",
      path: "wan",
      config_revision: "0",
      ...overviewMetrics(4),
    },
  ];
}

function clientItems() {
  return [
    {
      id: "101",
      label: "Office Laptop",
      method: "passive",
      family: "ipv4",
      path: "",
      config_revision: "0",
      ...overviewMetrics(3),
    },
    {
      id: "102",
      label: "Living Room TV",
      method: "passive",
      family: "ipv4",
      path: "",
      config_revision: "0",
      ...overviewMetrics(5),
    },
  ];
}

function applicationItems() {
  return [
    {
      id: "protocol:https",
      label: "HTTPS",
      method: "passive",
      family: "ipv4",
      path: "/",
      config_revision: "0",
      ...overviewMetrics(1),
    },
    {
      id: "protocol:quic",
      label: "QUIC",
      method: "passive",
      family: "ipv4",
      path: "/",
      config_revision: "0",
      ...overviewMetrics(2),
    },
    {
      id: "youtube",
      label: "YouTube",
      method: "passive",
      family: "ipv4",
      path: "/",
      config_revision: "0",
      ...overviewMetrics(4),
    },
    {
      id: "openai",
      label: "OpenAI",
      method: "passive",
      family: "ipv4",
      path: "/",
      config_revision: "0",
      ...overviewMetrics(6),
    },
  ];
}

function interfaceItems() {
  return [
    {
      id: "br-lan",
      label: "LAN Bridge",
      method: "passive",
      family: "ipv4",
      path: "br-lan",
      config_revision: "0",
      ...interfaceMetrics(2),
    },
    {
      id: "wan",
      label: "WAN Interface",
      method: "passive",
      family: "ipv4",
      path: "wan",
      config_revision: "0",
      ...interfaceMetrics(4),
    },
  ];
}

function eventItems(now) {
  return [
    {
      id: "quality-event-1",
      kind: "latency",
      state: "open",
      confidence: 87,
      started_at_ms: now - 45_000,
      updated_at_ms: now - 15_000,
      ended_at_ms: null,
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
      direction: "upload",
    },
    {
      id: "quality-event-2",
      kind: "packet_loss",
      state: "closed",
      confidence: 94,
      started_at_ms: now - 240_000,
      updated_at_ms: now - 180_000,
      ended_at_ms: now - 180_000,
      evidence: {
        loss_pct: 2.1,
        target_id: "gateway",
      },
      contributors: [],
      contributor_scope: "gateway_wide",
      path: "wan",
      family: "ipv4",
      direction: "download",
    },
  ];
}

function configPayload(state, scenario) {
  const offline = scenario === "offline";
  return {
    revision: state.quality.revision,
    config_epoch: state.quality.config_epoch,
    desired: clone(state.quality.desired),
    effective: clone(state.quality.effective),
    ack_status: offline ? "offline" : "applied",
    reasons: offline ? ["gateway_offline"] : [],
  };
}

function checkPrecondition(request, response, state) {
  const revision = expectedRevision(request);
  if (revision === null) {
    failure(response, 412, "expected_revision_required");
    return true;
  }
  if (revision !== String(state.quality.revision)) {
    failure(response, 409, "revision_conflict");
    return true;
  }
  return false;
}

function proRequired(response) {
  failure(response, 403, "quality_pro_required");
  return true;
}

function writesProFields(desired) {
  return (
    desired.deep_enabled ||
    desired.retransmission_enabled ||
    desired.congestion_enabled
  );
}

const ALLOWED_QUERY_KEYS = new Set([
  "gateway_id",
  "from_ms",
  "to_ms",
  "method",
  "target_id",
  "config_revision",
  "interface_id",
  "cursor",
  "direction",
  "state",
  "kind",
  "id",
  "path",
  "family",
  "application_id",
  "client_id",
  "group_by",
  "measurements",
  "limit",
  "page",
  "points",
]);

function queryNumber(params, key, fallback) {
  if (!params.has(key)) return fallback;
  const raw = params.get(key);
  if (raw === null || !/^\d+$/.test(raw)) return null;
  const value = Number(raw);
  return Number.isSafeInteger(value) ? value : null;
}

function validQualityQuery(params, now, resource) {
  for (const [key, value] of params.entries()) {
    if (!ALLOWED_QUERY_KEYS.has(key) || byteLength(value) > 256) return false;
  }
  if (
    params.has("group_by") &&
    params.get("group_by") !==
      { clients: "id", applications: "id", interfaces: "path" }[resource]
  ) {
    return false;
  }
  if (
    params.has("measurements") &&
    (!["overview", "series", "congestion"].includes(resource) ||
      !["active", "passive", "wan"].includes(params.get("measurements")))
  ) {
    return false;
  }
  const to = queryNumber(params, "to_ms", now);
  if (to === null) return false;
  const from = queryNumber(params, "from_ms", Math.max(0, to - 86_400_000));
  if (from === null) return false;
  if (from >= to || to - from > 90 * 86_400_000 || to > now + 300_000) {
    return false;
  }
  const limit = queryNumber(params, "limit", 100);
  if (limit === null || limit < 1 || limit > 100) return false;
  const page = queryNumber(params, "page", 1);
  if (page === null || page < 1 || page > 10_000) return false;
  const points = queryNumber(params, "points", 720);
  if (points === null || points < 1 || points > 720) return false;
  return true;
}

/**
 * Handle mock collector `/internal/quality/*` routes.
 *
 * @param {object} options
 * @param {import("node:http").IncomingMessage} options.request
 * @param {import("node:http").ServerResponse} options.response
 * @param {string} options.path
 * @param {URLSearchParams} options.params
 * @param {object} options.state
 * @param {string} options.gatewayId
 * @param {string} options.scenario
 * @param {number} options.now
 * @param {string} options.token
 * @returns {boolean}
 */
export function handleQualityInternal({
  request,
  response,
  path,
  params,
  state,
  gatewayId,
  scenario,
  now,
  token,
}) {
  if (path !== "quality" && !path.startsWith("quality/")) return false;

  if (!state.quality) {
    state.quality = createQualityState();
  }

  if (request.headers.authorization !== `Bearer ${token}`) {
    empty(response, 401);
    return true;
  }

  if (path === "quality/config" && request.method === "PUT") {
    if (checkPrecondition(request, response, state)) {
      return true;
    }
    textBody(request)
      .then((raw) => {
        let parsed;
        try {
          parsed = JSON.parse(raw);
        } catch {
          failure(response, 400, "invalid_quality_request");
          return;
        }
        const desired = normalizeDesired(parsed);
        if (!desired) {
          failure(response, 400, "invalid_quality_request");
          return;
        }
        const validation = validateDesired(desired);
        if (validation) {
          failure(response, 422, validation);
          return;
        }
        const requestedGateway = params.get("gateway_id");
        if (requestedGateway !== null && requestedGateway !== gatewayId) {
          empty(response, 403);
          return;
        }
        if (writesProFields(desired) && !isPro(state)) {
          proRequired(response);
          return;
        }
        if (JSON.stringify(desired) !== JSON.stringify(state.quality.desired)) {
          state.quality.revision += 1;
          state.quality.desired = desired;
          state.quality.effective = clone(desired);
        }
        json(response, 200, envelope(configPayload(state, scenario)));
      })
      .catch(() => {
        failure(response, 400, "invalid_quality_request");
      });
    return true;
  }

  if (request.method !== "GET") {
    empty(response, 405);
    return true;
  }

  const requestedGateway = params.get("gateway_id");
  if (requestedGateway !== null && requestedGateway !== gatewayId) {
    empty(response, 403);
    return true;
  }

  const resource =
    path === "quality" ? null : path.slice("quality/".length).split("/")[0];
  if (
    !isPro(state) &&
    (resource === "applications" ||
      resource === "events" ||
      resource === "congestion" ||
      params.has("application_id"))
  ) {
    return proRequired(response);
  }
  if (
    ![
      "overview",
      "series",
      "congestion",
      "status",
      "config",
      "events",
      "targets",
      "applications",
      "clients",
      "interfaces",
    ].includes(resource)
  ) {
    empty(response, 404);
    return true;
  }
  if (!validQualityQuery(params, now, resource)) {
    failure(response, 400, "invalid_quality_request");
    return true;
  }

  if (path === "quality/status") {
    json(
      response,
      200,
      envelope(statusPayload(state, gatewayId, scenario, now)),
    );
    return true;
  }

  if (path === "quality/overview") {
    json(
      response,
      200,
      envelope(scenario === "offline" ? null : overviewMetrics(0)),
    );
    return true;
  }

  if (path === "quality/series" || path === "quality/congestion") {
    json(
      response,
      200,
      envelope({ points: seriesPoints(now, scenario), step_ms: 60_000 }),
    );
    return true;
  }

  if (path === "quality/targets") {
    json(response, 200, envelope({ items: targetItems() }));
    return true;
  }

  if (path === "quality/clients") {
    json(response, 200, envelope({ items: clientItems() }));
    return true;
  }

  if (path === "quality/applications") {
    json(response, 200, envelope({ items: applicationItems() }));
    return true;
  }

  const detailMatch = path.match(/^quality\/(applications|clients)\/([^/]+)$/);
  if (detailMatch) {
    let id;
    try {
      id = decodeURIComponent(detailMatch[2]);
    } catch {
      id = detailMatch[2];
    }
    const items =
      detailMatch[1] === "applications" ? applicationItems() : clientItems();
    const item = items.find((entry) => entry.id === id);
    json(response, 200, envelope({ items: item ? [item] : [] }));
    return true;
  }

  if (path === "quality/interfaces") {
    const requested = params.get("path");
    const items = interfaceItems().filter(
      (item) => !requested || item.path === requested,
    );
    const byPath = params.get("group_by") === "path";
    const sources = items.flatMap((item) => [
      { ...item, id: "3-7--0-0" },
      {
        ...item,
        id: "3-7-fq_codel-1-2",
        rx_bps: null,
        tx_bps: null,
        results: { qdisc_drops: 2 },
      },
    ]);
    json(
      response,
      200,
      envelope({ items: byPath ? items : sources, has_more: false }),
    );
    return true;
  }

  const eventDetailMatch = path.match(/^quality\/events\/([^/]+)$/);
  if (eventDetailMatch) {
    let id;
    try {
      id = decodeURIComponent(eventDetailMatch[1]);
    } catch {
      id = eventDetailMatch[1];
    }
    if (!validId(id)) {
      empty(response, 404);
      return true;
    }
    const event = eventItems(now).find((entry) => entry.id === id);
    if (!event) {
      failure(response, 404, "quality_event_not_found");
      return true;
    }
    json(response, 200, envelope(event));
    return true;
  }

  if (path === "quality/events") {
    json(
      response,
      200,
      envelope({
        items: eventItems(now),
        next_cursor: null,
        status: "ready",
      }),
    );
    return true;
  }

  if (path === "quality/config") {
    json(response, 200, envelope(configPayload(state, scenario)));
    return true;
  }

  empty(response, 404);
  return true;
}
