import http from "node:http";
import { createDemoState, handleDemoInternal } from "./mock-demo.mjs";
import { createQualityState, handleQualityInternal } from "./mock-quality.mjs";

const gatewayId = "openwrt-dev";
const token = "netqmon-e2e-session-token";

function json(response, status, body) {
  response.writeHead(status, { "content-type": "application/json" });
  response.end(JSON.stringify(body));
}

function envelope(data, pagination = null) {
  return { schema_version: 1, data, pagination };
}

// Echo the query budget flag so E2E runs can exercise the "results may be
// incomplete" banner without changing the default fixtures.
function shouldTruncate(request, params) {
  return (
    params.get("truncated") === "1" ||
    request.headers["x-netqmon-truncated"] === "1"
  );
}

function maybeTruncated(body, truncated) {
  return truncated ? { ...body, truncated: true } : body;
}

function associationBucket(items) {
  return items.reduce(
    (bucket, item) => {
      bucket.upload_bytes += item.upload_bytes ?? 0;
      bucket.download_bytes += item.download_bytes ?? 0;
      bucket.packets += item.packets ?? 0;
      bucket.flow_count += item.flow_count ?? 0;
      const first = item.first_seen ?? item.last_seen ?? null;
      const last = item.last_seen ?? null;
      if (first !== null)
        bucket.first_seen =
          bucket.first_seen === null
            ? first
            : Math.min(bucket.first_seen, first);
      if (last !== null)
        bucket.last_seen =
          bucket.last_seen === null ? last : Math.max(bucket.last_seen, last);
      return bucket;
    },
    {
      upload_bytes: 0,
      download_bytes: 0,
      packets: 0,
      flow_count: 0,
      first_seen: null,
      last_seen: null,
    },
  );
}

function associationGroup(
  items,
  unknown = [],
  basis = "rollup_window",
  coverageRef = "coverage.rollup",
) {
  return {
    items,
    unattributed: {
      unknown: associationBucket(unknown),
      other: associationBucket([]),
    },
    partial: false,
    truncated: false,
    total: associationBucket([...items, ...unknown]),
    total_items: items.length,
    basis,
    coverage_ref: coverageRef,
  };
}

function rollupCoverage(now) {
  return {
    basis: "rollup_window",
    requested: { from: now - 86_400_000, to: now },
    effective: { from: now - 86_400_000, to: now },
    complete: true,
    precision: null,
  };
}

function associationCoverage(now) {
  return {
    basis: "session_lifetime",
    requested: { from: now - 86_400_000, to: now },
    effective: { from: now - 86_400_000, to: now },
    retained_from: now - 86_400_000,
    retention_clipped: false,
    confirmed_from: now - 86_400_000,
    history_unconfirmed: false,
    complete: true,
    scan_partial: false,
    page_truncated: false,
    rows_decoded: 12,
    rows_matched: 12,
    parts_skipped: 0,
    detail_loss: {
      known: true,
      rows: 0,
      bytes: 0,
      first_ms: null,
      last_ms: null,
      since_ms: now - 86_400_000,
      overlaps_window: false,
    },
  };
}

function portRows(now) {
  return [
    {
      protocol: 6,
      port: 443,
      upload_bytes: 75_000_000,
      download_bytes: 904_000_000,
      packets: 21_620,
      flow_count: 17,
      first_seen: now - 80_000,
      last_seen: now - 4_000,
    },
    {
      protocol: 6,
      port: 80,
      upload_bytes: 6_000_000,
      download_bytes: 9_000_000,
      packets: 820,
      flow_count: 4,
      first_seen: now - 40_000,
      last_seen: now - 20_000,
    },
  ];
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

function applicationRows(now) {
  return [
    {
      application_id: "youtube",
      category_id: "streaming",
      organization_id: "google",
      upload_bytes: 64_000_000,
      download_bytes: 860_000_000,
      packets: 18_420,
      flow_count: 12,
      last_seen: now - 4_000,
      client_count: 2,
      confidence: 0.96,
      classifier_reason: "matched domain suffix youtube.com",
      domain_count: 3,
      destination_count: 4,
      observed_protocols: [
        { id: "quic", flows: 7 },
        { id: "https", flows: 5 },
      ],
    },
    {
      application_id: "openai",
      category_id: "ai",
      organization_id: "openai",
      upload_bytes: 11_000_000,
      download_bytes: 44_000_000,
      packets: 3_200,
      flow_count: 5,
      last_seen: now - 8_000,
      client_count: 1,
      confidence: 0.93,
      classifier_reason: "matched DNS attribution for chatgpt.com",
      domain_count: 2,
      destination_count: 2,
      observed_protocols: [{ id: "https", flows: 5 }],
    },
    {
      application_id: "unknown",
      category_id: "communication",
      organization_id: "unknown",
      upload_bytes: 6_000_000,
      download_bytes: 9_000_000,
      packets: 820,
      flow_count: 4,
      last_seen: now - 40_000,
      client_count: 1,
      confidence: 0.2,
      classifier_reason: "",
      domain_count: 0,
      destination_count: 1,
      observed_protocols: [{ id: "https", flows: 4 }],
    },
    {
      application_id: "unknown",
      category_id: "unknown",
      organization_id: "unknown",
      upload_bytes: 2_000_000,
      download_bytes: 1_000_000,
      packets: 310,
      flow_count: 2,
      last_seen: now - 80_000,
      client_count: 1,
      confidence: 0.1,
      classifier_reason: "",
      domain_count: 0,
      destination_count: 1,
      observed_protocols: [{ id: "unknown", flows: 2 }],
    },
  ];
}

function clientRows(now, scenario = "live") {
  const lastTrafficOffset = scenario === "offline" ? 120_000 : 3_000;
  return [
    {
      id: 101,
      mac: "AA:BB:CC:DD:EE:01",
      ip: "192.168.2.42",
      name: "Office Laptop",
      vendor: "Framework",
      identity: {
        vendor: "Framework",
        device_type: "laptop",
        os_family: "Linux",
        model: null,
        confidence: "medium",
        vendor_confidence: 0.9,
        device_type_confidence: 0.78,
        os_confidence: 0.65,
        model_confidence: 0,
        private_mac: true,
        evidence: [
          {
            source: "mac_oui",
            field: "vendor",
            value: "Framework",
            confidence: 0.9,
            observed_at: now - 3_000,
          },
          {
            source: "dhcp_vendor_class",
            field: "os_family",
            value: "Linux",
            confidence: 0.65,
            observed_at: now - 3_000,
          },
        ],
      },
      last_seen: now - 3_000,
      last_traffic_seen: now - lastTrafficOffset,
      upload_bytes: 81_000_000,
      download_bytes: 904_000_000,
      flow_count: 19,
    },
    {
      id: 102,
      mac: "AA:BB:CC:DD:EE:02",
      ip: "192.168.2.77",
      name: "Living Room TV",
      vendor: "Sony",
      identity: {
        vendor: "Sony",
        device_type: "smart_tv",
        os_family: null,
        model: null,
        confidence: "medium",
        evidence: [
          {
            source: "mac_oui",
            field: "vendor",
            value: "Sony",
            confidence: 0.9,
            observed_at: now - 11_000,
          },
          {
            source: "hostname",
            field: "device_type",
            value: "smart_tv",
            confidence: 0.7,
            observed_at: now - 11_000,
          },
        ],
      },
      last_seen: now - 11_000,
      last_traffic_seen: now - (scenario === "offline" ? 120_000 : 11_000),
      upload_bytes: 7_000_000,
      download_bytes: 520_000_000,
      flow_count: 8,
    },
  ];
}

function destinationRows(now) {
  return [
    {
      remote_ip: "142.250.72.238",
      domain: "video.youtube.com",
      application: "youtube",
      country_code: "US",
      country_name: "United States",
      region: "California",
      city: "Mountain View",
      latitude: 37.386,
      longitude: -122.0838,
      asn: 15169,
      organization: "Google LLC",
      upload_bytes: 31_000_000,
      download_bytes: 720_000_000,
      packets: 12_000,
      flow_count: 6,
      client_count: 2,
      last_seen: now - 5_000,
    },
    {
      remote_ip: "104.18.32.47",
      domain: "chatgpt.com",
      country_code: "US",
      country_name: "United States",
      region: null,
      city: null,
      latitude: null,
      longitude: null,
      asn: 13335,
      organization: "Cloudflare",
      upload_bytes: 11_000_000,
      download_bytes: 44_000_000,
      packets: 3_200,
      flow_count: 5,
      client_count: 1,
      last_seen: now - 8_000,
    },
    {
      remote_ip: "203.0.113.10",
      domain: null,
      application: "unknown",
      country_code: null,
      country_name: null,
      region: null,
      city: null,
      latitude: null,
      longitude: null,
      asn: null,
      organization: null,
      upload_bytes: 2_000_000,
      download_bytes: 1_000_000,
      packets: 310,
      flow_count: 1,
      client_count: 1,
      last_seen: now - 80_000,
    },
  ];
}

function domainRows(now, application = null) {
  const rows = [
    {
      domain: "video.youtube.com",
      upload_bytes: 31_000_000,
      download_bytes: 720_000_000,
      packets: 12_000,
      flow_count: 6,
      last_seen: now - 5_000,
    },
    {
      domain: "chatgpt.com",
      upload_bytes: 11_000_000,
      download_bytes: 44_000_000,
      packets: 3_200,
      flow_count: 5,
      last_seen: now - 8_000,
    },
  ];
  return application === "youtube" ? rows.slice(0, 1) : rows;
}

function flowRows(now) {
  return [
    {
      id: "flow-youtube-1",
      client_id: 101,
      client_name: "Office Laptop",
      client_mac: "AA:BB:CC:DD:EE:01",
      client_identity: {
        device_type: "laptop",
        model: "MacBook Pro",
        vendor: "Apple",
        os_family: "macOS",
      },
      client_ip: "192.168.2.42",
      client_port: 53124,
      remote_ip: "142.250.72.238",
      remote_port: 443,
      protocol: 6,
      direction: 2,
      domain: "video.youtube.com",
      organization: "google",
      application: "youtube",
      icon: { local_fallback: "youtube" },
      category: "streaming",
      traffic_role: "video",
      protocol_id: "https",
      organization_confidence: 0.96,
      application_confidence: 0.96,
      protocol_confidence: 0.9,
      confidence: 0.96,
      reason: "matched domain suffix youtube.com",
      evidence: '["dns:video.youtube.com","tls:sni"]',
      upload_bytes: 4_000_000,
      download_bytes: 140_000_000,
      packets: 2_340,
      started_at: now - 120_000,
      last_seen: now - 5_000,
      ended_at: null,
    },
    {
      id: "flow-openai-1",
      client_id: 101,
      client_name: "Office Laptop",
      client_mac: "AA:BB:CC:DD:EE:01",
      client_identity: {
        device_type: "laptop",
        model: "MacBook Pro",
        vendor: "Apple",
        os_family: "macOS",
      },
      client_ip: "192.168.2.42",
      client_port: 53200,
      remote_ip: "104.18.32.47",
      remote_port: 443,
      protocol: 6,
      direction: 1,
      domain: "chatgpt.com",
      organization: "openai",
      application: "openai",
      icon: { local_fallback: "openai" },
      category: "ai",
      traffic_role: "interactive",
      protocol_id: "https",
      organization_confidence: 0.92,
      application_confidence: 0.93,
      protocol_confidence: 0.9,
      confidence: 0.93,
      reason: "matched DNS attribution for chatgpt.com",
      evidence: '["dns:chatgpt.com"]',
      upload_bytes: 11_000_000,
      download_bytes: 44_000_000,
      packets: 3_200,
      started_at: now - 90_000,
      last_seen: now - 8_000,
      ended_at: null,
    },
    {
      id: "flow-unknown-1",
      client_id: 102,
      client_name: "Living Room TV",
      client_mac: "AA:BB:CC:DD:EE:02",
      client_identity: {
        device_type: "tv",
        model: "Bravia",
        vendor: "Sony",
        os_family: "Android TV",
      },
      client_ip: "192.168.2.77",
      client_port: 49000,
      remote_ip: "203.0.113.10",
      remote_port: 9999,
      protocol: 17,
      direction: 0,
      domain: null,
      organization: "unknown",
      application: "unknown",
      icon: null,
      category: "unknown",
      traffic_role: "unknown",
      protocol_id: "unknown",
      organization_confidence: 0,
      application_confidence: 0,
      protocol_confidence: 0,
      confidence: 0,
      reason: "No matching rule",
      evidence: "[]",
      upload_bytes: 2_000_000,
      download_bytes: 1_000_000,
      packets: 310,
      started_at: now - 240_000,
      last_seen: now - 80_000,
      ended_at: now - 60_000,
    },
  ].map((row) => ({
    scope: "internet",
    path_type: "forwarded",
    nat: "snat",
    source_segment: "192.168.2.0/24",
    destination_segment: "internet",
    ...row,
  }));
}

function overviewSnapshot(
  snapshot,
  includeHistory = true,
  includeClients = false,
) {
  const summary = {
    generated_at: snapshot.generated_at,
    total: snapshot.total,
    internet: snapshot.internet,
    internal: snapshot.internal,
    tunnel: snapshot.tunnel,
    unknown: snapshot.unknown,
    active_client_count: Object.keys(snapshot.clients).length,
    active_internet_flow_count: snapshot.active_flows.filter(
      (flow) => flow.scope === "internet",
    ).length,
    history: includeHistory ? snapshot.history : snapshot.history.slice(-1),
    history_complete: includeHistory,
    gateway_health: snapshot.gateway_health,
  };
  if (includeClients) {
    summary.clients = snapshot.clients;
    summary.client_scopes = snapshot.client_scopes;
    summary.active_flow_counts = {};
    for (const flow of snapshot.active_flows) {
      const scopes = (summary.active_flow_counts[flow.client_ip] ??= {});
      const scope = flow.scope ?? "unknown";
      scopes[scope] = (scopes[scope] ?? 0) + 1;
      scopes.all = (scopes.all ?? 0) + 1;
    }
  }
  return summary;
}

function realtimeSnapshot(now, scenario) {
  const offline = scenario === "offline";
  const hfo = scenario === "hfo";
  const generatedAt = offline ? now - 120_000 : now;
  const internet = {
    upload_bytes_per_second: offline ? 0 : 1_150_000,
    download_bytes_per_second: offline ? 0 : 8_250_000,
  };
  const internal = {
    upload_bytes_per_second: offline ? 0 : 100_000,
    download_bytes_per_second: offline ? 0 : 500_000,
  };
  const zero = { upload_bytes_per_second: 0, download_bytes_per_second: 0 };
  const clientScopes = offline
    ? {}
    : {
        "AA:BB:CC:DD:EE:01": {
          internet: {
            upload_bytes_per_second: 850_000,
            download_bytes_per_second: 6_100_000,
          },
          internal: {
            upload_bytes_per_second: 50_000,
            download_bytes_per_second: 400_000,
          },
          tunnel: zero,
          unknown: zero,
        },
        "AA:BB:CC:DD:EE:02": {
          internet: {
            upload_bytes_per_second: 300_000,
            download_bytes_per_second: 2_150_000,
          },
          internal: {
            upload_bytes_per_second: 50_000,
            download_bytes_per_second: 100_000,
          },
          tunnel: zero,
          unknown: zero,
        },
      };
  return {
    generated_at: generatedAt,
    total: {
      upload_bytes_per_second: offline ? 0 : 1_250_000,
      download_bytes_per_second: offline ? 0 : 8_750_000,
    },
    internet,
    internal,
    tunnel: zero,
    unknown: zero,
    clients: offline
      ? {}
      : {
          "AA:BB:CC:DD:EE:01": {
            upload_bytes_per_second: 900_000,
            download_bytes_per_second: 6_500_000,
          },
          "AA:BB:CC:DD:EE:02": {
            upload_bytes_per_second: 350_000,
            download_bytes_per_second: 2_250_000,
          },
        },
    client_scopes: clientScopes,
    applications: offline
      ? {}
      : {
          youtube: {
            upload_bytes_per_second: 440_000,
            download_bytes_per_second: 6_800_000,
          },
          openai: {
            upload_bytes_per_second: 180_000,
            download_bytes_per_second: 900_000,
          },
        },
    active_flows: offline
      ? []
      : [
          {
            id: "flow-youtube-1",
            client_ip: "192.168.2.42",
            scope: "internet",
          },
          { id: "flow-openai-1", client_ip: "192.168.2.42", scope: "internet" },
        ],
    history: offline
      ? []
      : Array.from({ length: 8 }, (_, index) => ({
          timestamp: now - (7 - index) * 15_000,
          upload_bytes_per_second: 600_000 + index * 25_000,
          download_bytes_per_second: 4_000_000 + index * 400_000,
        })),
    gateway_health: {
      observed_at: generatedAt,
      dropped_batches: 0,
      dns_dropped_events: 0,
      protocol_probe_dropped_events: 0,
      agent_version: "0.1.0-e2e",
      kernel_version: "6.6.54",
      openwrt_version: "23.05.5",
      hardware_flow_offload: hfo ? "enabled" : "disabled",
      capture_interface: "br-lan",
      interface_delta_bytes: hfo ? 800_000_000 : 720_000_000,
      flow_delta_bytes: hfo ? 520_000_000 : 719_500_000,
      interface_counter_sanity: hfo ? "degraded" : "ok",
      topology: {
        topology_mode: "one-arm-router",
        agent_addresses: ["192.168.2.8"],
        upstream_gateway: "192.168.2.1",
        segments: [
          {
            subnet: "192.168.2.0/24",
            interface: "br-lan",
            role: "lan",
            confidence: 95,
          },
        ],
        nat_status: "snat",
        attach_backend: "tcx",
        attach_order: "first",
        ipv4_coverage: "full",
        ipv6_coverage: "partial",
        icmp_redirect: "disabled",
        software_flow_offload: "disabled",
        hardware_flow_offload: hfo ? "enabled" : "disabled",
        topology_warnings: [],
        confidence: 95,
        capture_interface: "br-lan",
      },
    },
  };
}

function gateway(now, scenario) {
  const offline = scenario === "offline";
  const hfo = scenario === "hfo";
  return {
    id: gatewayId,
    name: "OpenWrt Dev Gateway",
    status: offline ? "offline" : "online",
    last_seen: offline ? now - 120_000 : now,
    agent_version: "0.1.0-e2e",
    public_address: "203.0.113.24",
    public_address_updated_at: now,
    kernel_version: "6.6.54",
    openwrt_version: "23.05.5",
    offloading_status: hfo ? "enabled" : "disabled",
    capture_interface: "br-lan",
    interface_counter_sanity: hfo ? "degraded" : "ok",
    interface_delta_bytes: hfo ? 800_000_000 : 720_000_000,
    flow_delta_bytes: hfo ? 520_000_000 : 719_500_000,
    capture_warning: offline
      ? "No gateway telemetry has arrived within the offline threshold"
      : hfo
        ? "Capture degraded: hardware flow offloading is enabled; interface counters exceeded captured flow deltas (800000000B interface, 520000000B flows)"
        : null,
    offline_after_ms: 30_000,
  };
}

function filterFlows(rows, params) {
  const search = params.get("search")?.toLowerCase();
  const client = params.get("client")?.toLowerCase();
  const application = params.get("application")?.toLowerCase();
  const domain = params.get("domain")?.toLowerCase();
  const ip = params.get("ip")?.toLowerCase();
  const protocol = params.get("protocol")?.toLowerCase();
  const port = params.get("port");
  const direction = params.get("direction")?.toLowerCase();
  const scope = params.get("scope")?.toLowerCase();
  const pathType = params.get("path_type")?.toLowerCase();
  const nat = params.get("nat")?.toLowerCase();
  return rows.filter((row) => {
    if (
      search &&
      ![
        row.client_ip,
        row.remote_ip,
        row.domain,
        row.client_name,
        row.application,
      ].some((value) => value?.toLowerCase().includes(search))
    )
      return false;
    if (
      client &&
      ![
        String(row.client_id),
        row.client_ip,
        row.client_name?.toLowerCase(),
        row.client_mac?.toLowerCase(),
      ].includes(client)
    )
      return false;
    if (application && row.application.toLowerCase() !== application)
      return false;
    if (domain && row.domain?.toLowerCase() !== domain) return false;
    if (
      ip &&
      row.remote_ip.toLowerCase() !== ip &&
      row.client_ip.toLowerCase() !== ip
    )
      return false;
    if (
      protocol &&
      !(
        (protocol === "tcp" && row.protocol === 6) ||
        (protocol === "udp" && row.protocol === 17)
      )
    )
      return false;
    if (
      port &&
      String(row.remote_port) !== port &&
      String(row.client_port) !== port
    )
      return false;
    if (
      direction &&
      !(
        (direction === "upload" && row.direction === 1) ||
        (direction === "download" && row.direction === 2) ||
        (direction === "unknown" && row.direction === 0)
      )
    )
      return false;
    if (scope && row.scope !== scope) return false;
    if (pathType && row.path_type !== pathType) return false;
    if (nat && row.nat !== nat) return false;
    return true;
  });
}

function writeSse(response, event, data) {
  response.write(`event: ${event}\n`);
  response.write(`data: ${JSON.stringify(data)}\n\n`);
}

function applyClientOverrides(rows, overrides) {
  if (!overrides || overrides.size === 0) return rows;
  return rows.map((row) => {
    const patch = overrides.get(row.id);
    if (!patch) return row;
    return {
      ...row,
      name: patch.name || row.name,
      identity: row.identity
        ? {
            ...row.identity,
            device_type: patch.device_type ?? row.identity.device_type,
          }
        : row.identity,
    };
  });
}

function handleInternal(request, response, pathname, params, state) {
  const now = Date.now();
  const scenario = state.scenario;
  const path = pathname.replace(/^\/internal\/?/, "");

  if (
    handleQualityInternal({
      request,
      response,
      path,
      params,
      state,
      gatewayId,
      scenario,
      now,
      token,
    })
  ) {
    return true;
  }

  if (state.demo) {
    const handled = handleDemoInternal({
      request,
      response,
      path,
      params,
      state,
      now,
      gatewayId,
      clients: applyClientOverrides(
        clientRows(now, scenario),
        state.clientOverrides,
      ),
      baseDestinations: destinationRows(now),
      topology: realtimeSnapshot(now, scenario).gateway_health.topology,
    });
    if (handled) return true;
  }

  if (path.startsWith("policies")) {
    if (request.headers.authorization !== `Bearer ${token}`) {
      json(response, 401, {
        schema_version: 1,
        error: {
          code: "unauthorized",
          message: "a valid admin session is required",
        },
      });
      return true;
    }
    return handlePolicies(request, response, path, params, state);
  }

  const geoStatus = {
    enabled: false,
    directory: "/data/geo",
    attribution: "GeoLite2 data by MaxMind",
    databases: ["GeoLite2-City.mmdb", "GeoLite2-ASN.mmdb"].map((filename) => ({
      filename,
      installed: false,
      file_size_bytes: 0,
      source_url: `https://example.com/${filename}`,
    })),
  };
  if (path === "settings/geo" && request.method === "GET") {
    json(response, 200, envelope(geoStatus));
    return true;
  }
  if (path === "settings/geo/update" && request.method === "POST") {
    textBody(request).then((raw) => {
      // Match Collector's JSON extractor: application/json with an empty body
      // is rejected as text before the update handler can run.
      try {
        JSON.parse(raw);
      } catch {
        response.writeHead(400, { "content-type": "text/plain" });
        response.end(
          "Failed to parse the request body as JSON: EOF while parsing a value",
        );
        return;
      }
      json(
        response,
        200,
        envelope({
          success: true,
          updated_files: geoStatus.databases.map(
            (database) => database.filename,
          ),
          status: {
            ...geoStatus,
            enabled: true,
            databases: geoStatus.databases.map((database) => ({
              ...database,
              installed: true,
              file_size_bytes: 1024,
            })),
          },
        }),
      );
    });
    return true;
  }

  if (path === "settings/diagnostics" && request.method === "GET") {
    json(
      response,
      200,
      envelope({
        collector_version: "1.2.0-beta.3",
        db_backend: "local",
        db_size_bytes: 1048576,
        storage_usage: {
          control_plane_bytes: 1572864,
          policy_bytes: 2_097_152,
          quality_bytes: 8_388_608,
          sqlite_bytes: 12_058_624,
          parquet_bytes: 33554432,
          traffic_archive_bytes: 20971520,
          session_archive_bytes: 10485760,
          contrib_archive_bytes: 2097152,
          journal_bytes: 4194304,
          total_bytes: 49_807_360,
        },
        gateway: null,
        active_flows: 4,
        unknown_ratio: 0.1,
        geo_enabled: false,
        topology: realtimeSnapshot(Date.now(), state.scenario).gateway_health
          .topology,
        retention: {
          flow_sessions_days: 7,
          dns_days: 0,
          minute_days: 1,
          hour_days: 7,
          day_days: 30,
        },
        sampling: {
          engine: "ndpi",
          enabled: true,
          available: true,
          window_seconds: 3600,
          configs: [
            {
              gateway_id: gatewayId,
              enabled: true,
              max_bytes_per_flow: 4096,
              max_packets_per_direction: 4,
              max_bytes_per_packet: 1024,
            },
          ],
          sample_count: 9730,
          packet_count: 20000,
          sampled_flows: 9000,
          sample_bytes: 21400000,
          average_sample_bytes: 2199.38,
          p95_sample_bytes: 4096,
          max_sample_bytes: 4096,
          dpi_success_rate: 0.8,
          sample_drops: 10,
          sample_drop_rate: 0.0005,
          new_flows: 18240,
          new_flows_per_second: 5.0667,
          network_bytes: 26750000000,
          bandwidth_kbps: 47.56,
          traffic_ratio: 0.0008,
          theoretical_max_kbps: 166.0245,
          impact: "Low",
        },
      }),
    );
    return true;
  }
  if (path === "settings/license" && request.method === "GET") {
    state.license = state.license || {
      installation_id: "00000000-0000-0000-0000-000000000001",
      activated: false,
      edition: "community",
      license_status: "unlicensed",
      rule_version: "2026.09.01",
      lease_valid_until: null,
      last_success_at: null,
      last_error: null,
    };
    json(response, 200, envelope(state.license));
    return true;
  }
  if (path === "settings/license/activate" && request.method === "POST") {
    textBody(request).then((raw) => {
      let body = {};
      try {
        body = JSON.parse(raw || "{}");
      } catch {}
      if (!body.license_key || body.license_key === "invalid-key") {
        json(response, 400, {
          schema_version: 1,
          error: { message: "Invalid license key" },
        });
        return;
      }
      state.license = {
        installation_id: "00000000-0000-0000-0000-000000000001",
        activated: true,
        edition: "pro",
        license_status: "active",
        rule_version: "2026.09.08-pro",
        lease_valid_until: Math.floor(Date.now() / 1000) + 86400,
        last_success_at: Math.floor(Date.now() / 1000),
        last_error: null,
      };
      json(response, 200, envelope(state.license));
    });
    return true;
  }
  if (path === "settings/license/check" && request.method === "POST") {
    if (!state.license || !state.license.activated) {
      json(response, 502, {
        schema_version: 1,
        error: { message: "No active license" },
      });
      return true;
    }
    state.license.last_success_at = Math.floor(Date.now() / 1000);
    json(response, 200, envelope(state.license));
    return true;
  }
  if (path === "auth/status" && request.method === "GET") {
    json(response, 200, envelope({ setup_required: false }));
    return true;
  }
  if (path === "auth/login" && request.method === "POST") {
    textBody(request)
      .then(() => {
        json(
          response,
          200,
          envelope({
            session_token: token,
            expires_at: now + 7 * 24 * 60 * 60 * 1_000,
            user: { id: "admin", username: "admin" },
          }),
        );
      })
      .catch(() =>
        json(response, 400, {
          schema_version: 1,
          error: { message: "invalid request" },
        }),
      );
    return true;
  }
  if (path === "auth/verify" && request.method === "POST") {
    const authorized = request.headers.authorization === `Bearer ${token}`;
    const respond = () =>
      json(
        response,
        authorized ? 200 : 401,
        authorized
          ? envelope({ user: { id: "admin", username: "admin" } })
          : { schema_version: 1, error: { message: "unauthorized" } },
      );
    if (state.authDelayMs) setTimeout(respond, state.authDelayMs);
    else respond();
    return true;
  }
  if (path === "auth/logout" && request.method === "POST") {
    response.writeHead(204);
    response.end();
    return true;
  }
  if (path === "realtime/stream" && request.method === "GET") {
    const statusOnly = params.get("status_only") === "true";
    const summary = params.get("summary") === "true";
    let initial = true;
    const writeSnapshot = () => {
      const snapshot = realtimeSnapshot(Date.now(), state.scenario);
      writeSse(
        response,
        "snapshot",
        statusOnly
          ? {
              generated_at: snapshot.generated_at,
              gateway_health: {
                observed_at: snapshot.gateway_health.observed_at,
              },
            }
          : summary
            ? overviewSnapshot(
                snapshot,
                initial,
                params.get("clients") === "true",
              )
            : snapshot,
      );
      initial = false;
    };
    response.writeHead(200, {
      "content-type": "text/event-stream",
      "cache-control": "no-cache",
      connection: "keep-alive",
    });
    writeSnapshot();
    writeSse(response, "gateway_status", {
      status: scenario === "offline" ? "offline" : "online",
      gateway_id: gatewayId,
    });
    const timer = setInterval(writeSnapshot, 1_000);
    request.on("close", () => clearInterval(timer));
    return true;
  }
  if (path === "overview/status" && request.method === "GET") {
    const { id, name, last_seen, offline_after_ms, status, agent_version } =
      gateway(now, scenario);
    json(
      response,
      200,
      envelope({
        gateway_status: status,
        controller_version: "1.1.0-beta.5",
        gateway: {
          id,
          name,
          last_seen,
          offline_after_ms,
          agent_version,
          public_address: "203.0.113.24",
          public_address_updated_at: now,
          latitude: 31.2304,
          longitude: 121.4737,
        },
        topology: realtimeSnapshot(now, scenario).gateway_health.topology,
      }),
    );
    return true;
  }
  if (path === "overview" && request.method === "GET") {
    json(
      response,
      200,
      envelope({
        gateway_status: scenario === "offline" ? "offline" : "online",
        realtime:
          params.get("summary") === "true"
            ? overviewSnapshot(realtimeSnapshot(now, scenario))
            : realtimeSnapshot(now, scenario),
        device_count: clientRows(now, scenario).length,
        gateway: gateway(now, scenario),
      }),
    );
    return true;
  }
  if (path === "applications" && request.method === "GET") {
    json(response, 200, envelope(applicationRows(now)));
    return true;
  }
  if (path === "insights/behavior-history" && request.method === "GET") {
    json(
      response,
      200,
      envelope({
        contract: "insights-behaviors-history-v1",
        availability_state: "disabled",
        scope: "internet",
        window: null,
        retention_days: 30,
        truncated: false,
        items: [],
      }),
    );
    return true;
  }
  if (path === "insights/behaviors" && request.method === "GET") {
    if (Array.from(params.keys()).length > 0) {
      json(response, 400, {
        schema_version: 1,
        error: {
          code: "invalid_query",
          message: "unknown query parameters are not allowed",
        },
      });
      return true;
    }
    json(
      response,
      200,
      envelope({
        contract: "insights-behaviors-summary-v1",
        availability_state: "disabled",
        scope: "internet",
        window: null,
        computed_at_ms: null,
        coverage: {
          basis: "contribution_minute",
          requested: null,
          effective: null,
          retained_from: null,
          retention_clipped: false,
          confirmed_from: null,
          history_unconfirmed: true,
          complete: false,
          scan_partial: false,
          detail_loss: {
            known: false,
            rows: 0,
            bytes: 0,
            first_ms: null,
            last_ms: null,
            since_ms: null,
            overlaps_window: false,
          },
          completeness: "unavailable",
          reason_codes: [],
        },
        active_count: 0,
        truncated: false,
        items: [],
      }),
    );
    return true;
  }
  if (path === "insights" && request.method === "GET") {
    json(
      response,
      200,
      envelope([
        {
          id: "insight-nested-evidence",
          category: "classification",
          code: "classification.unknown_ratio_high",
          severity: "warning",
          time: now - 5_000,
          source: "traffic_analysis",
          affected_client: null,
          params: {
            ratio: 0.25,
            unknown_bytes: 250,
            total_bytes: 1_000,
            threshold: 0.2,
          },
          evidence: {
            ratio: 0.25,
            details: { protocols: ["quic", "https"], sampled: true },
          },
        },
      ]),
    );
    return true;
  }
  if (path.startsWith("applications/") && request.method === "GET") {
    const [, encodedId, relation] = path.split("/");
    const id = decodeURIComponent(encodedId);
    const category = params.get("category");
    const app =
      applicationRows(now).find(
        (row) =>
          row.application_id === id &&
          (!category || row.category_id === category),
      ) ?? applicationRows(now)[2];
    if (!relation) json(response, 200, envelope(app));
    else if (relation === "traffic")
      json(
        response,
        200,
        envelope({
          bucket_ms: 60_000,
          points: realtimeSnapshot(now, scenario).history.map((point) => ({
            timestamp: point.timestamp,
            upload_bytes: 600_000,
            download_bytes: 4_000_000,
          })),
        }),
      );
    else if (relation === "clients")
      json(
        response,
        200,
        envelope(clientRows(now, scenario).slice(0, id === "youtube" ? 2 : 1)),
      );
    else if (relation === "domains")
      json(response, 200, envelope(domainRows(now, id)));
    else if (relation === "destinations")
      json(
        response,
        200,
        envelope(
          id === "unknown"
            ? destinationRows(now).filter(
                (row) => row.application === "unknown",
              )
            : destinationRows(now).slice(0, id === "youtube" ? 1 : 2),
        ),
      );
    else if (relation === "flows")
      json(
        response,
        200,
        envelope(flowRows(now).filter((row) => row.application === id)),
      );
    else
      json(response, 404, {
        schema_version: 1,
        error: { message: "not found" },
      });
    return true;
  }
  if (path === "clients" && request.method === "GET") {
    json(
      response,
      200,
      envelope(
        applyClientOverrides(clientRows(now, scenario), state.clientOverrides),
      ),
    );
    return true;
  }
  if (path.startsWith("clients/") && request.method === "GET") {
    const [, id, relation, version] = path.split("/");
    const clients = applyClientOverrides(
      clientRows(now, scenario),
      state.clientOverrides,
    );
    const client = clients.find((row) => String(row.id) === id) ?? clients[0];
    const truncated = shouldTruncate(request, params);
    if (!relation)
      json(
        response,
        200,
        envelope({
          client: { ...client, first_seen: now - 86_400_000 },
          addresses: [
            {
              ip: client.ip,
              ip_version: client.ip?.includes(":") ? 6 : 4,
              first_seen: now - 86_400_000,
              last_seen: client.last_seen,
            },
          ],
        }),
      );
    else if (relation === "traffic")
      json(
        response,
        200,
        envelope({
          bucket_ms: 60_000,
          points: realtimeSnapshot(now, scenario).history.map((point) => ({
            timestamp: point.timestamp,
            upload_bytes: 700_000,
            download_bytes: 5_000_000,
          })),
        }),
      );
    else if (relation === "associations" && version === "v2") {
      const applications = applicationRows(now).slice(
        0,
        client.id === 101 ? 2 : 1,
      );
      const appItems = applications.filter(
        (row) => row.application_id !== "unknown",
      );
      const unknownApplications = applications.filter(
        (row) => row.application_id === "unknown",
      );
      const domains = domainRows(now);
      const destinations = destinationRows(now);
      const ports = portRows(now);
      json(
        response,
        200,
        maybeTruncated(
          envelope({
            contract: "client-associations-v2",
            coverage: {
              rollup: rollupCoverage(now),
              session: associationCoverage(now),
            },
            applications: associationGroup(appItems, unknownApplications),
            domains: associationGroup(domains),
            destinations: associationGroup(destinations),
            ports: associationGroup(
              ports,
              [],
              "session_lifetime",
              "coverage.session",
            ),
            session: {
              applications: associationGroup(
                appItems,
                unknownApplications,
                "session_lifetime",
                "coverage.session",
              ),
              domains: associationGroup(
                domains,
                [],
                "session_lifetime",
                "coverage.session",
              ),
              destinations: associationGroup(
                destinations,
                [],
                "session_lifetime",
                "coverage.session",
              ),
            },
            totals: {
              rollup: associationBucket([...appItems, ...unknownApplications]),
              session: associationBucket([...appItems, ...unknownApplications]),
            },
          }),
          truncated,
        ),
      );
    } else if (relation === "associations") {
      const applications = applicationRows(now).slice(
        0,
        client.id === 101 ? 2 : 1,
      );
      json(
        response,
        200,
        maybeTruncated(
          envelope({
            applications,
            domains: domainRows(now),
            destinations: destinationRows(now),
          }),
          truncated,
        ),
      );
    } else if (relation === "applications")
      json(
        response,
        200,
        maybeTruncated(
          envelope(applicationRows(now).slice(0, client.id === 101 ? 2 : 1)),
          truncated,
        ),
      );
    else if (relation === "domains")
      json(response, 200, maybeTruncated(envelope(domainRows(now)), truncated));
    else if (relation === "destinations")
      json(
        response,
        200,
        maybeTruncated(envelope(destinationRows(now)), truncated),
      );
    else if (relation === "flows" && version === "v2")
      json(
        response,
        200,
        maybeTruncated(
          envelope({
            items: flowRows(now).filter((row) => row.client_id === client.id),
            coverage: associationCoverage(now),
          }),
          truncated,
        ),
      );
    else if (relation === "flows")
      json(
        response,
        200,
        maybeTruncated(
          envelope(flowRows(now).filter((row) => row.client_id === client.id)),
          truncated,
        ),
      );
    else if (relation === "behavior-history") {
      json(
        response,
        200,
        envelope({
          contract: "client-behaviors-history-v1",
          availability_state: "ready",
          scope: "internet",
          window: { from_ms: now - 86_400_000, to_ms: now },
          retention_days: 30,
          truncated: false,
          items: [],
        }),
      );
    } else if (relation === "behaviors") {
      if (Array.from(params.keys()).length > 0) {
        json(response, 400, {
          schema_version: 1,
          error: {
            code: "invalid_query",
            message: "unknown query parameters are not allowed",
          },
        });
      } else {
        const windowTo = Math.floor(now / 60_000) * 60_000;
        const windowFrom = windowTo - 600_000;
        const windowBounds = { from_ms: windowFrom, to_ms: windowTo };
        const completeCoverage = {
          basis: "contribution_minute",
          requested: windowBounds,
          effective: windowBounds,
          retained_from: windowFrom - 86_400_000,
          retention_clipped: false,
          confirmed_from: windowFrom - 86_400_000,
          history_unconfirmed: false,
          complete: true,
          scan_partial: false,
          detail_loss: {
            known: true,
            rows: 0,
            bytes: 0,
            first_ms: null,
            last_ms: null,
            since_ms: windowFrom - 86_400_000,
            overlaps_window: false,
          },
          completeness: "complete",
          reason_codes: [],
        };
        json(
          response,
          200,
          envelope({
            contract: "client-behaviors-v1",
            availability_state: "ready",
            scope: "internet",
            window: windowBounds,
            computed_at_ms: windowTo + 5_000,
            coverage: completeCoverage,
            truncated: false,
            items:
              client.id === 101
                ? [
                    {
                      behavior_id: "multi_peer_upload",
                      state: "active",
                      rule_version: "tb-v1",
                      stable_group_id: "port:192.0.2.10:6:51413",
                      group: {
                        kind: "port",
                        gateway_id: 1,
                        device_id: client.id,
                        client_ip: "192.0.2.10",
                        protocol: 6,
                        client_port: 51413,
                        scope: "internet",
                      },
                      window: windowBounds,
                      consecutive_hits: 2,
                      consecutive_misses: 0,
                      active_since_window_end_ms: windowTo - 60_000,
                      last_evaluated_window_end_ms: windowTo,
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
                      coverage: completeCoverage,
                    },
                  ]
                : [],
          }),
        );
      }
    } else
      json(response, 404, {
        schema_version: 1,
        error: { message: "not found" },
      });
    return true;
  }
  if (path === "traffic" && request.method === "GET") {
    const groupBy = params.get("group_by") ?? "none";
    const includePoints = params.get("include_points") !== "false";
    const points = includePoints
      ? realtimeSnapshot(now, scenario).history.map((point) => ({
          timestamp: point.timestamp,
          upload_bytes: 500_000,
          download_bytes: 3_000_000,
          packets: 1_200,
          flow_count: 8,
        }))
      : [];
    const breakdown =
      groupBy === "category"
        ? [
            {
              id: "web",
              name: "web",
              mac: null,
              upload_bytes: 60_000_000,
              download_bytes: 340_000_000,
              packets: 210_000,
              flow_count: 95,
              last_seen: now - 15_000,
            },
            {
              id: "streaming",
              name: "streaming",
              mac: null,
              upload_bytes: 20_000_000,
              download_bytes: 230_000_000,
              packets: 130_000,
              flow_count: 24,
              last_seen: now - 20_000,
            },
            {
              id: "ai",
              name: "ai",
              mac: null,
              upload_bytes: 15_000_000,
              download_bytes: 65_000_000,
              packets: 42_000,
              flow_count: 14,
              last_seen: now - 25_000,
            },
            {
              id: "file_transfer",
              name: "file_transfer",
              mac: null,
              upload_bytes: 10_000_000,
              download_bytes: 50_000_000,
              packets: 36_000,
              flow_count: 11,
              last_seen: now - 30_000,
            },
            {
              id: "cloud",
              name: "cloud",
              mac: null,
              upload_bytes: 12_000_000,
              download_bytes: 28_000_000,
              packets: 22_000,
              flow_count: 16,
              last_seen: now - 35_000,
            },
            {
              id: "social",
              name: "social",
              mac: null,
              upload_bytes: 4_000_000,
              download_bytes: 16_000_000,
              packets: 11_000,
              flow_count: 9,
              last_seen: now - 40_000,
            },
            {
              id: "unknown",
              name: "unknown",
              mac: null,
              upload_bytes: 2_000_000,
              download_bytes: 8_000_000,
              packets: 5_000,
              flow_count: 6,
              last_seen: now - 45_000,
            },
          ]
        : [
            {
              id: "1",
              name: "Office Laptop",
              mac: "00:11:22:33:44:55",
              upload_bytes: 20_000_000,
              download_bytes: 120_000_000,
              packets: 45_000,
              flow_count: 24,
              last_seen: now - 30_000,
            },
          ];
    json(
      response,
      200,
      envelope({
        from: Number(params.get("from") ?? now - 86_400_000),
        to: Number(params.get("to") ?? now),
        bucket_ms: 60_000,
        group_by: groupBy,
        points,
        breakdown,
      }),
    );
    return true;
  }
  if (path === "destinations" && request.method === "GET") {
    const rows = destinationRows(now);
    const limit = Number(params.get("limit") ?? "50");
    const offset = Number(params.get("offset") ?? "0");
    json(
      response,
      200,
      envelope(rows.slice(offset, offset + limit), {
        limit,
        offset,
        total: rows.length,
      }),
    );
    return true;
  }
  if (path === "flows" && request.method === "GET") {
    const rows = filterFlows(flowRows(now), params);
    const limit = Number(params.get("limit") ?? "50");
    json(
      response,
      200,
      envelope(rows.slice(0, limit), {
        limit,
        next_cursor: rows.length > limit ? "next" : null,
        sort: params.get("sort") ?? "last_seen",
        order: params.get("order") ?? "desc",
      }),
    );
    return true;
  }
  return false;
}

function handlePolicies(request, response, path, params, state) {
  const revision = () => state.policyRevision ?? 0;
  const getPolicy = (id) => state.policies.find((policy) => policy.id === id);
  const expectedRevision = request.headers["if-match"];
  const rejectRevision = () => {
    if (expectedRevision === `"rev:${revision()}"`) return false;
    json(response, 409, {
      schema_version: 1,
      error: {
        code: "revision_conflict",
        message: "gateway policy revision has changed",
        details: { current_revision: revision() },
      },
    });
    return true;
  };

  if (path === "policies/options" && request.method === "GET") {
    const kind = params.get("kind") ?? "gateways";
    const q = (params.get("q") ?? "").toLowerCase();
    const options = {
      gateways: [{ id: gatewayId, name: "OpenWrt development gateway" }],
      clients: [
        {
          id: "AA:BB:CC:DD:EE:01",
          mac: "AA:BB:CC:DD:EE:01",
          name: "Office Laptop",
          gateway_id: gatewayId,
        },
        {
          id: "AA:BB:CC:DD:EE:02",
          mac: "AA:BB:CC:DD:EE:02",
          name: "Living Room TV",
          gateway_id: gatewayId,
        },
      ],
      applications: [
        { id: "youtube", name: "YouTube" },
        { id: "openai", name: "OpenAI" },
      ],
      categories: [
        { id: "streaming", name: "Streaming" },
        { id: "ai", name: "AI" },
      ],
    };
    const items = (options[kind] ?? []).filter((item) =>
      `${item.id} ${item.name} ${item.mac ?? ""}`.toLowerCase().includes(q),
    );
    json(
      response,
      200,
      envelope({
        items,
        total: items.length,
        page: Number(params.get("page") ?? 1),
        page_size: Number(params.get("page_size") ?? 20),
      }),
    );
    return true;
  }
  if (path === "policies/republish" && request.method === "POST") {
    state.policyRevision = revision() + 1;
    state.policyEvents.push({
      event_id: state.policyEvents.length + 1,
      policy_id: null,
      action: "republish",
      actor_user_id: "admin",
      before: null,
      after: null,
      revision: revision(),
      created_at_ms: Date.now(),
    });
    json(
      response,
      200,
      envelope({ desired_revision: revision(), changed: true }),
    );
    return true;
  }
  if (path === "policies/events" && request.method === "GET") {
    if (params.get("gateway_id") !== gatewayId) {
      json(response, 404, {
        schema_version: 1,
        error: { code: "not_found", message: "gateway was not found" },
      });
      return true;
    }
    const pageSize = Number(params.get("page_size") ?? 25);
    const page = Number(params.get("page") ?? 1);
    const ordered = [...state.policyEvents].reverse();
    json(
      response,
      200,
      envelope({
        items: ordered.slice((page - 1) * pageSize, page * pageSize),
        total: ordered.length,
        page,
        page_size: pageSize,
      }),
    );
    return true;
  }
  if (path === "policies/deployment" && request.method === "GET") {
    json(
      response,
      200,
      envelope({
        gateway_id: gatewayId,
        desired_revision: revision(),
        delivered_revision: 0,
        delivery_status: state.policies.some((policy) => policy.spec.enabled)
          ? "pending"
          : "not_deployed",
        delivered_at_ms: null,
        acknowledged_revision: 0,
        acknowledged_status: null,
        applied_revision: 0,
        status: state.policies.some((policy) => policy.spec.enabled)
          ? "unsupported"
          : "not_deployed",
        last_error_code: null,
        last_error_message: null,
        last_reported_at_ms: null,
        last_heartbeat_at_ms: null,
        agent_connected: false,
        capabilities: {
          enforcement_supported: false,
          status: "unsupported",
          reason: "policy_execution_not_implemented",
          client_block: "unsupported",
          client_limit: "unsupported",
          application_block: "unsupported",
          application_limit: "unsupported",
        },
        policies: state.policies.map((policy) => ({
          policy_id: policy.id,
          status: policy.spec.enabled ? "unsupported" : "not_deployed",
          reason_code: null,
          message: null,
          details: null,
          traffic_metrics: [],
        })),
        flow_enforcement: {
          active_enforced_flows: 0,
          in_flight_commands: 0,
          pending_commands: 0,
          partial_alias_retries: 0,
          ack_applied: 0,
          ack_partial: 0,
          ack_unsupported: 0,
          ack_failed: 0,
          ack_expired: 0,
          partial_alias_coverage_count: 0,
          failure_breakdown: {},
          last_flow_ack_at_ms: null,
        },
      }),
    );
    return true;
  }
  if (path === "policies/preview" && request.method === "POST") {
    textBody(request).then((raw) => {
      let body;
      try {
        body = JSON.parse(raw);
      } catch {
        json(response, 400, {
          schema_version: 1,
          error: { code: "invalid_preview", message: "invalid JSON" },
        });
        return;
      }
      if (body.gateway_id !== gatewayId) {
        json(response, 404, {
          schema_version: 1,
          error: { code: "not_found", message: "gateway was not found" },
        });
        return;
      }
      const candidates = [...state.policies];
      const draftIncluded = Boolean(body.draft_spec);
      if (body.draft_spec) {
        const draftSpec = { ...body.draft_spec, enabled: true };
        const draftId = body.draft_policy_id || "__draft__";
        const idx = candidates.findIndex((p) => p.id === draftId);
        const entry = { id: draftId, spec: draftSpec };
        if (idx >= 0) candidates[idx] = entry;
        else candidates.push(entry);
      }
      const mac = String(body.client_mac || "").toUpperCase();
      const appId = String(body.application_id || "");
      const catId = String(body.category_id || "unknown");
      const clientMatches = candidates
        .filter(
          (p) =>
            p.spec.enabled &&
            p.spec.selectors.applications.length === 0 &&
            p.spec.selectors.categories.length === 0 &&
            p.spec.selectors.clients.some((c) => c.toUpperCase() === mac),
        )
        .map((p, idx) => ({
          policy_id: p.id,
          name: p.spec.name,
          action: p.spec.action.type,
          priority: p.spec.priority,
          selected: idx === 0 && p.spec.action.type !== "limit",
        }));
      const appMatches = appId
        ? candidates
            .filter(
              (p) =>
                p.spec.enabled &&
                (p.spec.selectors.applications.length > 0 ||
                  p.spec.selectors.categories.length > 0) &&
                (p.spec.selectors.clients.length === 0 ||
                  p.spec.selectors.clients.some(
                    (c) => c.toUpperCase() === mac,
                  )) &&
                (p.spec.selectors.applications.includes(appId) ||
                  p.spec.selectors.categories.includes(catId)),
            )
            .map((p, idx) => ({
              policy_id: p.id,
              name: p.spec.name,
              action: p.spec.action.type,
              priority: p.spec.priority,
              selected: idx === 0 && p.spec.action.type !== "limit",
            }))
        : [];
      json(
        response,
        200,
        envelope({
          matched_policies: appMatches,
          selected_block_verdict: appMatches.some(
            (m) => m.selected && m.action === "block",
          )
            ? "block"
            : appMatches.some((m) => m.selected && m.action === "allow")
              ? "allow"
              : "none",
          active_limits: [],
          explanation: appMatches.length
            ? "An application policy matches."
            : "No enabled application policy matches this client, application, confidence, and time window.",
          explanation_code: appId
            ? appMatches.length
              ? "limit_only_match"
              : "no_match"
            : clientMatches.length
              ? "client_only_matched"
              : "client_only_no_match",
          unsupported_reasons: [],
          client_matched_policies: clientMatches,
          selected_client_verdict: clientMatches.some(
            (m) => m.selected && m.action === "block",
          )
            ? "block"
            : "none",
          active_client_limits: [],
          client_unsupported_reasons: [],
          draft_included: draftIncluded,
        }),
      );
    });
    return true;
  }
  if (path === "policies/validate" && request.method === "POST") {
    textBody(request).then((raw) => {
      let body;
      try {
        body = JSON.parse(raw);
      } catch {
        json(response, 400, {
          schema_version: 1,
          error: { code: "invalid_spec", message: "invalid JSON" },
        });
        return;
      }
      const spec = body.spec;
      const errors = [];
      if (!spec || !spec.name?.trim())
        errors.push({
          path: "name",
          code: "invalid_spec",
          message: "name is required",
        });
      if (spec?.gateway_id !== gatewayId)
        errors.push({
          path: "gateway_id",
          code: "not_found",
          message: "gateway was not found",
        });
      if (
        !spec?.selectors?.clients?.length &&
        !spec?.selectors?.applications?.length &&
        !spec?.selectors?.categories?.length
      )
        errors.push({
          path: "selectors",
          code: "invalid_spec",
          message: "at least one selector is required",
        });
      for (const [index, app] of (
        spec?.selectors?.applications ?? []
      ).entries()) {
        if (typeof app === "string" && app.startsWith("protocol:")) {
          errors.push({
            path: `selectors.applications[${index}]`,
            code: "unsupported_selector",
            message:
              "protocol fallback identifiers (protocol:*) cannot be used as application policy selectors",
          });
        }
      }
      json(
        response,
        200,
        envelope({
          normalized_spec: errors.length ? null : spec,
          errors,
          warnings: [],
          valid: errors.length === 0,
        }),
      );
    });
    return true;
  }
  if (path === "policies" && request.method === "GET") {
    if (params.get("gateway_id") !== gatewayId) {
      json(response, 404, {
        schema_version: 1,
        error: { code: "not_found", message: "gateway was not found" },
      });
      return true;
    }
    const pageSize = Number(params.get("page_size") ?? 20);
    const page = Number(params.get("page") ?? 1);
    json(
      response,
      200,
      envelope({
        items: state.policies.slice((page - 1) * pageSize, page * pageSize),
        total: state.policies.length,
        desired_revision: revision(),
        applied_revision: 0,
        capabilities: {
          enforcement_supported: false,
          status: "unsupported",
          reason: "policy_execution_not_implemented",
          client_block: "unsupported",
          client_limit: "unsupported",
          application_block: "unsupported",
          application_limit: "unsupported",
        },
      }),
    );
    return true;
  }
  const enabledMatch = path.match(/^policies\/([^/]+)\/enabled$/);
  const detailMatch = path.match(/^policies\/([^/]+)$/);
  if (path === "policies" && request.method === "POST") {
    if (rejectRevision()) return true;
    textBody(request).then((raw) => {
      const spec = JSON.parse(raw);
      const now = Date.now();
      const policy = {
        id: `policy-${now}`,
        created_at_ms: now,
        updated_at_ms: now,
        version: 1,
        spec,
        execution_status: spec.enabled ? "unsupported" : "not_deployed",
      };
      state.policies.push(policy);
      state.policyRevision = revision() + 1;
      state.policyEvents.push({
        event_id: state.policyEvents.length + 1,
        policy_id: policy.id,
        action: "create",
        actor_user_id: "admin",
        before: null,
        after: spec,
        revision: revision(),
        created_at_ms: now,
      });
      json(
        response,
        201,
        envelope({
          policy,
          desired_revision: revision(),
          changed: true,
          warnings: [],
        }),
      );
    });
    return true;
  }
  if (enabledMatch && request.method === "PATCH") {
    if (rejectRevision()) return true;
    const policy = getPolicy(decodeURIComponent(enabledMatch[1]));
    if (!policy) {
      json(response, 404, {
        schema_version: 1,
        error: { code: "not_found", message: "policy was not found" },
      });
      return true;
    }
    if (
      Number(request.headers["x-expected-policy-version"]) !== policy.version
    ) {
      json(response, 409, {
        schema_version: 1,
        error: {
          code: "revision_conflict",
          message: "policy was changed by another editor",
          details: {
            current_revision: revision(),
            current_policy_version: policy.version,
          },
        },
      });
      return true;
    }
    textBody(request).then((raw) => {
      const body = JSON.parse(raw);
      policy.spec = { ...policy.spec, enabled: body.enabled };
      policy.version += 1;
      policy.updated_at_ms = Date.now();
      policy.execution_status = body.enabled ? "unsupported" : "not_deployed";
      state.policyRevision = revision() + 1;
      json(
        response,
        200,
        envelope({
          policy,
          desired_revision: revision(),
          changed: true,
          warnings: [],
        }),
      );
    });
    return true;
  }
  if (detailMatch && request.method === "GET") {
    const policy = getPolicy(decodeURIComponent(detailMatch[1]));
    if (!policy) {
      json(response, 404, {
        schema_version: 1,
        error: { code: "not_found", message: "policy was not found" },
      });
      return true;
    }
    json(
      response,
      200,
      envelope({
        policy,
        events: state.policyEvents.filter(
          (event) => event.policy_id === policy.id,
        ),
        desired_revision: revision(),
        applied_revision: 0,
      }),
    );
    return true;
  }
  if (detailMatch && request.method === "PUT") {
    if (rejectRevision()) return true;
    const policy = getPolicy(decodeURIComponent(detailMatch[1]));
    if (!policy) {
      json(response, 404, {
        schema_version: 1,
        error: { code: "not_found", message: "policy was not found" },
      });
      return true;
    }
    if (
      Number(request.headers["x-expected-policy-version"]) !== policy.version
    ) {
      json(response, 409, {
        schema_version: 1,
        error: {
          code: "revision_conflict",
          message: "policy was changed by another editor",
          details: {
            current_revision: revision(),
            current_policy_version: policy.version,
          },
        },
      });
      return true;
    }
    textBody(request).then((raw) => {
      const before = policy.spec;
      policy.spec = JSON.parse(raw);
      policy.version += 1;
      policy.updated_at_ms = Date.now();
      policy.execution_status = policy.spec.enabled
        ? "unsupported"
        : "not_deployed";
      state.policyRevision = revision() + 1;
      state.policyEvents.push({
        event_id: state.policyEvents.length + 1,
        policy_id: policy.id,
        action: "update",
        actor_user_id: "admin",
        before,
        after: policy.spec,
        revision: revision(),
        created_at_ms: policy.updated_at_ms,
      });
      json(
        response,
        200,
        envelope({
          policy,
          desired_revision: revision(),
          changed: true,
          warnings: [],
        }),
      );
    });
    return true;
  }
  if (detailMatch && request.method === "DELETE") {
    if (rejectRevision()) return true;
    const index = state.policies.findIndex(
      (policy) => policy.id === decodeURIComponent(detailMatch[1]),
    );
    if (index < 0) {
      json(response, 404, {
        schema_version: 1,
        error: { code: "not_found", message: "policy was not found" },
      });
      return true;
    }
    const [policy] = state.policies.splice(index, 1);
    state.policyRevision = revision() + 1;
    state.policyEvents.push({
      event_id: state.policyEvents.length + 1,
      policy_id: policy.id,
      action: "delete",
      actor_user_id: "admin",
      before: policy.spec,
      after: null,
      revision: revision(),
      created_at_ms: Date.now(),
    });
    response.writeHead(204);
    response.end();
    return true;
  }
  json(response, 404, {
    schema_version: 1,
    error: { code: "not_found", message: "policy route not found" },
  });
  return true;
}

export function createMockCollectorServer(options = {}) {
  const initialScenario = ["live", "offline", "hfo"].includes(options.scenario)
    ? options.scenario
    : "live";
  const demo = Boolean(options.demo);
  const pro = Boolean(options.pro);
  const demoState = demo ? createDemoState(gatewayId) : null;
  const nowSec = Math.floor(Date.now() / 1000);
  const state = {
    scenario: initialScenario,
    demo,
    authDelayMs: 0,
    policies: demoState ? demoState.policies : [],
    policyEvents: [],
    policyRevision: demoState ? 1 : 0,
    clientOverrides: new Map(),
    retention: demoState ? demoState.retention : null,
    iconCache: demoState ? demoState.iconCache : null,
    reporting: demoState ? demoState.reporting : null,
    quality: createQualityState({ pro }),
    license: pro
      ? {
          installation_id: "00000000-0000-0000-0000-000000000001",
          activated: true,
          edition: "pro",
          license_status: "active",
          rule_version: "2026.09.08-pro",
          lease_valid_until: nowSec + 86400 * 30,
          last_success_at: nowSec,
          last_error: null,
        }
      : undefined,
  };
  return http.createServer((request, response) => {
    const url = new URL(request.url ?? "/", "http://127.0.0.1");
    if (url.pathname === "/__auth-delay" && request.method === "POST") {
      state.authDelayMs = Number(url.searchParams.get("ms")) || 0;
      json(response, 200, envelope({ delay: state.authDelayMs }));
      return;
    }
    if (url.pathname.startsWith("/__scenario/") && request.method === "POST") {
      const scenario = url.pathname.split("/").pop();
      state.scenario = ["live", "offline", "hfo"].includes(scenario)
        ? scenario
        : "live";
      state.policies = [];
      state.policyEvents = [];
      state.policyRevision = 0;
      state.quality = createQualityState();
      state.license = {
        installation_id: "00000000-0000-0000-0000-000000000001",
        activated: false,
        edition: "community",
        license_status: "unlicensed",
        rule_version: "2026.09.01",
        lease_valid_until: null,
        last_success_at: null,
        last_error: null,
      };
      json(response, 200, envelope({ scenario: state.scenario }));
      return;
    }
    if (
      url.pathname.startsWith("/internal/") &&
      handleInternal(request, response, url.pathname, url.searchParams, state)
    )
      return;
    json(response, 404, { schema_version: 1, error: { message: "not found" } });
  });
}
