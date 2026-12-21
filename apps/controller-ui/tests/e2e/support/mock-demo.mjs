function json(response, status, body) {
  response.writeHead(status, { "content-type": "application/json" });
  response.end(JSON.stringify(body));
}

function envelope(data, pagination = null) {
  return { schema_version: 1, data, pagination };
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

function windowPresetMs(preset) {
  if (preset === "7d") return 7 * 86_400_000;
  if (preset === "30d") return 30 * 86_400_000;
  return 86_400_000;
}

export function createDemoState(gatewayId) {
  const now = Date.now();
  return {
    retention: {
      flow_sessions_days: 7,
      dns_days: 0,
      minute_days: 1,
      hour_days: 7,
      day_days: 30,
    },
    iconCache: {
      entry_count: 42,
      weighted_size_bytes: 393_216,
      capacity_bytes: 67_108_864,
      positive_ttl_seconds: 2_592_000,
      negative_ttl_seconds: 86_400,
    },
    reporting: {
      enabled: false,
      last_attempt_at: now - 3_600_000,
      last_success_at: now - 3_600_000,
      last_result: "empty",
      last_error: null,
      last_window_start: now - 7_200_000,
      last_window_end: now - 3_600_000,
      next_run_at: now + 3_600_000,
      running: false,
      reported_domains: 0,
      reported_ndpi: 0,
    },
    policies: [
      {
        id: "demo-streaming-cap",
        gateway_id: gatewayId,
        version: 1,
        created_at_ms: now - 86_400_000,
        updated_at_ms: now - 3_600_000,
        execution_status: "applied",
        spec: {
          id: "demo-streaming-cap",
          name: "Living Room TV Streaming Cap",
          enabled: true,
          priority: 200,
          target: {
            clients: [{ mac: "AA:BB:CC:DD:EE:02" }],
            applications: ["youtube"],
          },
          action: {
            type: "limit",
            download_bps: 25_000_000,
            upload_bps: 5_000_000,
          },
          notes: "Demo policy pre-seeded for local mock UI preview",
        },
      },
    ],
  };
}

function buildDemoDestinations(now, baseDestinations) {
  return [
    ...baseDestinations,
    {
      remote_ip: "13.107.42.14",
      domain: "cdn.github.com",
      application: "github",
      country_code: "DE",
      country_name: "Germany",
      region: "Hesse",
      city: "Frankfurt",
      latitude: 50.1109,
      longitude: 8.6821,
      asn: 8075,
      organization: "Microsoft Corporation",
      upload_bytes: 18_500_000,
      download_bytes: 215_000_000,
      packets: 5_400,
      flow_count: 9,
      client_count: 2,
      last_seen: now - 14_000,
    },
    {
      remote_ip: "151.101.65.69",
      domain: "fastly.net",
      application: "youtube",
      country_code: "JP",
      country_name: "Japan",
      region: "Tokyo",
      city: "Tokyo",
      latitude: 35.6762,
      longitude: 139.6503,
      asn: 54113,
      organization: "Fastly, Inc.",
      upload_bytes: 9_200_000,
      download_bytes: 164_000_000,
      packets: 4_120,
      flow_count: 7,
      client_count: 1,
      last_seen: now - 22_000,
    },
    {
      remote_ip: "103.21.244.0",
      domain: "edge.cloudflare.com",
      application: "openai",
      country_code: "SG",
      country_name: "Singapore",
      region: "Central Singapore",
      city: "Singapore",
      latitude: 1.3521,
      longitude: 103.8198,
      asn: 13335,
      organization: "Cloudflare",
      upload_bytes: 7_400_000,
      download_bytes: 96_000_000,
      packets: 2_890,
      flow_count: 6,
      client_count: 2,
      last_seen: now - 31_000,
    },
  ];
}

function buildDemoGeoSummary(destinations) {
  const byCountry = new Map();
  const byAsn = new Map();
  for (const row of destinations) {
    const bytes = (row.upload_bytes ?? 0) + (row.download_bytes ?? 0);
    if (row.country_code && row.country_name) {
      const existing = byCountry.get(row.country_code) ?? {
        country_code: row.country_code,
        country_name: row.country_name,
        bytes: 0,
      };
      existing.bytes += bytes;
      byCountry.set(row.country_code, existing);
    }
    if (row.asn && row.organization) {
      const existing = byAsn.get(row.asn) ?? {
        asn: row.asn,
        organization: row.organization,
        bytes: 0,
      };
      existing.bytes += bytes;
      byAsn.set(row.asn, existing);
    }
  }
  const countries = Array.from(byCountry.values()).sort(
    (a, b) => b.bytes - a.bytes,
  );
  const asns = Array.from(byAsn.values()).sort((a, b) => b.bytes - a.bytes);
  return {
    enabled: true,
    top_countries: countries.slice(0, 10),
    top_asns: asns.slice(0, 10),
    country_distribution: countries,
  };
}

function buildCompleteCoverage(windowBounds) {
  return {
    basis: "contribution_minute",
    requested: windowBounds,
    effective: windowBounds,
    retained_from: windowBounds.from_ms - 86_400_000,
    retention_clipped: false,
    confirmed_from: windowBounds.from_ms - 86_400_000,
    history_unconfirmed: false,
    complete: true,
    scan_partial: false,
    detail_loss: {
      known: true,
      rows: 0,
      bytes: 0,
      first_ms: null,
      last_ms: null,
      since_ms: windowBounds.from_ms - 86_400_000,
      overlaps_window: false,
    },
    completeness: "complete",
    reason_codes: [],
  };
}

function buildDemoBehaviorItems(now, clients) {
  const windowTo = Math.floor(now / 60_000) * 60_000;
  const windowFrom = windowTo - 600_000;
  const windowBounds = { from_ms: windowFrom, to_ms: windowTo };
  const coverage = buildCompleteCoverage(windowBounds);
  const laptop = clients[0];
  const tv = clients[1] ?? clients[0];

  return {
    windowBounds,
    windowTo,
    coverage,
    items: [
      {
        behavior_id: "multi_peer_upload",
        state: "active",
        rule_version: "tb-v2",
        stable_group_id: `port:${laptop.ip}:6:51413`,
        group: {
          kind: "port",
          gateway_id: 1,
          device_id: laptop.id,
          client_ip: laptop.ip,
          protocol: 6,
          client_port: 51413,
          scope: "internet",
        },
        window: windowBounds,
        consecutive_hits: 4,
        consecutive_misses: 0,
        active_since_window_end_ms: windowTo - 180_000,
        last_evaluated_window_end_ms: windowTo,
        evidence: {
          upload_bytes: 112_407_347,
          download_bytes: 16_777_216,
          active_upload_minutes: 9,
          active_download_minutes: 5,
          distinct_remote_ips: 648,
          distinct_remote_ports: 590,
          unique_sessions: 842,
          bidirectional_peers: 96,
          top10_peer_upload_bytes: 21_495_808,
          unknown_bytes: 79_691_776,
        },
        coverage,
        client: {
          id: laptop.id,
          name: laptop.name,
          mac: laptop.mac,
          ip: laptop.ip,
        },
      },
      {
        behavior_id: "sustained_bidirectional",
        state: "active",
        rule_version: "tb-v2",
        stable_group_id: `device:${tv.id}`,
        group: {
          kind: "device",
          gateway_id: 1,
          device_id: tv.id,
          scope: "internet",
        },
        window: windowBounds,
        consecutive_hits: 3,
        consecutive_misses: 0,
        active_since_window_end_ms: windowTo - 120_000,
        last_evaluated_window_end_ms: windowTo,
        evidence: {
          upload_bytes: 84_934_656,
          download_bytes: 142_606_336,
          active_upload_minutes: 8,
          active_download_minutes: 9,
          distinct_remote_ips: 34,
          distinct_remote_ports: 28,
          unique_sessions: 112,
          bidirectional_peers: 22,
          top10_peer_upload_bytes: 67_108_864,
          unknown_bytes: 18_874_368,
        },
        coverage,
        client: {
          id: tv.id,
          name: tv.name,
          mac: tv.mac,
          ip: tv.ip,
        },
      },
      {
        behavior_id: "device_multi_peer_upload",
        state: "active",
        rule_version: "tb-v2",
        stable_group_id: `device:${laptop.id}`,
        group: {
          kind: "device",
          gateway_id: 1,
          device_id: laptop.id,
          scope: "internet",
        },
        window: windowBounds,
        consecutive_hits: 2,
        consecutive_misses: 0,
        active_since_window_end_ms: windowTo - 60_000,
        last_evaluated_window_end_ms: windowTo,
        evidence: {
          upload_bytes: 98_566_144,
          download_bytes: 29_360_128,
          active_upload_minutes: 7,
          active_download_minutes: 6,
          distinct_remote_ips: 284,
          distinct_remote_ports: 260,
          unique_sessions: 495,
          bidirectional_peers: 64,
          top10_peer_upload_bytes: 25_165_824,
          unknown_bytes: 52_428_800,
        },
        coverage,
        client: {
          id: laptop.id,
          name: laptop.name,
          mac: laptop.mac,
          ip: laptop.ip,
        },
      },
    ],
  };
}

function buildDemoBehaviorHistory(now, clients, windowPreset, behaviorFilter) {
  const spanMs = windowPresetMs(windowPreset);
  const windowTo = Math.floor(now / 60_000) * 60_000;
  const windowFrom = windowTo - spanMs;
  const laptop = clients[0];
  const tv = clients[1] ?? clients[0];

  const allEpisodes = [
    {
      behavior_id: "multi_peer_upload",
      state: "active",
      rule_version: "tb-v2",
      stable_group_id: `port:${laptop.ip}:6:51413`,
      group: {
        kind: "port",
        client_ip: laptop.ip,
        protocol: 6,
        client_port: 51413,
      },
      started_at_ms: windowTo - 1_200_000,
      ended_at_ms: null,
      active_since_window_end_ms: windowTo - 600_000,
      last_evaluated_window_end_ms: windowTo,
      peak_consecutive_hits: 6,
      peak_window: { from_ms: windowTo - 600_000, to_ms: windowTo },
      peak_evidence: {
        upload_bytes: 126_877_696,
        download_bytes: 18_874_368,
        active_upload_minutes: 9,
        active_download_minutes: 5,
        distinct_remote_ips: 682,
        distinct_remote_ports: 610,
        unique_sessions: 912,
        bidirectional_peers: 104,
        top10_peer_upload_bytes: 23_068_672,
        unknown_bytes: 84_934_656,
      },
      client: {
        id: laptop.id,
        name: laptop.name,
        mac: laptop.mac,
        ip: laptop.ip,
      },
    },
    {
      behavior_id: "sustained_download",
      state: "resolved",
      rule_version: "tb-v2",
      stable_group_id: `device:${tv.id}`,
      group: { kind: "device" },
      started_at_ms: windowTo - 14_400_000,
      ended_at_ms: windowTo - 11_700_000,
      active_since_window_end_ms: windowTo - 13_800_000,
      last_evaluated_window_end_ms: windowTo - 11_700_000,
      peak_consecutive_hits: 14,
      peak_window: {
        from_ms: windowTo - 13_200_000,
        to_ms: windowTo - 12_600_000,
      },
      peak_evidence: {
        upload_bytes: 14_680_064,
        download_bytes: 612_368_384,
        active_upload_minutes: 4,
        active_download_minutes: 10,
        distinct_remote_ips: 18,
        distinct_remote_ports: 6,
        unique_sessions: 88,
        bidirectional_peers: 10,
        top10_peer_upload_bytes: 12_582_912,
        unknown_bytes: 20_971_520,
      },
      client: {
        id: tv.id,
        name: tv.name,
        mac: tv.mac,
        ip: tv.ip,
      },
    },
    {
      behavior_id: "sustained_bidirectional",
      state: "resolved",
      rule_version: "tb-v2",
      stable_group_id: `device:${laptop.id}`,
      group: { kind: "device" },
      started_at_ms: windowTo - 2 * 86_400_000,
      ended_at_ms: windowTo - 2 * 86_400_000 + 2_400_000,
      active_since_window_end_ms: windowTo - 2 * 86_400_000 + 600_000,
      last_evaluated_window_end_ms: windowTo - 2 * 86_400_000 + 2_400_000,
      peak_consecutive_hits: 9,
      peak_window: {
        from_ms: windowTo - 2 * 86_400_000 + 600_000,
        to_ms: windowTo - 2 * 86_400_000 + 1_200_000,
      },
      peak_evidence: {
        upload_bytes: 108_003_328,
        download_bytes: 159_383_552,
        active_upload_minutes: 9,
        active_download_minutes: 8,
        distinct_remote_ips: 42,
        distinct_remote_ports: 35,
        unique_sessions: 175,
        bidirectional_peers: 28,
        top10_peer_upload_bytes: 79_691_776,
        unknown_bytes: 16_777_216,
      },
      client: {
        id: laptop.id,
        name: laptop.name,
        mac: laptop.mac,
        ip: laptop.ip,
      },
    },
  ];

  const items = allEpisodes.filter((item) => {
    const end = item.ended_at_ms ?? windowTo;
    const inRange = end >= windowFrom && item.started_at_ms <= windowTo;
    const matchesRule = !behaviorFilter || item.behavior_id === behaviorFilter;
    return inRange && matchesRule;
  });

  return {
    window: { from_ms: windowFrom, to_ms: windowTo },
    items,
  };
}

/**
 * Handle demo-mode-only or demo-enriched internal collector routes.
 * Returns `true` if handled, `false` to fall back to standard mock-collector routes.
 */
export function handleDemoInternal({
  request,
  response,
  path,
  params,
  state,
  now,
  gatewayId,
  clients,
  baseDestinations,
  topology,
}) {
  const demoDestinations = buildDemoDestinations(now, baseDestinations);

  if (path === "geo" && request.method === "GET") {
    json(response, 200, envelope(buildDemoGeoSummary(demoDestinations)));
    return true;
  }

  if (path === "destinations" && request.method === "GET") {
    const limit = Number(params.get("limit") ?? "50");
    const offset = Number(params.get("offset") ?? "0");
    json(
      response,
      200,
      envelope(demoDestinations.slice(offset, offset + limit), {
        limit,
        offset,
        total: demoDestinations.length,
      }),
    );
    return true;
  }

  if (path === "settings/retention" && request.method === "GET") {
    json(response, 200, envelope(state.retention));
    return true;
  }
  if (path === "settings/retention" && request.method === "PUT") {
    textBody(request).then((raw) => {
      try {
        const next = JSON.parse(raw);
        state.retention = {
          flow_sessions_days: Number(
            next.flow_sessions_days ?? state.retention.flow_sessions_days,
          ),
          dns_days: Number(next.dns_days ?? state.retention.dns_days),
          minute_days: Number(next.minute_days ?? state.retention.minute_days),
          hour_days: Number(next.hour_days ?? state.retention.hour_days),
          day_days: Number(next.day_days ?? state.retention.day_days),
        };
        json(response, 200, envelope(state.retention));
      } catch {
        json(response, 400, {
          schema_version: 1,
          error: { message: "invalid retention payload" },
        });
      }
    });
    return true;
  }
  if (path === "settings/retention/run" && request.method === "POST") {
    json(response, 200, envelope({ ok: true, pruned_rows: 0 }));
    return true;
  }

  if (path === "settings/icon-cache" && request.method === "GET") {
    json(response, 200, state.iconCache);
    return true;
  }
  if (path === "settings/icon-cache/clear" && request.method === "POST") {
    state.iconCache = {
      ...state.iconCache,
      entry_count: 0,
      weighted_size_bytes: 0,
    };
    json(response, 200, state.iconCache);
    return true;
  }

  if (path === "settings/reporting" && request.method === "GET") {
    json(response, 200, envelope(state.reporting));
    return true;
  }
  if (path === "settings/reporting" && request.method === "PUT") {
    textBody(request).then((raw) => {
      try {
        const next = JSON.parse(raw);
        state.reporting = {
          ...state.reporting,
          enabled: Boolean(next.enabled),
        };
        json(response, 200, envelope(state.reporting));
      } catch {
        json(response, 400, {
          schema_version: 1,
          error: { message: "invalid reporting payload" },
        });
      }
    });
    return true;
  }
  if (path === "settings/reporting/run" && request.method === "POST") {
    state.reporting = {
      ...state.reporting,
      last_attempt_at: now,
      last_success_at: now,
      last_result: "empty",
      last_error: null,
      running: false,
    };
    json(
      response,
      200,
      envelope({ status: "completed", report_id: "demo-report" }),
    );
    return true;
  }

  if (path === "settings/rules/reload" && request.method === "POST") {
    json(
      response,
      200,
      envelope({
        application_count: 420,
        selfhost_application_count: 18,
        client_count: 96,
        protocol_count: 64,
        rule_version: "2026.12.01-demo",
        updated_at_unix_ms: now,
        reloaded_at: now,
      }),
    );
    return true;
  }

  if (path === "settings/diagnostics" && request.method === "GET") {
    json(
      response,
      200,
      envelope({
        collector_version: "1.2.1-demo",
        db_backend: "local",
        db_size_bytes: 18_874_368,
        storage_usage: {
          control_plane_bytes: 18_874_368,
          policy_bytes: 2_097_152,
          quality_bytes: 8_388_608,
          sqlite_bytes: 29_360_128,
          parquet_bytes: 46_137_344,
          traffic_archive_bytes: 29_360_128,
          session_archive_bytes: 12_582_912,
          contrib_archive_bytes: 4_194_304,
          journal_bytes: 6_291_456,
          total_bytes: 81_788_928,
        },
        gateway: {
          id: gatewayId,
          name: "OpenWrt Demo Gateway",
          agent_version: "1.2.1-demo",
          kernel_version: "6.6.82",
          openwrt_version: "24.10.0",
          last_seen: now - 2_000,
        },
        active_flows: 48,
        unknown_ratio: 0.08,
        geo_enabled: true,
        topology,
        retention: state.retention,
        classification: {
          classifier_version: "1.2.1-demo",
          availability: "ready",
          last_error: null,
          stats: {
            application_count: 420,
            selfhost_application_count: 18,
            client_count: 96,
            protocol_count: 64,
            rule_version: "2026.12.01-demo",
            updated_at_unix_ms: now - 3_600_000,
          },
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
          dpi_success_rate: 0.91,
          sample_drops: 10,
          sample_drop_rate: 0.0005,
          new_flows: 18240,
          bytes_per_new_flow: 1173.25,
          classified_by_dpi: 7200,
          classified_by_dpi_rate: 0.8,
        },
      }),
    );
    return true;
  }

  if (path === "insights" && request.method === "GET") {
    const laptop = clients[0];
    json(
      response,
      200,
      envelope([
        {
          id: "insight-demo-fanout",
          category: "destination",
          code: "destination.fanout_spike",
          severity: "warning",
          time: now - 3_000,
          source: "traffic_analysis",
          affected_client: {
            id: laptop.id,
            name: laptop.name,
            ip: laptop.ip,
            mac: laptop.mac,
          },
          params: {
            distinct_destinations: 648,
            baseline_destinations: 42,
            ratio: 15.4,
          },
          evidence: {
            distinct_remote_ips: 648,
            top_ports: [51413, 443],
          },
        },
        {
          id: "insight-nested-evidence",
          category: "classification",
          code: "classification.unknown_ratio_high",
          severity: "info",
          time: now - 15_000,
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

  if (path === "insights/behaviors" && request.method === "GET") {
    const { windowBounds, windowTo, coverage, items } = buildDemoBehaviorItems(
      now,
      clients,
    );
    json(
      response,
      200,
      envelope({
        contract: "insights-behaviors-summary-v1",
        availability_state: "ready",
        scope: "internet",
        window: windowBounds,
        computed_at_ms: windowTo + 4_000,
        coverage,
        active_count: items.length,
        truncated: false,
        items,
      }),
    );
    return true;
  }

  if (path === "insights/behavior-history" && request.method === "GET") {
    const { window, items } = buildDemoBehaviorHistory(
      now,
      clients,
      params.get("window") ?? "24h",
      params.get("behavior_id") ?? "",
    );
    json(
      response,
      200,
      envelope({
        contract: "insights-behaviors-history-v1",
        availability_state: "ready",
        scope: "internet",
        window,
        retention_days: 30,
        truncated: false,
        items,
      }),
    );
    return true;
  }

  if (path.startsWith("clients/") && request.method === "PUT") {
    const [, id] = path.split("/");
    const client = clients.find((row) => String(row.id) === id);
    if (!client) {
      json(response, 404, {
        schema_version: 1,
        error: { message: "client not found" },
      });
      return true;
    }
    textBody(request).then((raw) => {
      try {
        const body = JSON.parse(raw);
        const current = state.clientOverrides.get(client.id) ?? {};
        const next = {
          ...current,
          name: typeof body.name === "string" ? body.name : null,
          device_type:
            typeof body.device_type === "string" ? body.device_type : null,
        };
        state.clientOverrides.set(client.id, next);
        const updated = {
          ...client,
          name: next.name || client.name,
          identity: client.identity
            ? {
                ...client.identity,
                device_type: next.device_type ?? client.identity.device_type,
              }
            : client.identity,
        };
        json(response, 200, envelope({ client: updated }));
      } catch {
        json(response, 400, {
          schema_version: 1,
          error: { message: "invalid client payload" },
        });
      }
    });
    return true;
  }

  if (path.startsWith("clients/") && request.method === "GET") {
    const [, id, relation] = path.split("/");
    if (relation === "behavior-history") {
      const client = clients.find((row) => String(row.id) === id) ?? clients[0];
      const { window, items } = buildDemoBehaviorHistory(
        now,
        clients,
        params.get("window") ?? "24h",
        params.get("behavior_id") ?? "",
      );
      const clientItems = items
        .filter((item) => item.client.id === client.id)
        .map((item) => {
          const { client: ignoredClient, ...episode } = item;
          void ignoredClient;
          return episode;
        });
      json(
        response,
        200,
        envelope({
          contract: "client-behaviors-history-v1",
          availability_state: "ready",
          scope: "internet",
          window,
          retention_days: 30,
          truncated: false,
          items: clientItems,
        }),
      );
      return true;
    }
    if (relation === "behaviors") {
      const client = clients.find((row) => String(row.id) === id) ?? clients[0];
      const { windowBounds, windowTo, coverage, items } =
        buildDemoBehaviorItems(now, clients);
      const clientItems = items
        .filter((item) => item.client.id === client.id)
        .map((item) => {
          const { client: ignoredClient, ...behavior } = item;
          void ignoredClient;
          return behavior;
        });
      json(
        response,
        200,
        envelope({
          contract: "client-behaviors-v1",
          availability_state: "ready",
          scope: "internet",
          window: windowBounds,
          computed_at_ms: windowTo + 4_000,
          coverage,
          truncated: false,
          items: clientItems,
        }),
      );
      return true;
    }
  }

  return false;
}
