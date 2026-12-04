use super::*;

pub(super) const HG7_T0: u64 = 19_676 * DAY;

struct Hg7F1Oracle {
    t0: u64,
    split: u64,
    end: u64,
    sub_from: u64,
    sub_to: u64,
    minute1_bytes: u64,
    left_bytes: u64,
    right_bytes: u64,
    all_bytes: u64,
    sub_session_bytes: u64,
    sub_session_count: usize,
}

pub(super) fn hg7_fixture(
    gateway_id: &str,
    created_at: u64,
    batches: &[(TelemetryBatch, Vec<FlowAttribution>, u64)],
) -> (tempfile::TempDir, CollectorState) {
    let dir = tempfile::tempdir().unwrap();
    let mut sqlite = SqliteStorage::open_control_plane_in_memory().unwrap();
    sqlite
        .save_gateway(gateway_id, "hg7-router", "test", &[7; 32], created_at)
        .unwrap();
    let mut backend = TrafficEngine::open(dir.path()).unwrap();
    for (batch, attributions, received_at) in batches {
        assert_eq!(
            sqlite
                .persist_traffic_batch(&mut backend, batch, attributions, &[], *received_at)
                .unwrap(),
            PersistDisposition::Accepted
        );
    }
    drop(backend);
    let state =
        CollectorState::with_storage("test", sqlite, crate::ClassifierHandle::test_default())
            .unwrap()
            .with_traffic_store(dir.path())
            .unwrap();
    state.lock().geo_provider = Arc::new(FixtureGeo);
    *state.query_geo.write().unwrap() = Arc::new(FixtureGeo);
    assert_no_legacy_tables(&state);
    (dir, state)
}

fn hg7_f1_fixture() -> (tempfile::TempDir, CollectorState, Hg7F1Oracle) {
    let t0 = HG7_T0;
    let split = t0 + 2 * MINUTE;
    let end = t0 + 5 * MINUTE;
    let sub_from = t0 + 30_000;
    let sub_to = t0 + 90_000;
    let mac1 = vec![0x02, 0x11, 0x22, 0x33, 0x44, 0x01];
    let mac2 = vec![0x02, 0x11, 0x22, 0x33, 0x44, 0x02];
    let c1 = vec![10, 0, 1, 10];
    let c2 = vec![10, 0, 1, 11];
    let c_unidentified = vec![10, 0, 1, 99];

    let mut batches = Vec::new();
    let mut minute1_bytes = 0_u64;
    let mut left_bytes = 0_u64;
    let mut right_bytes = 0_u64;
    let mut sub_session_bytes = 0_u64;
    let mut sub_session_count = 0_usize;

    for minute_idx in 0_u64..5 {
        let batch_ts = t0 + minute_idx * MINUTE;
        let mut flows = Vec::with_capacity(250);
        let mut attrs = Vec::with_capacity(250);

        for i in 0_u64..200 {
            let flow_idx = minute_idx * 200 + i;
            let is_download = flow_idx % 2 == 0;
            let (client_ip, client_mac) = match flow_idx % 5 {
                0 | 1 => (c1.clone(), mac1.clone()),
                2 | 3 => (c2.clone(), mac2.clone()),
                _ => (c_unidentified.clone(), Vec::new()),
            };
            let bytes = 1_000 + (flow_idx % 17) * 100;
            let pkts = 4 + (flow_idx % 5);
            let start = batch_ts + i * 200;
            let flow_end = start + 1_500;
            let attr = if flow_idx % 3 == 0 {
                FlowAttribution {
                    domain: Some("rr1.googlevideo.com".into()),
                    organization_id: "google".into(),
                    application_id: "youtube".into(),
                    category_id: "video".into(),
                    traffic_role: "streaming".into(),
                    protocol_id: "quic".into(),
                    organization_confidence: 0.95,
                    application_confidence: 0.95,
                    protocol_confidence: 0.95,
                    reason: "oracle:youtube".into(),
                    evidence_json: "[]".into(),
                    ..Default::default()
                }
            } else {
                FlowAttribution {
                    domain: Some("cdn.example.com".into()),
                    organization_id: "cloudflare".into(),
                    application_id: "cloudflare".into(),
                    category_id: "cdn".into(),
                    traffic_role: "streaming".into(),
                    protocol_id: "tls".into(),
                    organization_confidence: 0.90,
                    application_confidence: 0.90,
                    protocol_confidence: 0.90,
                    reason: "oracle:cloudflare".into(),
                    evidence_json: "[]".into(),
                    ..Default::default()
                }
            };
            let emit_separate_zero_end = flow_idx % 4 == 0;
            let remote_ip = vec![93, 184, 216, u8::try_from(10 + (flow_idx % 20)).unwrap()];
            let protocol = if flow_idx % 3 == 0 { 17 } else { 6 };
            let client_port = u32::try_from(30_000 + flow_idx).unwrap();
            let direction = if is_download {
                Direction::Download as i32
            } else {
                Direction::Upload as i32
            };

            flows.push(FlowDelta {
                ip_version: 4,
                protocol,
                client_ip: client_ip.clone(),
                client_port,
                remote_ip: remote_ip.clone(),
                remote_port: 443,
                direction,
                scope: FlowScope::Internet as i32,
                upload_bytes: if is_download { 0 } else { bytes },
                download_bytes: if is_download { bytes } else { 0 },
                packets: pkts,
                first_seen_unix_ms: start,
                last_seen_unix_ms: flow_end,
                lifecycle: if emit_separate_zero_end {
                    FlowLifecycle::Active as i32
                } else {
                    FlowLifecycle::Ended as i32
                },
                client_mac: client_mac.clone(),
                policy_flow_id: format!("pf-f1-{flow_idx}"),
                ..FlowDelta::default()
            });
            attrs.push(attr.clone());

            if emit_separate_zero_end {
                flows.push(FlowDelta {
                    ip_version: 4,
                    protocol,
                    client_ip,
                    client_port,
                    remote_ip,
                    remote_port: 443,
                    direction,
                    scope: FlowScope::Internet as i32,
                    upload_bytes: 0,
                    download_bytes: 0,
                    packets: 0,
                    first_seen_unix_ms: start,
                    last_seen_unix_ms: flow_end + 500,
                    lifecycle: FlowLifecycle::Ended as i32,
                    client_mac,
                    policy_flow_id: format!("pf-f1-{flow_idx}"),
                    ..FlowDelta::default()
                });
                attrs.push(attr);
            }

            if minute_idx == 1 {
                minute1_bytes += bytes;
            }
            if minute_idx < 2 {
                left_bytes += bytes;
            } else {
                right_bytes += bytes;
            }
            // Zero-byte Ended control deltas set ended_at_ms without advancing
            // traffic-bearing last_seen_at_ms, which governs [from, to) session scans.
            if (sub_from..sub_to).contains(&flow_end) {
                sub_session_bytes += bytes;
                sub_session_count += 1;
            }
        }

        let devices = if minute_idx == 0 {
            vec![
                DeviceObservation {
                    mac: mac1.clone(),
                    ip: c1.clone(),
                    hostname: "laptop-1".into(),
                    last_seen_unix_ms: t0,
                    dhcp: None,
                },
                DeviceObservation {
                    mac: mac2.clone(),
                    ip: c2.clone(),
                    hostname: "phone-2".into(),
                    last_seen_unix_ms: t0,
                    dhcp: None,
                },
            ]
        } else {
            Vec::new()
        };

        batches.push((
            TelemetryBatch {
                gateway_id: "gw-1".into(),
                boot_id: "boot-f1".into(),
                sequence: minute_idx + 1,
                sent_at: batch_ts,
                flows,
                device_observations: devices,
                ..TelemetryBatch::default()
            },
            attrs,
            batch_ts + 100,
        ));
    }

    let (dir, state) = hg7_fixture("gw-1", t0, &batches);
    let oracle = Hg7F1Oracle {
        t0,
        split,
        end,
        sub_from,
        sub_to,
        minute1_bytes,
        left_bytes,
        right_bytes,
        all_bytes: left_bytes + right_bytes,
        sub_session_bytes,
        sub_session_count,
    };
    (dir, state, oracle)
}

fn hg7_f8_fixture() -> (tempfile::TempDir, CollectorState, u64, u64) {
    let t0 = HG7_T0;
    let mac1 = vec![0x02, 0x11, 0x22, 0x33, 0x44, 0x71];
    let ip4 = vec![192, 168, 1, 50];
    let ip6_slaac = vec![
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x50,
    ];
    let ip6_temp = vec![
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34,
    ];
    let ip6_remote = vec![
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99, 0x99,
    ];
    let nas_ip6 = vec![0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x02];

    let attr_web = FlowAttribution {
        domain: Some("example.org".into()),
        organization_id: "unknown".into(),
        application_id: "web".into(),
        category_id: "web".into(),
        traffic_role: "streaming".into(),
        protocol_id: "tls".into(),
        organization_confidence: 0.90,
        application_confidence: 0.90,
        protocol_confidence: 0.90,
        reason: "oracle:web".into(),
        evidence_json: "[]".into(),
        ..Default::default()
    };
    let attr_internal = FlowAttribution {
        domain: None,
        organization_id: "unknown".into(),
        application_id: "smb".into(),
        category_id: "storage".into(),
        traffic_role: "streaming".into(),
        protocol_id: "smb".into(),
        organization_confidence: 0.95,
        application_confidence: 0.95,
        protocol_confidence: 0.95,
        reason: "oracle:smb".into(),
        evidence_json: "[]".into(),
        ..Default::default()
    };

    let flows = vec![
        FlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: ip4.clone(),
            client_port: 43_001,
            remote_ip: vec![93, 184, 216, 40],
            remote_port: 443,
            direction: Direction::Download as i32,
            scope: FlowScope::Internet as i32,
            upload_bytes: 0,
            download_bytes: 12_000,
            packets: 12,
            first_seen_unix_ms: t0,
            last_seen_unix_ms: t0 + 1_000,
            lifecycle: FlowLifecycle::Ended as i32,
            client_mac: mac1.clone(),
            policy_flow_id: "pf-f8-v4".into(),
            ..FlowDelta::default()
        },
        FlowDelta {
            ip_version: 6,
            protocol: 6,
            client_ip: ip6_slaac.clone(),
            client_port: 43_002,
            remote_ip: ip6_remote,
            remote_port: 443,
            direction: Direction::Upload as i32,
            scope: FlowScope::Internet as i32,
            upload_bytes: 8_000,
            download_bytes: 0,
            packets: 8,
            first_seen_unix_ms: t0,
            last_seen_unix_ms: t0 + 2_000,
            lifecycle: FlowLifecycle::Ended as i32,
            client_mac: mac1.clone(),
            policy_flow_id: "pf-f8-v6-ext".into(),
            ..FlowDelta::default()
        },
        FlowDelta {
            ip_version: 6,
            protocol: 6,
            client_ip: ip6_temp.clone(),
            client_port: 43_003,
            remote_ip: nas_ip6,
            remote_port: 445,
            direction: Direction::Upload as i32,
            scope: FlowScope::Internal as i32,
            upload_bytes: 5_000,
            download_bytes: 0,
            packets: 5,
            first_seen_unix_ms: t0,
            last_seen_unix_ms: t0 + 3_000,
            lifecycle: FlowLifecycle::Ended as i32,
            client_mac: mac1.clone(),
            policy_flow_id: "pf-f8-v6-lan".into(),
            ..FlowDelta::default()
        },
        FlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: vec![192, 168, 1, 200],
            client_port: 43_004,
            remote_ip: vec![93, 184, 216, 41],
            remote_port: 443,
            direction: Direction::Download as i32,
            scope: FlowScope::Internet as i32,
            upload_bytes: 0,
            download_bytes: 3_000,
            packets: 3,
            first_seen_unix_ms: t0,
            last_seen_unix_ms: t0 + 4_000,
            lifecycle: FlowLifecycle::Ended as i32,
            client_mac: Vec::new(),
            policy_flow_id: "pf-f8-unid".into(),
            ..FlowDelta::default()
        },
    ];
    let attrs = vec![attr_web.clone(), attr_web.clone(), attr_internal, attr_web];
    let batch = TelemetryBatch {
        gateway_id: "gw-1".into(),
        boot_id: "boot-f8".into(),
        sequence: 1,
        sent_at: t0,
        flows,
        device_observations: vec![
            DeviceObservation {
                mac: mac1.clone(),
                ip: ip4,
                hostname: "dualstack-host".into(),
                last_seen_unix_ms: t0,
                dhcp: None,
            },
            DeviceObservation {
                mac: mac1.clone(),
                ip: ip6_slaac,
                hostname: "dualstack-host".into(),
                last_seen_unix_ms: t0 + 100,
                dhcp: None,
            },
            DeviceObservation {
                mac: mac1,
                ip: ip6_temp,
                hostname: "dualstack-host".into(),
                last_seen_unix_ms: t0 + 200,
                dhcp: None,
            },
        ],
        ..TelemetryBatch::default()
    };

    let (dir, state) = hg7_fixture("gw-1", t0, &[(batch, attrs, t0 + 5_000)]);
    let exp_inet = 12_000 + 8_000 + 3_000;
    let exp_all = exp_inet + 5_000;
    (dir, state, exp_inet, exp_all)
}

fn sum_traffic_fields(items: &[Value]) -> u64 {
    items
        .iter()
        .map(|item| {
            item["upload_bytes"].as_u64().unwrap() + item["download_bytes"].as_u64().unwrap()
        })
        .sum()
}

async fn collect_flows_http(
    state: &CollectorState,
    from: u64,
    to: u64,
    extra: &str,
) -> (usize, u64) {
    let base = format!("http://localhost/internal/flows?from={from}&to={to}&limit=100{extra}");
    let mut url = reqwest::Url::parse(&base).unwrap();
    let mut count = 0_usize;
    let mut total_bytes = 0_u64;
    loop {
        let uri = format!("{}?{}", url.path(), url.query().unwrap());
        let page = ok(state, &uri).await;
        let items = page["data"].as_array().unwrap();
        count += items.len();
        total_bytes += sum_traffic_fields(items);
        let Some(cursor) = page["pagination"]["next_cursor"].as_str() else {
            break;
        };
        url = reqwest::Url::parse(&base).unwrap();
        url.query_pairs_mut().append_pair("cursor", cursor);
    }
    (count, total_bytes)
}

#[tokio::test]
async fn hg7_http_f1_half_open_windows_match_oracle_and_storage() {
    use netqmon_storage::query::TimeWindow;

    let (_dir, state, f1) = hg7_f1_fixture();
    let mut window_totals = Vec::new();

    for (label, from, to, exp_bytes, exp_points, aligned) in [
        ("[T0,T0+2m)", f1.t0, f1.split, f1.left_bytes, 2usize, true),
        (
            "[T0+2m,T0+5m)",
            f1.split,
            f1.end,
            f1.right_bytes,
            3usize,
            true,
        ),
        ("[T0,T0+5m)", f1.t0, f1.end, f1.all_bytes, 5usize, true),
        (
            "[T0+30s,T0+90s)",
            f1.sub_from,
            f1.sub_to,
            f1.left_bytes,
            2usize,
            false,
        ),
    ] {
        // 1. Storage baseline: `query_window` filters minute facts by bucket_start_ms in
        // [from, to), while `QueryEngine::execute_rollup` (used by HTTP) expands sub-minute
        // bounds to overlapping minute buckets [effective_from, effective_to).
        let (effective_from, effective_to) = if aligned {
            (from, to)
        } else {
            (f1.t0, f1.split)
        };
        let (storage_effective_bytes, storage_exact_bytes, storage_rollup_bytes) = {
            let queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
            let effective: u64 = queries
                .backend
                .query_window(TimeWindow {
                    from_ms: effective_from as i64,
                    to_ms: effective_to as i64,
                })
                .unwrap()
                .into_iter()
                .map(|fact| fact.upload_bytes + fact.download_bytes)
                .sum();
            let exact: u64 = queries
                .backend
                .query_window(TimeWindow {
                    from_ms: from as i64,
                    to_ms: to as i64,
                })
                .unwrap()
                .into_iter()
                .map(|fact| fact.upload_bytes + fact.download_bytes)
                .sum();
            let rollup: u64 = queries
                .engine
                .execute_rollup(
                    &queries.backend,
                    netqmon_storage::query::QueryPlan {
                        window: TimeWindow {
                            from_ms: from as i64,
                            to_ms: to as i64,
                        },
                        tier: None,
                        dimension: netqmon_storage::query::Dimension::Total,
                        limit: netqmon_storage::query::MAX_PAGE_END,
                        offset: 0,
                    },
                    netqmon_storage::query::RollupProjection::default(),
                )
                .unwrap()
                .rows
                .into_iter()
                .map(|row| row.traffic.upload_bytes + row.traffic.download_bytes)
                .sum();
            (effective, exact, rollup)
        };
        assert_eq!(
            storage_effective_bytes, exp_bytes,
            "{label}: storage query_window(effective)"
        );
        assert_eq!(
            storage_rollup_bytes, exp_bytes,
            "{label}: storage execute_rollup"
        );
        if aligned {
            assert_eq!(
                storage_exact_bytes, exp_bytes,
                "{label}: storage query_window(exact)"
            );
        } else {
            assert_eq!(
                storage_exact_bytes, f1.minute1_bytes,
                "{label}: storage query_window(sub-minute bucket_start_ms)"
            );
        }

        // 2. DestinationQuery (/internal/destinations)
        let dest = ok(
            &state,
            &format!("/internal/destinations?from={from}&to={to}&limit=200"),
        )
        .await;
        let dest_rows = dest["data"].as_array().unwrap();
        let dest_bytes = sum_traffic_fields(dest_rows);
        assert_eq!(dest_bytes, exp_bytes, "{label}: destinations bytes");
        assert_eq!(dest["pagination"]["total"], 20, "{label}: dest groups");
        assert_eq!(dest_rows[0]["country_code"], "US", "{label}: geo enrich");
        assert_eq!(dest_rows[0]["asn"], 64_496, "{label}: asn enrich");

        // 3. GeoQuery (/internal/geo)
        let geo = ok(&state, &format!("/internal/geo?from={from}&to={to}")).await;
        assert_eq!(geo["data"]["enabled"], true, "{label}");
        let geo_bytes = geo["data"]["top_countries"][0]["bytes"].as_u64().unwrap();
        let geo_asn_bytes = geo["data"]["top_asns"][0]["bytes"].as_u64().unwrap();
        let geo_dist_bytes: u64 = geo["data"]["country_distribution"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["bytes"].as_u64().unwrap())
            .sum();
        assert_eq!(geo_bytes, exp_bytes, "{label}: geo top_countries");
        assert_eq!(geo_asn_bytes, exp_bytes, "{label}: geo top_asns");
        assert_eq!(geo_dist_bytes, exp_bytes, "{label}: geo distribution");

        // 4. TrafficQuery (/internal/traffic)
        let traffic = ok(&state, &format!("/internal/traffic?from={from}&to={to}")).await;
        let points = traffic["data"]["points"].as_array().unwrap();
        assert_eq!(points.len(), exp_points, "{label}: traffic points len");
        let traffic_point_bytes = sum_traffic_fields(points);
        let breakdown = traffic["data"]["breakdown"].as_array().unwrap();
        assert_eq!(breakdown.len(), 1, "{label}: total breakdown row");
        assert_eq!(breakdown[0]["id"], "total", "{label}");
        let traffic_breakdown_bytes = sum_traffic_fields(breakdown);
        assert_eq!(traffic_point_bytes, exp_bytes, "{label}: traffic points");
        assert_eq!(
            traffic_breakdown_bytes, exp_bytes,
            "{label}: traffic breakdown"
        );

        // 5. Precision metadata parity across endpoints
        if aligned {
            assert!(dest.get("precision").is_none(), "{label}: dest precision");
            assert!(geo.get("precision").is_none(), "{label}: geo precision");
            assert!(
                traffic.get("precision").is_none(),
                "{label}: traffic precision"
            );
        } else {
            let expected_precision = json!({
                "tier": "minute",
                "bucket_ms": MINUTE,
                "effective_from": f1.t0,
                "effective_to": f1.split,
                "slices": [{
                    "tier": "minute",
                    "bucket_ms": MINUTE,
                    "from": f1.t0,
                    "to": f1.split,
                }],
            });
            assert_eq!(dest["precision"], expected_precision, "{label}");
            assert_eq!(geo["precision"], expected_precision, "{label}");
            assert_eq!(traffic["precision"], expected_precision, "{label}");
        }

        // 6. InsightQuery (/internal/insights)
        let insights = ok(
            &state,
            &format!("/internal/insights?from={from}&to={to}&limit=200"),
        )
        .await;
        let insight_items = insights["data"].as_array().unwrap();
        let unknown_ratio = insight_items
            .iter()
            .find(|item| item["code"] == "classification.unknown_ratio_high")
            .unwrap_or_else(|| panic!("{label}: missing classification.unknown_ratio_high"));
        let insight_bytes = unknown_ratio["evidence"]["total_bytes"].as_u64().unwrap();
        assert_eq!(insight_bytes, exp_bytes, "{label}: insights total_bytes");
        assert_eq!(unknown_ratio["evidence"]["unknown_bytes"], 0, "{label}");
        assert_eq!(unknown_ratio["evidence"]["window_from"], from, "{label}");
        assert_eq!(unknown_ratio["evidence"]["window_to"], to, "{label}");

        // Devices & protocols first seen at t0 must appear iff t0 in [from, to).
        let expect_first_seen_at_t0 = from <= f1.t0 && f1.t0 < to;
        assert_eq!(
            insight_items
                .iter()
                .any(|item| item["code"] == "device.new_device"),
            expect_first_seen_at_t0,
            "{label}: device.new_device boundary"
        );
        assert_eq!(
            insight_items
                .iter()
                .any(|item| item["code"] == "protocol.new_protocol"),
            expect_first_seen_at_t0,
            "{label}: protocol.new_protocol boundary"
        );

        window_totals.push((
            label,
            dest_bytes,
            geo_bytes,
            traffic_point_bytes,
            insight_bytes,
        ));
    }

    // Partition additivity: [T0, T0+2m) + [T0+2m, T0+5m) == [T0, T0+5m) across all 4 endpoints.
    for idx in 1..=4 {
        let get_col = |row_idx: usize| match idx {
            1 => window_totals[row_idx].1,
            2 => window_totals[row_idx].2,
            3 => window_totals[row_idx].3,
            4 => window_totals[row_idx].4,
            _ => unreachable!(),
        };
        assert_eq!(
            get_col(0) + get_col(1),
            get_col(2),
            "partition additivity mismatch for endpoint index {idx}"
        );
    }

    // Sub-minute session boundary via HTTP (/internal/flows) vs independent F1 oracle & storage.
    let (http_sub_count, http_sub_bytes) =
        collect_flows_http(&state, f1.sub_from, f1.sub_to, "").await;
    assert_eq!(http_sub_count, f1.sub_session_count);
    assert_eq!(http_sub_bytes, f1.sub_session_bytes);
    assert!(
        http_sub_bytes < f1.left_bytes,
        "sub-minute session window must exclude sessions outside [T0+30s, T0+90s)"
    );

    let (storage_sub_count, storage_sub_bytes) = {
        let queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
        let budget = queries.engine.session_scan_budget();
        let mut count = 0_usize;
        let mut bytes = 0_u64;
        for record in queries
            .backend
            .window_session_records(&budget, f1.sub_from, f1.sub_to)
            .unwrap()
        {
            let record = record.unwrap();
            count += 1;
            bytes += record.fact.upload_bytes + record.fact.download_bytes;
        }
        (count, bytes)
    };
    assert_eq!(http_sub_count, storage_sub_count);
    assert_eq!(http_sub_bytes, storage_sub_bytes);

    // Client-scoped session endpoints (/internal/clients & /internal/clients/{id}/flows)
    // also enforce exact [sub_from, sub_to) on last_seen_at_ms.
    let sub_clients = ok(
        &state,
        &format!("/internal/clients?from={}&to={}", f1.sub_from, f1.sub_to),
    )
    .await;
    let laptop = sub_clients["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == "laptop-1")
        .unwrap();
    let laptop_id = laptop["id"].as_i64().unwrap();
    let laptop_last_seen = laptop["last_traffic_seen"].as_u64().unwrap();
    assert!(
        (f1.sub_from..f1.sub_to).contains(&laptop_last_seen),
        "last_traffic_seen {laptop_last_seen} must lie in [{}, {})",
        f1.sub_from,
        f1.sub_to
    );
    let laptop_sub_flows = ok(
        &state,
        &format!(
            "/internal/clients/{laptop_id}/flows?from={}&to={}&limit=200",
            f1.sub_from, f1.sub_to
        ),
    )
    .await;
    let laptop_flow_rows = laptop_sub_flows["data"].as_array().unwrap();
    assert!(!laptop_flow_rows.is_empty());
    assert!(laptop_flow_rows.iter().all(|row| {
        let ts = row["last_seen"].as_u64().unwrap();
        (f1.sub_from..f1.sub_to).contains(&ts)
    }));

    // Exact 1-ms half-open boundary on a real F1 session (flow 0 last traffic at t0 + 1_500).
    let exact_ts = f1.t0 + 1_500;
    let before = ok(
        &state,
        &format!("/internal/flows?from={}&to={exact_ts}&limit=200", f1.t0),
    )
    .await;
    assert!(
        before["data"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["last_seen"].as_u64().unwrap() < exact_ts),
        "[t0, exact_ts) must exclude last_seen == exact_ts"
    );
    let at_boundary = ok(
        &state,
        &format!(
            "/internal/flows?from={exact_ts}&to={}&limit=200",
            exact_ts + 1
        ),
    )
    .await;
    assert!(
        at_boundary["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["last_seen"].as_u64().unwrap() == exact_ts),
        "[exact_ts, exact_ts + 1) must include last_seen == exact_ts"
    );

    // Non-overlapping valid future window must return 200 empty across all 4 endpoints.
    let empty_from = f1.end + MINUTE;
    let empty_to = empty_from + MINUTE;
    let dest_empty = ok(
        &state,
        &format!("/internal/destinations?from={empty_from}&to={empty_to}"),
    )
    .await;
    assert_eq!(dest_empty["data"], json!([]));
    assert_eq!(dest_empty["pagination"]["total"], 0);
    let geo_empty = ok(
        &state,
        &format!("/internal/geo?from={empty_from}&to={empty_to}"),
    )
    .await;
    assert_eq!(geo_empty["data"]["top_countries"], json!([]));
    assert_eq!(geo_empty["data"]["country_distribution"], json!([]));
    let traffic_empty = ok(
        &state,
        &format!("/internal/traffic?from={empty_from}&to={empty_to}"),
    )
    .await;
    assert_eq!(traffic_empty["data"]["points"], json!([]));
    assert_eq!(traffic_empty["data"]["breakdown"][0]["upload_bytes"], 0);
    assert_eq!(traffic_empty["data"]["breakdown"][0]["download_bytes"], 0);
    let insights_empty = ok(
        &state,
        &format!("/internal/insights?from={empty_from}&to={empty_to}"),
    )
    .await;
    assert_eq!(insights_empty["data"], json!([]));
}

#[tokio::test]
async fn hg7_http_f8_scope_isolation_and_ipv6_uniformity() {
    use netqmon_storage::query::TimeWindow;

    let (_dir, state, exp_inet, exp_all) = hg7_f8_fixture();
    let from = HG7_T0;
    let to = from + MINUTE;

    let (storage_inet, storage_all) = {
        let queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
        let facts = queries
            .backend
            .query_window(TimeWindow {
                from_ms: from as i64,
                to_ms: to as i64,
            })
            .unwrap();
        let inet: u64 = facts
            .iter()
            .filter(|fact| fact.scope == FlowScope::Internet)
            .map(|fact| fact.upload_bytes + fact.download_bytes)
            .sum();
        let all: u64 = facts
            .iter()
            .map(|fact| fact.upload_bytes + fact.download_bytes)
            .sum();
        (inet, all)
    };
    assert_eq!(storage_inet, exp_inet);
    assert_eq!(storage_all, exp_all);

    // DestinationQuery (Internet-scoped, includes IPv4 + IPv6 Internet, excludes Internal fd00::2)
    let dest = ok(
        &state,
        &format!("/internal/destinations?from={from}&to={to}&limit=50"),
    )
    .await;
    let dest_rows = dest["data"].as_array().unwrap();
    assert_eq!(dest["pagination"]["total"], 3);
    assert_eq!(sum_traffic_fields(dest_rows), exp_inet);
    assert!(
        dest_rows
            .iter()
            .any(|row| row["remote_ip"] == "2001:db8::9999"),
        "Internet IPv6 destination must be present"
    );
    assert!(
        dest_rows.iter().all(|row| row["remote_ip"] != "fd00::2"),
        "Internal IPv6 destination must be excluded"
    );

    // GeoQuery (Internet-scoped)
    let geo = ok(&state, &format!("/internal/geo?from={from}&to={to}")).await;
    assert_eq!(geo["data"]["top_countries"][0]["bytes"], exp_inet);
    assert_eq!(geo["data"]["top_asns"][0]["bytes"], exp_inet);

    // TrafficQuery (default internet vs scope=all vs scope=internal)
    let traffic_inet = ok(&state, &format!("/internal/traffic?from={from}&to={to}")).await;
    assert_eq!(
        sum_traffic_fields(traffic_inet["data"]["points"].as_array().unwrap()),
        exp_inet
    );
    assert_eq!(
        sum_traffic_fields(traffic_inet["data"]["breakdown"].as_array().unwrap()),
        exp_inet
    );

    let traffic_all = ok(
        &state,
        &format!("/internal/traffic?from={from}&to={to}&scope=all"),
    )
    .await;
    assert_eq!(
        sum_traffic_fields(traffic_all["data"]["points"].as_array().unwrap()),
        exp_all
    );
    assert_eq!(
        sum_traffic_fields(traffic_all["data"]["breakdown"].as_array().unwrap()),
        exp_all
    );

    let traffic_internal = ok(
        &state,
        &format!("/internal/traffic?from={from}&to={to}&scope=internal"),
    )
    .await;
    assert_eq!(
        sum_traffic_fields(traffic_internal["data"]["breakdown"].as_array().unwrap()),
        exp_all - exp_inet
    );

    // InsightQuery (unscoped ApplicationProtocol rollup includes Internet + Internal)
    let insights = ok(
        &state,
        &format!("/internal/insights?from={from}&to={to}&limit=50"),
    )
    .await;
    let unknown_ratio = insights["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["code"] == "classification.unknown_ratio_high")
        .unwrap();
    assert_eq!(unknown_ratio["evidence"]["total_bytes"], exp_all);

    // Session HTTP isolation on F8 (/internal/flows)
    let (inet_flow_count, inet_flow_bytes) =
        collect_flows_http(&state, from, to, "&scope=internet").await;
    let (all_flow_count, all_flow_bytes) = collect_flows_http(&state, from, to, "").await;
    assert_eq!(inet_flow_count, 3);
    assert_eq!(inet_flow_bytes, exp_inet);
    assert_eq!(all_flow_count, 4);
    assert_eq!(all_flow_bytes, exp_all);
}

#[tokio::test]
async fn hg7_http_insights_sub_minute_and_minute_boundary_semantics() {
    let t0 = now_ms() / MINUTE * MINUTE - 5 * MINUTE;
    let doh = |index: u8, at: u64, upload_bytes: u64| FlowDelta {
        remote_ip: vec![1, 1, 1, 1],
        ..flow(index, at, upload_bytes)
    };
    let batches = [
        (
            batch(1, t0 + 10_000, vec![doh(1, t0 + 10_000, 100)]),
            vec![],
            t0 + 10_000,
        ),
        (
            batch(
                2,
                t0 + MINUTE + 10_000,
                vec![doh(2, t0 + MINUTE + 10_000, 200)],
            ),
            vec![],
            t0 + MINUTE + 10_000,
        ),
        (
            batch(
                3,
                t0 + 2 * MINUTE + 10_000,
                vec![doh(3, t0 + 2 * MINUTE + 10_000, 400)],
            ),
            vec![],
            t0 + 2 * MINUTE + 10_000,
        ),
    ];
    let (_dir, state) = hg7_fixture("fixture-gateway", t0, &batches);

    // Overlapping sub-minute window [T0+30s, T0+90s) expands uniformly to [T0, T0+2m)
    // across insight_window minute rows and rollup insights, excluding minute 2.
    let sub_from = t0 + 30_000;
    let sub_to = t0 + 90_000;
    let sub_insights = ok(
        &state,
        &format!("/internal/insights?from={sub_from}&to={sub_to}&limit=50"),
    )
    .await;
    let sub_items = sub_insights["data"].as_array().unwrap();
    let dns_observed: u64 = sub_items
        .iter()
        .filter(|item| item["code"] == "dns.encrypted_dns_detected")
        .map(|item| item["evidence"]["observed_bytes"].as_u64().unwrap())
        .sum();
    assert_eq!(dns_observed, 150 + 300);

    let storage_insight_bytes: u64 = {
        let queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
        queries
            .backend
            .insight_window(sub_from as i64, sub_to as i64)
            .unwrap()
            .rows
            .into_iter()
            .map(|row| (row.counts.upload + row.counts.download) as u64)
            .sum()
    };
    assert_eq!(dns_observed, storage_insight_bytes);

    let unknown_ratio = sub_items
        .iter()
        .find(|item| item["code"] == "classification.unknown_ratio_high")
        .unwrap();
    assert_eq!(unknown_ratio["evidence"]["total_bytes"], 450);

    // Exact adjacent half-open minute windows [T0+m, T0+2m) vs [T0+2m, T0+3m).
    for (from, to, exp_bytes) in [
        (t0 + MINUTE, t0 + 2 * MINUTE, 300_u64),
        (t0 + 2 * MINUTE, t0 + 3 * MINUTE, 600_u64),
    ] {
        let res = ok(
            &state,
            &format!("/internal/insights?from={from}&to={to}&limit=50"),
        )
        .await;
        let dns_sum: u64 = res["data"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|item| item["code"] == "dns.encrypted_dns_detected")
            .map(|item| item["evidence"]["observed_bytes"].as_u64().unwrap())
            .sum();
        assert_eq!(dns_sum, exp_bytes, "from={from} to={to}");
    }
}

#[tokio::test]
async fn hg7_http_empty_reversed_and_invalid_windows_return_expected_errors() {
    let (_dir, state, f1) = hg7_f1_fixture();
    let t0 = f1.t0;
    let split = f1.split;
    let overflow_to = (i64::MAX as u64) + 1;

    // Empty [t0, t0), reversed [split, t0), single-sided, and i64-overflow windows.
    for (uri, expected_status, expected_code, expected_message) in [
        // Empty windows
        (
            format!("/internal/destinations?from={t0}&to={t0}"),
            StatusCode::BAD_REQUEST,
            "invalid_time_range",
            Some("from must be less than to"),
        ),
        (
            format!("/internal/geo?from={t0}&to={t0}"),
            StatusCode::BAD_REQUEST,
            "invalid_time_range",
            Some("from must be less than to"),
        ),
        (
            format!("/internal/traffic?from={t0}&to={t0}"),
            StatusCode::BAD_REQUEST,
            "invalid_time_range",
            Some(
                "from must be less than to and both timestamps must fit signed 64-bit milliseconds",
            ),
        ),
        (
            format!("/internal/insights?from={t0}&to={t0}"),
            StatusCode::BAD_REQUEST,
            "invalid_time_range",
            Some("insight range must be ordered and no longer than 30 days"),
        ),
        // Reversed windows
        (
            format!("/internal/destinations?from={split}&to={t0}"),
            StatusCode::BAD_REQUEST,
            "invalid_time_range",
            Some("from must be less than to"),
        ),
        (
            format!("/internal/geo?from={split}&to={t0}"),
            StatusCode::BAD_REQUEST,
            "invalid_time_range",
            Some("from must be less than to"),
        ),
        (
            format!("/internal/traffic?from={split}&to={t0}"),
            StatusCode::BAD_REQUEST,
            "invalid_time_range",
            Some(
                "from must be less than to and both timestamps must fit signed 64-bit milliseconds",
            ),
        ),
        (
            format!("/internal/insights?from={split}&to={t0}"),
            StatusCode::BAD_REQUEST,
            "invalid_time_range",
            Some("insight range must be ordered and no longer than 30 days"),
        ),
        // Single-sided windows on DestinationQuery & GeoQuery
        (
            format!("/internal/destinations?from={t0}"),
            StatusCode::BAD_REQUEST,
            "invalid_time_range",
            Some("from and to must be supplied together"),
        ),
        (
            format!("/internal/destinations?to={split}"),
            StatusCode::BAD_REQUEST,
            "invalid_time_range",
            Some("from and to must be supplied together"),
        ),
        (
            format!("/internal/geo?from={t0}"),
            StatusCode::BAD_REQUEST,
            "invalid_time_range",
            Some("from and to must be supplied together"),
        ),
        (
            format!("/internal/geo?to={split}"),
            StatusCode::BAD_REQUEST,
            "invalid_time_range",
            Some("from and to must be supplied together"),
        ),
        // Single-sided future `from` >= default `to = now_ms()` on TrafficQuery & InsightQuery
        (
            format!("/internal/traffic?from={}", i64::MAX),
            StatusCode::BAD_REQUEST,
            "invalid_time_range",
            Some(
                "from must be less than to and both timestamps must fit signed 64-bit milliseconds",
            ),
        ),
        (
            format!("/internal/insights?from={}", i64::MAX),
            StatusCode::BAD_REQUEST,
            "invalid_time_range",
            Some("insight range must be ordered and no longer than 30 days"),
        ),
        // Overflow past i64::MAX / max insight span
        (
            format!("/internal/destinations?from=0&to={overflow_to}"),
            StatusCode::BAD_REQUEST,
            "invalid_time_range",
            Some("from and to must be supplied together as a valid timestamp range"),
        ),
        (
            format!("/internal/geo?from=0&to={overflow_to}"),
            StatusCode::BAD_REQUEST,
            "invalid_time_range",
            Some("from and to must be supplied together as a valid timestamp range"),
        ),
        (
            format!("/internal/traffic?from=0&to={overflow_to}"),
            StatusCode::BAD_REQUEST,
            "invalid_time_range",
            Some(
                "from must be less than to and both timestamps must fit signed 64-bit milliseconds",
            ),
        ),
        (
            format!("/internal/insights?from=0&to={overflow_to}"),
            StatusCode::BAD_REQUEST,
            "invalid_time_range",
            Some("insight range must be ordered and no longer than 30 days"),
        ),
        (
            format!("/internal/insights?from=0&to={}", 30 * DAY + 1),
            StatusCode::BAD_REQUEST,
            "invalid_time_range",
            Some("insight range must be ordered and no longer than 30 days"),
        ),
    ] {
        let (status, body) = get(&state, &uri).await;
        assert_eq!(status, expected_status, "{uri}: {body}");
        assert_eq!(body["schema_version"], 1, "{uri}: {body}");
        assert_eq!(body["error"]["code"], expected_code, "{uri}: {body}");
        if let Some(msg) = expected_message {
            assert_eq!(body["error"]["message"], msg, "{uri}: {body}");
        }
        assert!(body.get("pagination").is_some(), "{uri}: {body}");
    }

    // A multi-day insights window answers from rollups plus the retained
    // minute tail instead of failing with a budget error.
    let (status, body) = get(
        &state,
        &format!("/internal/insights?from={t0}&to={}", t0 + 2 * DAY),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Malformed / negative / unknown query fields across all 4 endpoints.
    for endpoint in ["destinations", "geo", "traffic", "insights"] {
        for query in [
            "from=-1&to=10",
            "from=0&to=not-a-number",
            &format!("from={t0}&to={split}&unexpected=1"),
        ] {
            let uri = format!("/internal/{endpoint}?{query}");
            let (status, body) = get(&state, &uri).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {body}");
            assert_eq!(body["schema_version"], 1, "{uri}: {body}");
            assert_eq!(body["error"]["code"], "invalid_query", "{uri}: {body}");
        }
    }
}
