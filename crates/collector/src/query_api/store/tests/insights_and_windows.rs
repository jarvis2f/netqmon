use super::*;

#[tokio::test]
async fn insights_and_diagnostics_share_unknown_protocol_rule() {
    let recent = now_ms() - 5 * MINUTE;
    let mac_one = vec![2, 0, 0, 0, 0, 1];
    let mac_two = vec![2, 0, 0, 0, 0, 2];
    let mut b = batch(
        1,
        recent,
        vec![
            FlowDelta {
                client_mac: mac_one.clone(),
                ..flow(1, recent, 2_000_000)
            },
            FlowDelta {
                client_mac: mac_one.clone(),
                client_port: 10_010,
                lifecycle: FlowLifecycle::Active as i32,
                ..flow(2, recent, 2_000_000)
            },
            FlowDelta {
                client_mac: mac_one.clone(),
                client_port: 10_011,
                ..flow(3, recent, 1_000_000)
            },
            // DoH encrypted DNS flow (1.1.1.1:443) with protocol:quic.
            FlowDelta {
                client_mac: mac_one.clone(),
                client_port: 10_012,
                remote_ip: vec![1, 1, 1, 1],
                ..flow(4, recent, 1_000)
            },
            // Second client has 100% pure unknown >= 1 MiB.
            FlowDelta {
                client_ip: vec![10, 0, 0, 3],
                client_mac: mac_two.clone(),
                client_port: 10_013,
                ..flow(5, recent, 1_200_000)
            },
        ],
    );
    b.device_observations = vec![
        DeviceObservation {
            mac: mac_one,
            ip: vec![10, 0, 0, 2],
            hostname: "client-mixed".into(),
            last_seen_unix_ms: recent,
            dhcp: None,
        },
        DeviceObservation {
            mac: mac_two,
            ip: vec![10, 0, 0, 3],
            hostname: "client-unknown".into(),
            last_seen_unix_ms: recent,
            dhcp: None,
        },
    ];
    let attrs = vec![
        FlowAttribution {
            application_id: "fixture-app".into(),
            protocol_id: "tls".into(),
            evidence_json: "[{\"type\":\"domain_application\"}]".into(),
            ..Default::default()
        },
        FlowAttribution {
            protocol_id: "quic".into(),
            ..Default::default()
        },
        FlowAttribution::default(),
        FlowAttribution {
            protocol_id: "quic".into(),
            ..Default::default()
        },
        FlowAttribution::default(),
    ];
    let (_dir, traffic) = fixture(&[(b, attrs)], false);
    assert_no_legacy_tables(&traffic);

    let diag = ok(&traffic, "/internal/settings/diagnostics").await;
    assert_eq!(diag["data"]["active_flows"], 1);
    // 5 sessions: 1 app, 2 protocol-only (quic), 2 pure unknown -> unknown_ratio = 2/5 = 0.4.
    assert_eq!(diag["data"]["unknown_ratio"], 0.4);
    assert_eq!(diag["data"]["recognition"]["traffic"]["total_flows"], 5);
    assert_eq!(diag["data"]["recognition"]["traffic"]["unknown_rate"], 0.4);
    assert_eq!(
        diag["data"]["recognition"]["traffic"]["protocol_only_rate"],
        0.4
    );
    assert_eq!(
        diag["data"]["recognition"]["traffic"]["application_identified_rate"],
        0.2
    );
    let recognition = &diag["data"]["recognition"]["traffic"];
    assert_eq!(recognition["denominator"], "stored_flow_sessions");
    assert_eq!(recognition["domain_application_hit_rate"], 0.2);
    assert_eq!(recognition["tls_quic_only_rate"], 0.4);

    let insights_uri = format!(
        "/internal/insights?from={}&to={}&limit=50",
        recent / MINUTE * MINUTE,
        recent + MINUTE
    );
    let insights = ok(&traffic, &insights_uri).await;
    let items = insights["data"].as_array().unwrap();
    let ratio_item = items
        .iter()
        .find(|item| item["code"] == "classification.unknown_ratio_high")
        .unwrap();
    // Pure unknown bytes = (1_000_000 + 1_200_000) * 1.5 = 3_300_000 (protocol:quic excluded).
    assert_eq!(ratio_item["evidence"]["unknown_bytes"], 3_300_000);
    assert_eq!(ratio_item["evidence"]["total_bytes"], 9_301_500);
    assert_eq!(ratio_item["severity"], "warning");
    assert_eq!(
        ratio_item["evidence"]["window_from"],
        recent / MINUTE * MINUTE
    );
    assert_eq!(ratio_item["evidence"]["window_to"], recent + MINUTE);

    let client_unknown_items: Vec<_> = items
        .iter()
        .filter(|item| item["code"] == "classification.client_unknown_ratio_high")
        .collect();
    assert_eq!(client_unknown_items.len(), 1);
    assert_eq!(
        client_unknown_items[0]["affected_client"]["name"],
        "client-unknown"
    );
    assert_eq!(
        client_unknown_items[0]["evidence"]["unknown_bytes"],
        1_800_000
    );
    let doh = items
        .iter()
        .find(|item| item["code"] == "dns.encrypted_dns_detected")
        .unwrap();
    let minute = recent / MINUTE * MINUTE;
    let id_prefix = format!("encrypted-dns-10.0.0.2-1.1.1.1-443-{minute}-");
    assert!(doh["id"].as_str().unwrap().starts_with(&id_prefix));
    assert_eq!(doh["evidence"]["observed_bytes"], 1_500);
    assert!(items.iter().any(|item| {
        item["code"] == "protocol.new_protocol" && item["params"]["protocol"] == "quic"
    }));
    assert!(items.iter().any(|item| item["code"] == "device.new_device"));
}

#[tokio::test]
async fn policy_options_use_traffic_store() {
    let b = batch(
        1,
        DAY,
        vec![
            flow(1, DAY, 100),
            FlowDelta {
                client_port: 10_010,
                ..flow(2, DAY, 80)
            },
            FlowDelta {
                client_port: 10_011,
                ..flow(3, DAY, 40)
            },
        ],
    );
    let attrs = vec![
        FlowAttribution {
            application_id: "fixture-app".into(),
            category_id: "streaming".into(),
            protocol_id: "tls".into(),
            ..Default::default()
        },
        FlowAttribution {
            protocol_id: "quic".into(),
            ..Default::default()
        },
        FlowAttribution::default(),
    ];
    let (_dir, traffic) = fixture(&[(b, attrs)], false);
    {
        let mut inner = traffic.lock();
        let now = now_ms();
        inner
            .storage
            .create_admin("user-1", "admin", "hash", now)
            .unwrap();
        inner
            .storage
            .create_session(
                "user-1",
                &crate::hash_token("test-session"),
                now,
                now + 86_400_000,
            )
            .unwrap();
    }
    assert_no_legacy_tables(&traffic);

    let (status, apps_p1) = get_auth(
        &traffic,
        "/internal/policies/options?gateway_id=fixture-gateway&kind=applications&page=1&page_size=1",
        "test-session",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(apps_p1["data"]["total"], 2);
    assert_eq!(apps_p1["data"]["items"][0]["id"], "fixture-app");

    let (status, apps_p2) = get_auth(
        &traffic,
        "/internal/policies/options?gateway_id=fixture-gateway&kind=applications&page=2&page_size=1",
        "test-session",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(apps_p2["data"]["total"], 2);
    assert_eq!(apps_p2["data"]["items"][0]["id"], "protocol:quic");

    let (status, apps_empty) = get_auth(
        &traffic,
        "/internal/policies/options?gateway_id=fixture-gateway&kind=applications&page=5&page_size=1",
        "test-session",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(apps_empty["data"]["total"], 2);
    assert_eq!(apps_empty["data"]["items"], json!([]));

    let (status, cats) = get_auth(
        &traffic,
        "/internal/policies/options?gateway_id=fixture-gateway&kind=categories",
        "test-session",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cats["data"]["total"], 1);
    assert_eq!(cats["data"]["items"][0]["id"], "streaming");

    let (status, clients) = get_auth(
        &traffic,
        "/internal/policies/options?gateway_id=fixture-gateway&kind=clients",
        "test-session",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(clients["data"]["total"], 1);
    assert_eq!(clients["data"]["items"][0]["mac"], "02:00:00:00:00:01");

    let payload = json!({
        "spec": {
            "schema_version": 1,
            "gateway_id": "fixture-gateway",
            "name": "Limit QUIC & Streaming",
            "description": "",
            "enabled": false,
            "priority": 10,
            "selectors": {
                "clients": ["02:00:00:00:00:01"],
                "applications": ["fixture-app", "protocol:quic"],
                "categories": ["streaming"],
                "min_application_confidence": 0.85
            },
            "network": { "scope": "internet", "direction": "both" },
            "action": { "type": "limit", "upload_bps": 1_000_000, "download_bps": 2_000_000 },
            "schedule": null
        }
    });
    let (status, validated) = post_json(
        &traffic,
        "/internal/policies/validate",
        Some("test-session"),
        payload.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(validated["data"]["valid"], true);
    assert_eq!(validated["data"]["errors"], json!([]));
    assert_eq!(validated["data"]["warnings"], json!([]));
    assert_eq!(
        validated["data"]["normalized_spec"]["selectors"],
        payload["spec"]["selectors"]
    );

    for kind in ["applications", "categories"] {
        let uri =
            format!("/internal/policies/options?gateway_id=fixture-gateway&kind={kind}&q=unknown");
        let (status, options) = get_auth(&traffic, &uri, "test-session").await;
        assert_eq!(status, StatusCode::OK, "{uri}: {options}");
        assert_eq!(options["data"]["total"], 0);
        assert_eq!(options["data"]["items"], json!([]));

        let mut invalid = payload.clone();
        invalid["spec"]["selectors"][kind] = json!(["unknown"]);
        let (status, rejected) = post_json(
            &traffic,
            "/internal/policies/validate",
            Some("test-session"),
            invalid,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(rejected["data"]["valid"], false);
        assert_eq!(rejected["data"]["normalized_spec"], Value::Null);
        assert_eq!(
            rejected["data"]["errors"][0]["code"],
            "unsupported_selector"
        );
        assert_eq!(
            rejected["data"]["errors"][0]["path"],
            format!("selectors.{kind}[0]")
        );
    }
}

#[tokio::test]
async fn client_associations_count_cross_minute_session_once() {
    let first_seen = DAY + 1_000;
    let last_seen = DAY + MINUTE + 2_000;
    let first = FlowDelta {
        lifecycle: FlowLifecycle::Active as i32,
        ..flow(1, first_seen, 100)
    };
    let last = FlowDelta {
        first_seen_unix_ms: first_seen,
        ..flow(1, last_seen, 60)
    };
    let attr = FlowAttribution {
        application_id: "fixture-app".into(),
        category_id: "streaming".into(),
        protocol_id: "tls".into(),
        domain: Some("fixture.example".into()),
        confidence: 0.9,
        ..Default::default()
    };
    let fixtures = [
        (batch(1, first_seen, vec![first]), vec![attr.clone()]),
        (batch(2, last_seen, vec![last]), vec![attr]),
    ];
    let (_dir, traffic) = fixture(&fixtures, false);
    let to = DAY + 2 * MINUTE;
    let mut expected = Vec::new();
    for from in [DAY, DAY + MINUTE] {
        for relation in ["applications", "domains", "destinations"] {
            let uri = format!("/internal/clients/1/{relation}?from={from}&to={to}&scope=all");
            expected.push((frozen_v1_http("tests", 1818, &uri), uri));
        }
    }
    assert_no_legacy_tables(&traffic);
    for (legacy, uri) in expected {
        let actual = ok(&traffic, &uri).await;
        assert_eq!(actual, legacy, "{uri}");
        assert_eq!(actual["data"].as_array().unwrap().len(), 1);
        let row = &actual["data"][0];
        assert_eq!(row["flow_count"], 1, "{uri}");
        assert_eq!(row["last_seen"], last_seen, "{uri}");
        assert_eq!(row["upload_bytes"], 160, "{uri}");
        assert_eq!(row["download_bytes"], 80, "{uri}");
        assert_eq!(row["packets"], 8, "{uri}");
    }
    let traffic = ok(
        &traffic,
        &format!("/internal/clients/1/traffic?from={DAY}&to={to}&scope=all"),
    )
    .await;
    let points = traffic["data"]["points"].as_array().unwrap();
    assert_eq!(points.len(), 2);
    assert!(points.iter().all(|point| point["flow_count"] == 1));
}

#[tokio::test]
async fn realtime_and_history_share_effective_application_groups() {
    let at = now_ms() / MINUTE * MINUTE - MINUTE;
    let b = batch(
        1,
        at,
        vec![flow(1, at, 100), flow(2, at, 50), flow(3, at, 25)],
    );
    let attrs = vec![
        FlowAttribution {
            protocol_id: "quic".into(),
            ..Default::default()
        },
        FlowAttribution::default(),
        FlowAttribution {
            application_id: "fixture-app".into(),
            protocol_id: "quic".into(),
            ..Default::default()
        },
    ];
    let (_dir, traffic) = fixture(&[(b.clone(), attrs.clone())], false);
    {
        let mut inner = traffic.lock();
        inner.realtime.update(&b, &attrs, at, at);
        inner.realtime.publish_pending(tokio::time::Instant::now());
    }
    assert_no_legacy_tables(&traffic);

    let window = format!("from={at}&to={}", at + MINUTE);
    let overview = ok(&traffic, "/internal/overview").await;
    let ranking = ok(&traffic, &format!("/internal/applications?{window}")).await;
    let history = ok(
        &traffic,
        &format!("/internal/traffic?{window}&group_by=application"),
    )
    .await;

    let realtime = overview["data"]["realtime"]["applications"]
        .as_object()
        .unwrap();
    assert_eq!(realtime.len(), 3);
    assert_eq!(realtime["protocol:quic"]["upload_bytes_per_second"], 100);
    assert_eq!(realtime["unknown"]["upload_bytes_per_second"], 50);
    assert_eq!(realtime["fixture-app"]["upload_bytes_per_second"], 25);
    for (rows, id_field) in [
        (&ranking["data"], "application_id"),
        (&history["data"]["breakdown"], "id"),
    ] {
        let rows = rows.as_array().unwrap();
        assert_eq!(rows.len(), realtime.len());
        for row in rows {
            let group = row[id_field].as_str().unwrap();
            assert_eq!(
                row["upload_bytes"],
                realtime[group]["upload_bytes_per_second"]
            );
            assert_eq!(
                row["download_bytes"],
                realtime[group]["download_bytes_per_second"]
            );
        }
    }
    let searched = ok(&traffic, "/internal/flows?search=unknown").await;
    assert_eq!(searched["data"].as_array().unwrap().len(), 1);
    assert_eq!(searched["data"][0]["remote_ip"], "198.51.100.2");
}

#[tokio::test]
async fn traffic_session_endpoints_enforce_scan_budgets_and_deadline() {
    let at = now_ms() - MINUTE;
    let flows = (1..=64)
        .map(|index| flow(index, at, u64::from(index)))
        .collect();
    let (_dir, traffic) = fixture(&[(batch(1, at, flows), vec![])], false);
    assert_no_legacy_tables(&traffic);
    let queries = traffic.traffic_queries.as_ref().unwrap();
    let scan_endpoints = [
        "/internal/flows?limit=1&search=198.51.100.1".to_owned(),
        format!(
            "/internal/clients/1/domains?from={at}&to={}&limit=1",
            at + MINUTE
        ),
    ];
    for (limits, status, code, message) in [
        (
            QueryLimits {
                hot_scan_rows: 32,
                ..QueryLimits::default()
            },
            StatusCode::UNPROCESSABLE_ENTITY,
            "query_budget_exceeded",
            "session rows",
        ),
        (
            QueryLimits {
                scan_bytes: 1,
                ..QueryLimits::default()
            },
            StatusCode::UNPROCESSABLE_ENTITY,
            "query_budget_exceeded",
            "session bytes",
        ),
    ] {
        queries.lock().unwrap().engine = QueryEngine::new(limits).unwrap();
        for uri in &scan_endpoints {
            let (actual_status, body) = get(&traffic, uri).await;
            assert_eq!(actual_status, status, "{uri}: {body}");
            assert_eq!(
                body["error"],
                json!({ "code": code, "message": message }),
                "{uri}"
            );
        }
        let (diag_status, diag_body) = get(&traffic, "/internal/settings/diagnostics").await;
        if status == StatusCode::GATEWAY_TIMEOUT {
            assert_eq!(
                diag_status, status,
                "/internal/settings/diagnostics: {diag_body}"
            );
            assert_eq!(
                diag_body["error"],
                json!({ "code": code, "message": message }),
                "/internal/settings/diagnostics"
            );
        } else {
            assert_eq!(
                diag_status,
                StatusCode::OK,
                "/internal/settings/diagnostics: {diag_body}"
            );
            assert_eq!(diag_body["data"]["session_records"], 64, "{diag_body}");
            assert_eq!(
                diag_body["data"]["recognition"]["traffic"]["total_flows"], 64,
                "{diag_body}"
            );
        }
    }

    // A deadline expiry reports the timeout for the global flows search, but a
    // client relation returns the groups proven so far instead of failing.
    queries.lock().unwrap().engine = QueryEngine::new(QueryLimits {
        timeout: std::time::Duration::from_nanos(1),
        ..QueryLimits::default()
    })
    .unwrap();
    let (status, body) = get(&traffic, &scan_endpoints[0]).await;
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT, "{body}");
    assert_eq!(
        body["error"],
        json!({ "code": "query_timeout", "message": "traffic query timed out" })
    );
    let (status, body) = get(&traffic, &scan_endpoints[1]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (diag_status, diag_body) = get(&traffic, "/internal/settings/diagnostics").await;
    assert_eq!(diag_status, StatusCode::GATEWAY_TIMEOUT, "{diag_body}");
    assert_eq!(
        diag_body["error"],
        json!({ "code": "query_timeout", "message": "traffic query timed out" })
    );
}

#[tokio::test]
async fn insights_reads_minutes_when_the_session_scan_would_exceed_its_budget() {
    let at = now_ms() - MINUTE;
    // Distinct client ports produce 64 sessions but one shared minute row.
    let flows = (1..=64)
        .map(|index| FlowDelta {
            remote_ip: vec![1, 1, 1, 1],
            ..flow(index, at, 100)
        })
        .collect();
    let (_dir, traffic) = fixture(&[(batch(1, at, flows), vec![])], false);
    let queries = traffic.traffic_queries.as_ref().unwrap();
    queries.lock().unwrap().engine = QueryEngine::new(QueryLimits {
        hot_scan_rows: 32,
        ..QueryLimits::default()
    })
    .unwrap();

    let (status, body) = get(&traffic, "/internal/flows?limit=1&sort=upload").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body["error"]["message"], "session rows");

    let uri = format!(
        "/internal/insights?from={}&to={}",
        at / MINUTE * MINUTE,
        at + MINUTE
    );
    let response = ok(&traffic, &uri).await;
    let items = response["data"].as_array().unwrap();
    let dns = items
        .iter()
        .find(|item| item["code"] == "dns.encrypted_dns_detected")
        .unwrap();
    assert_eq!(dns["evidence"]["observed_bytes"], 9_600);
}

#[tokio::test]
async fn insights_cache_invalidates_after_ingest_on_the_same_router() {
    let at = now_ms() / MINUTE * MINUTE - MINUTE;
    let doh = |index, bytes| FlowDelta {
        remote_ip: vec![1, 1, 1, 1],
        ..flow(index, at, bytes)
    };
    let (_dir, state) = fixture(&[(batch(1, at, vec![doh(1, 100)]), vec![])], false);
    let router = crate::internal_router(state.clone());
    let uri = format!("/internal/insights?from={at}&to={}", at + MINUTE);
    let request = || async {
        let response = router
            .clone()
            .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 32 * 1024).await.unwrap();
        let payload: Value = serde_json::from_slice(&body).unwrap();
        payload["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["code"] == "dns.encrypted_dns_detected")
            .unwrap()["evidence"]["observed_bytes"]
            .as_u64()
            .unwrap()
    };
    assert_eq!(request().await, 150);
    assert_eq!(request().await, 150);
    {
        let mut queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
        queries
            .backend
            .append_agent_batch(&batch(2, at, vec![doh(2, 200)]), &[], at)
            .unwrap();
    }
    assert_eq!(request().await, 450);
}

#[tokio::test]
async fn insights_uses_the_retained_tail_when_history_is_truncated() {
    let end = now_ms() / MINUTE * MINUTE;
    let start = end - DAY;
    let recent = end - MINUTE;
    let doh = FlowDelta {
        remote_ip: vec![1, 1, 1, 1],
        ..flow(1, recent, 100)
    };
    let (_dir, state) = fixture(&[(batch(1, recent, vec![doh]), vec![])], false);
    let (status, body) = get(&state, &format!("/internal/insights?from={start}&to={end}")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let dns = body["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["code"] == "dns.encrypted_dns_detected")
        .unwrap();
    assert_eq!(dns["evidence"]["observed_bytes"], 150);

    // Expire the minute just before start so retention advances to start.
    let expired = start - MINUTE;
    let expired_batch = batch(2, expired, vec![flow(2, expired, 100)]);
    {
        let mut queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
        assert_eq!(
            queries
                .backend
                .append_agent_batch(&expired_batch, &[], expired)
                .unwrap(),
            PersistDisposition::Accepted
        );
        queries
            .backend
            .maintain_traffic(
                end,
                TrafficRetention {
                    minute_days: 1,
                    hour_days: 2,
                    day_days: 0,
                },
            )
            .unwrap();
    }

    // A window that crosses the retention boundary still answers from the
    // retained minute tail plus the aggregate analyses.
    let (status, body) = get(
        &state,
        &format!(
            "/internal/insights?from={}&to={}",
            start - MINUTE,
            end - MINUTE
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // A 30-day window must answer instead of failing: aggregate analyses cover
    // the full window and minute-level heuristics use the retained tail.
    let (status, body) = get(
        &state,
        &format!("/internal/insights?from={}&to={}", end - 30 * DAY, end),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
#[ignore = "manual uncached Insights latency benchmark"]
async fn insights_24h_72000_rows_latency() {
    let end = now_ms() / MINUTE * MINUTE;
    let start = end - DAY;
    let batches: Vec<_> = (0..1440)
        .map(|minute| {
            let at = start + minute * MINUTE;
            let flows = (1..=50)
                .map(|index| {
                    let mut flow = flow(index, at, 10_000);
                    flow.first_seen_unix_ms = start;
                    flow.lifecycle = FlowLifecycle::Active as i32;
                    if index == 1 {
                        flow.remote_ip = vec![1, 1, 1, 1];
                    }
                    flow
                })
                .collect();
            let attrs = (1..=50)
                .map(|index| match index {
                    2 => FlowAttribution {
                        traffic_role: "tracker_service".into(),
                        category_id: "p2p".into(),
                        ..Default::default()
                    },
                    3 => FlowAttribution {
                        protocol_id: "bittorrent".into(),
                        ..Default::default()
                    },
                    _ => FlowAttribution::default(),
                })
                .collect();
            (batch(minute + 1, at, flows), attrs)
        })
        .collect();
    let (_dir, state) = fixture(&batches, false);
    {
        let queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
        let window = queries
            .backend
            .insight_window(start as i64, end as i64)
            .unwrap();
        assert!(!window.truncated);
        assert_eq!(window.rows.len(), 72_000);
    }

    let uri = format!("/internal/insights?from={start}&to={end}&limit=20");
    // Each request uses a fresh router and therefore measures a cache miss.
    for _ in 0..5 {
        std::hint::black_box(ok(&state, &uri).await);
    }
    let mut p95s = Vec::new();
    for run in 1..=3 {
        let mut samples = Vec::new();
        for _ in 0..21 {
            let started = std::time::Instant::now();
            std::hint::black_box(ok(&state, &uri).await);
            samples.push(started.elapsed());
        }
        samples.sort_unstable();
        let p50 = samples[10].as_secs_f64() * 1_000.0;
        let p95 = samples[19].as_secs_f64() * 1_000.0;
        p95s.push(samples[19]);
        println!("run={run} rows=72000 samples=21 p50_ms={p50:.3} p95_ms={p95:.3}");
    }
    p95s.sort_unstable();
    println!("median_p95_ms={:.3}", p95s[1].as_secs_f64() * 1_000.0);
}

// Captured on bd2a951. See tests/README.md for the capture command.
pub(super) fn frozen_v1_http(module: &str, baseline_line: u32, uri: &str) -> Value {
    include_str!("v1_http_baseline.jsonl")
        .lines()
        .find_map(|line| {
            let (file, site, request, status, body): (String, u32, String, u16, Value) =
                serde_json::from_str(line).unwrap();
            (file == module && site == baseline_line && request == uri).then(|| {
                assert_eq!(status, StatusCode::OK.as_u16(), "{uri}");
                body
            })
        })
        .unwrap_or_else(|| panic!("missing V1 snapshot for {module}:{baseline_line} {uri}"))
}

#[tokio::test]
async fn flows_apply_composable_server_side_filters() {
    let attributes = vec![FlowAttribution {
        application_id: "example".into(),
        domain: Some("example.com".into()),
        ..Default::default()
    }];
    let (_dir, state) = fixture(
        &[(batch(1, DAY, vec![flow(1, DAY, 100)]), attributes)],
        false,
    );
    for uri in [
        "/internal/flows?search=laptop".into(),
        "/internal/flows?client=laptop&application=example".into(),
        "/internal/flows?domain=example.com&ip=198.51.100.1".into(),
        "/internal/flows?protocol=tcp&port=443&direction=upload".into(),
        format!("/internal/flows?from={}&to={}", DAY - 1000, DAY + 1000),
        "/internal/flows?sort=download&order=asc".into(),
    ] {
        let body = ok(&state, &uri).await;
        let items = body["data"].as_array().unwrap();
        assert_eq!(items.len(), 1, "{uri}");
        assert_eq!(items[0]["client_name"], "fixture-laptop", "{uri}");
        for key in ["organization", "traffic_role", "protocol_id", "evidence"] {
            assert!(items[0][key].is_string(), "{uri}: {key}");
        }
    }
    let empty = ok(&state, "/internal/flows?protocol=udp&direction=download").await;
    assert_eq!(empty["data"], json!([]));
}

#[tokio::test]
async fn traffic_scope_and_direction_filter_metrics_chart_and_breakdown_together() {
    let internal = FlowDelta {
        scope: FlowScope::Internal.into(),
        direction: Direction::Download.into(),
        protocol: 17,
        download_bytes: 800,
        ..flow(2, DAY, 0)
    };
    let telemetry = batch(1, DAY, vec![flow(1, DAY, 100), internal]);
    let attributes = vec![
        FlowAttribution::default(),
        FlowAttribution {
            application_id: "internal-test".into(),
            category_id: "network".into(),
            protocol_id: "wireguard".into(),
            ..Default::default()
        },
    ];
    let (_dir, state) = fixture(&[(telemetry, attributes)], false);
    let window = format!("from={DAY}&to={}", DAY + MINUTE);
    let internet = ok(&state, &format!("/internal/traffic?{window}")).await;
    assert_eq!(internet["data"]["scope"], "internet");
    assert_eq!(internet["data"]["points"][0]["upload_bytes"], 100);
    for (group, result_group, id) in [
        ("application", "application", "internal-test"),
        ("protocol_l7", "protocol_l7", "wireguard"),
        ("protocol_l4", "protocol_l4", "udp"),
        ("protocol", "protocol_l7", "wireguard"),
    ] {
        let uri = format!(
            "/internal/traffic?{window}&group_by={group}&scope=internal&direction=download"
        );
        let body = ok(&state, &uri).await;
        assert_eq!(body["data"]["direction"], "download");
        assert_eq!(body["data"]["group_by"], result_group);
        assert_eq!(body["data"]["points"][0]["download_bytes"], 800);
        let row = &body["data"]["breakdown"][0];
        assert_eq!(row["id"], id);
        assert_eq!(row["download_bytes"], 800);
        assert_eq!(row["upload_bytes"], 0);
        if group == "protocol_l4" {
            assert_eq!(row["name"], "UDP");
        }
    }
}

#[tokio::test]
async fn application_aggregate_falls_back_to_classifier_organization_metadata() {
    let attr = FlowAttribution {
        application_id: "xiaohongshu".into(),
        category_id: "social".into(),
        ..Default::default()
    };
    let (_dir, state) = fixture(
        &[(batch(1, DAY, vec![flow(1, DAY, 700)]), vec![attr])],
        false,
    );
    let body = ok(&state, "/internal/applications?limit=50&offset=0").await;
    let application = body["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["application_id"] == "xiaohongshu")
        .unwrap();
    assert_eq!(application["name"], "Xiaohongshu");
    assert_eq!(application["organization_id"], "xingyin");
    assert_eq!(application["organization_name"], "Xingyin");
}

#[tokio::test]
async fn indexed_flow_pages_match_c296c19_http_bytes() {
    use sha2::{Digest, Sha256};

    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("control.sqlite");
    let path = dir.path().join("traffic");
    std::fs::create_dir(&path).unwrap();
    let reopen = || {
        CollectorState::with_storage(
            "test",
            SqliteStorage::open_control_plane(&db).unwrap(),
            crate::ClassifierHandle::test_default(),
        )
        .unwrap()
        .with_traffic_store(&path)
        .unwrap()
    };
    let mut sqlite = SqliteStorage::open_control_plane(&db).unwrap();
    sqlite
        .save_gateway("fixture-gateway", "fixture-router", "test", &[7; 32], DAY)
        .unwrap();
    let mut backend = TrafficEngine::open(&path).unwrap();
    let delta = FlowDelta {
        last_seen_unix_ms: 3 * DAY,
        ..flow(4, 2 * DAY, 20)
    };
    for batch in [
        batch(1, DAY, vec![flow(1, DAY, 100), flow(2, DAY, 20)]),
        batch(
            2,
            3 * DAY,
            vec![flow(3, 3 * DAY, 120), flow(4, 2 * DAY, 100)],
        ),
        batch(3, 3 * DAY, vec![delta]),
    ] {
        let attributions = vec![
            FlowAttribution {
                domain: Some("fixture.example".into()),
                ..Default::default()
            };
            batch.flows.len()
        ];
        sqlite
            .persist_traffic_batch(&mut backend, &batch, &attributions, &[], batch.sent_at)
            .unwrap();
    }
    drop((backend, sqlite));
    let mut state = reopen();
    let mut digest = Sha256::new();
    for phase in ["before", "evicted", "restarted"] {
        if phase == "evicted" {
            let mut traffic = state.traffic_queries.as_ref().unwrap().lock().unwrap();
            traffic
                .backend
                .maintain_retention(
                    // Expire the older rows while the newest rows are still inside
                    // the correction window in both hot eviction modes.
                    3 * DAY + 1,
                    TrafficRetention {
                        minute_days: 7,
                        hour_days: 7,
                        day_days: 7,
                    },
                    1,
                )
                .unwrap();
            assert_eq!(traffic.backend.sessions().unwrap().count(), 2);
        } else if phase == "restarted" {
            drop(state);
            state = reopen();
        }
        for sort in [
            "",
            "&sort=last_seen",
            "&sort=started",
            "&sort=download",
            "&sort=upload",
            "&sort=duration",
        ] {
            for order in ["asc", "desc"] {
                for filters in [
                    "",
                    "&client=fixture-laptop&domain=fixture&port=443",
                    "&protocol=udp",
                    "&from=86400000&to=259200000",
                ] {
                    let root = format!(
                        "http://localhost/internal/flows?limit=1&order={order}{sort}{filters}"
                    );
                    let mut url = reqwest::Url::parse(&root).unwrap();
                    for page in 0..=5 {
                        let uri = format!("{}?{}", url.path(), url.query().unwrap());
                        let response = crate::internal_router(state.clone())
                            .oneshot(
                                Request::builder()
                                    .uri(uri.as_str())
                                    .body(Body::empty())
                                    .unwrap(),
                            )
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::OK, "{phase} {uri}");
                        let bytes = to_bytes(response.into_body(), 256 * 1024).await.unwrap();
                        digest.update((bytes.len() as u64).to_le_bytes());
                        digest.update(&bytes);
                        let body: Value = serde_json::from_slice(&bytes).unwrap();
                        let cursor = body["pagination"]["next_cursor"].as_str().or_else(|| {
                            (page == 0)
                                .then(|| body["data"][0]["id"].as_str())
                                .flatten()
                        });
                        // For single-item queries, also probe a cursor beyond the data.
                        let Some(cursor) = cursor else { break };
                        assert!(page < 5, "{phase} {uri}");
                        let cursor = if body["pagination"]["next_cursor"].is_null() {
                            if order == "asc" {
                                "9223372036854775807|z"
                            } else {
                                "0|z"
                            }
                        } else {
                            cursor
                        };
                        url = reqwest::Url::parse(&root).unwrap();
                        url.query_pairs_mut().append_pair("cursor", cursor);
                    }
                }
            }
        }
    }
    // SHA-256 of length-prefixed raw HTTP bodies captured on c296c19.
    assert_eq!(
        digest
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
        "78e765889909c5df534af529fe4569f1c500d002d2bb2ae4c7959f6dafb7eec3"
    );
}
