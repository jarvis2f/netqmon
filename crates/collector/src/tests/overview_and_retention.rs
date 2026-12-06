use super::*;

fn d8_combination_flow(idx: usize, at: u64, upload_bytes: u64) -> FlowDelta {
    let octet3 = u8::try_from((idx / 250) % 250).unwrap();
    let octet4 = u8::try_from((idx % 250) + 1).unwrap();
    FlowDelta {
        ip_version: 4,
        protocol: 6,
        client_ip: vec![10, 1, octet3, octet4],
        client_port: 10_000 + u32::try_from(idx % 50_000).unwrap(),
        remote_ip: vec![198, 51, octet3, octet4],
        remote_port: u32::try_from(1000 + (idx % 5000)).unwrap(),
        scope: FlowScope::Internet as i32,
        direction: Direction::Upload as i32,
        lifecycle: FlowLifecycle::Ended as i32,
        first_seen_unix_ms: at,
        last_seen_unix_ms: at,
        upload_bytes,
        download_bytes: upload_bytes / 2,
        packets: 1,
        ..FlowDelta::default()
    }
}

async fn fetch_overview_json(router: Router) -> serde_json::Value {
    let response = router
        .oneshot(
            Request::builder()
                .uri("/internal/overview")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    serde_json::from_slice(&body).unwrap()
}

#[tokio::test]
async fn overview_counts_applications_above_2000_combinations_and_merges_unknown() {
    use netqmon_storage::FlowAttribution;

    let directory = tempdir().unwrap();
    let database_path = directory.path().join("netqmon.db");
    let state = CollectorState::open(ENROLLMENT_TOKEN, &database_path).unwrap();
    let enrollment = state
        .enroll(&EnrollRequest {
            enrollment_token: ENROLLMENT_TOKEN.to_owned(),
            agent_version: "0.1.0".to_owned(),
            protocol_version: PROTOCOL_VERSION,
            boot_id: "boot-d8".to_owned(),
            gateway_name: "router-d8".to_owned(),
        })
        .unwrap();

    let now = unix_time_ms();
    let mut flows = Vec::with_capacity(2_505);
    let mut attrs = Vec::with_capacity(2_505);
    let mut push_flow = |idx: usize, app: &str, proto: &str| {
        flows.push(d8_combination_flow(idx, now - 60_000, 100));
        attrs.push(FlowAttribution {
            application_id: app.to_owned(),
            protocol_id: proto.to_owned(),
            category_id: "web".to_owned(),
            ..FlowAttribution::default()
        });
    };

    // 500 apps * 5 protocols = 2,500 combinations (> 2,000 threshold)
    for app_idx in 0..500 {
        for proto_idx in 0..5 {
            push_flow(
                app_idx * 5 + proto_idx,
                &format!("app-{app_idx:03}"),
                &format!("proto-{proto_idx}"),
            );
        }
    }
    // Deduplication rules: empty / "unknown" merge, and unknown-app + known-protocol maps to "protocol:<p>"
    push_flow(2_500, "", "unknown");
    push_flow(2_501, "unknown", "");
    push_flow(2_502, "unknown", "quic");
    push_flow(2_503, "", "quic");
    push_flow(2_504, "", "dns");

    let batch = TelemetryBatch {
        gateway_id: enrollment.gateway_id.clone(),
        boot_id: "boot-d8".to_owned(),
        sequence: 1,
        sent_at: now,
        flows,
        ..TelemetryBatch::default()
    };
    {
        let mut queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
        queries
            .backend
            .append_agent_batch(&batch, &attrs, now)
            .unwrap();
    }

    let json = fetch_overview_json(crate::internal_router(state)).await;
    // 500 named apps + "unknown" + "protocol:quic" + "protocol:dns" = 503
    assert_eq!(json["data"]["application_count"], 503);
    assert_eq!(json["data"]["last_24_hours"]["upload_bytes"], 2_505 * 100);
    assert!(json["data"]["gateway_status"].is_string());
    assert!(json["data"]["realtime"].is_object());
    assert!(json["data"]["device_count"].is_i64());
}

#[tokio::test]
async fn overview_cache_invalidates_across_continuous_writes_and_high_combination_fallback() {
    use netqmon_storage::FlowAttribution;

    let directory = tempdir().unwrap();
    let database_path = directory.path().join("netqmon.db");
    let state = CollectorState::open(ENROLLMENT_TOKEN, &database_path).unwrap();
    let enrollment = state
        .enroll(&EnrollRequest {
            enrollment_token: ENROLLMENT_TOKEN.to_owned(),
            agent_version: "0.1.0".to_owned(),
            protocol_version: PROTOCOL_VERSION,
            boot_id: "boot-d8-cont".to_owned(),
            gateway_name: "router-d8-cont".to_owned(),
        })
        .unwrap();

    let now = unix_time_ms();
    // Seed 4,500 combinations to exercise the high-cardinality application/protocol rollup.
    let flows = (0..4_500_usize)
        .map(|idx| d8_combination_flow(idx, now - 60_000, 50))
        .collect();
    let attrs: Vec<_> = (0..4_500_usize)
        .map(|idx| FlowAttribution {
            application_id: format!("fallback-app-{:04}", idx / 5),
            protocol_id: format!("proto-{}", idx % 5),
            category_id: "web".to_owned(),
            ..FlowAttribution::default()
        })
        .collect();
    let initial = TelemetryBatch {
        gateway_id: enrollment.gateway_id.clone(),
        boot_id: "boot-d8-cont".to_owned(),
        sequence: 1,
        sent_at: now,
        flows,
        ..TelemetryBatch::default()
    };
    {
        let mut queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
        queries
            .backend
            .set_test_hot_session_max_bytes(LARGE_TEST_HOT_SESSION_BUDGET);
        queries
            .backend
            .append_agent_batch(&initial, &attrs, now)
            .unwrap();
    }

    let router = crate::internal_router(state.clone());
    let first = fetch_overview_json(router.clone()).await;
    assert_eq!(first["data"]["application_count"], 900);

    // Continuous writes with new applications must invalidate overview cache via generation.
    for step in 1..=10_u64 {
        let ts = now - 60_000 + step * 100;
        let write_batch = TelemetryBatch {
            gateway_id: enrollment.gateway_id.clone(),
            boot_id: "boot-d8-cont".to_owned(),
            sequence: step + 1,
            sent_at: ts,
            flows: vec![d8_combination_flow(
                4_500 + usize::try_from(step).unwrap(),
                ts,
                100,
            )],
            ..TelemetryBatch::default()
        };
        let attr = FlowAttribution {
            application_id: format!("live-app-{step:02}"),
            protocol_id: "tls".to_owned(),
            category_id: "web".to_owned(),
            ..FlowAttribution::default()
        };
        {
            let mut queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
            queries
                .backend
                .append_agent_batch(&write_batch, &[attr], ts)
                .unwrap();
        }
        let updated = fetch_overview_json(router.clone()).await;
        assert_eq!(updated["data"]["application_count"], 900 + step);
        assert_eq!(
            updated["data"]["last_24_hours"]["upload_bytes"],
            4_500 * 50 + step * 100
        );
    }
}

#[tokio::test]
async fn telemetry_error_mapping_maps_traffic_capacity_exhausted_to_503_and_preserves_other_errors()
{
    {
        let capacity_error =
            TelemetryIngestError::Storage(StorageError::Traffic(std::io::Error::new(
                std::io::ErrorKind::StorageFull,
                "CapacityExhausted: hot contribution budget exceeded",
            )));
        let response = super::telemetry_ingest_error_response(capacity_error);
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            response
                .headers()
                .get(super::RETRY_AFTER)
                .and_then(|value| value.to_str().ok()),
            Some("1")
        );
        let body = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
        let body_text = String::from_utf8_lossy(&body);
        assert!(
            body_text.contains("capacity_exhausted"),
            "expected capacity_exhausted in body, got: {body_text}"
        );

        let ordinary_storage_full =
            TelemetryIngestError::Storage(StorageError::Traffic(std::io::Error::new(
                std::io::ErrorKind::StorageFull,
                "disk full without traffic capacity marker",
            )));
        let response = super::telemetry_ingest_error_response(ordinary_storage_full);
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(response.headers().get(super::RETRY_AFTER).is_none());

        let ordinary_traffic_io = TelemetryIngestError::Storage(StorageError::Traffic(
            std::io::Error::other("ordinary traffic I/O failure"),
        ));
        let response = super::telemetry_ingest_error_response(ordinary_traffic_io);
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(response.headers().get(super::RETRY_AFTER).is_none());
    }

    let ordinary_storage =
        TelemetryIngestError::Storage(StorageError::Other("ordinary storage failure".to_owned()));
    let response = super::telemetry_ingest_error_response(ordinary_storage);
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(response.headers().get(super::RETRY_AFTER).is_none());

    let classifier_down =
        TelemetryIngestError::ClassifierUnavailable("classifier starting".to_owned());
    let response = super::telemetry_ingest_error_response(classifier_down);
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn telemetry_capacity_exhausted_returns_503_without_acking_and_allows_retry() {
    use netqmon_storage::engine::TimeWindow;

    let state = test_state();
    state
        .traffic_queries
        .as_ref()
        .unwrap()
        .lock()
        .unwrap()
        .backend
        .set_test_hot_session_max_bytes(LARGE_TEST_HOT_SESSION_BUDGET);
    let router = public_router(state.clone());
    let enrolled = enroll_agent(&router).await;
    let now = unix_time_ms();

    let make_batch =
        |sequence: u64, start_idx: usize, count: usize, upload_bytes: u64| TelemetryBatch {
            gateway_id: enrolled.gateway_id.clone(),
            boot_id: "boot-capacity".to_owned(),
            sequence,
            sent_at: now,
            agent_version: "0.1.0".to_owned(),
            protocol_version: PROTOCOL_VERSION,
            flows: (start_idx..start_idx + count)
                .map(|idx| d8_combination_flow(idx, now, upload_bytes))
                .collect(),
            ..TelemetryBatch::default()
        };

    // Two batches of 8,500 entries would cross the 4 MiB limit (16,384 entries).
    let first_batch = make_batch(1, 0, 8_500, 100);
    let accepted = router
        .clone()
        .oneshot(telemetry_request(&first_batch, &enrolled.agent_token))
        .await
        .unwrap();
    assert_eq!(accepted.status(), StatusCode::NO_CONTENT);

    let rejected_batch = make_batch(2, 8_500, 8_500, 250);
    let rejected = router
        .clone()
        .oneshot(telemetry_request(&rejected_batch, &enrolled.agent_token))
        .await
        .unwrap();
    assert_eq!(rejected.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        rejected
            .headers()
            .get(super::RETRY_AFTER)
            .and_then(|value| value.to_str().ok()),
        Some("1")
    );
    let rejected_body = to_bytes(rejected.into_body(), 16 * 1024).await.unwrap();
    let rejected_text = String::from_utf8_lossy(&rejected_body);
    assert!(
        rejected_text.contains("capacity_exhausted"),
        "expected capacity_exhausted in 503 body, got: {rejected_text}"
    );

    // Auth and validation errors remain unchanged while capacity is exhausted.
    let unauthorized = router
        .clone()
        .oneshot(telemetry_request(&rejected_batch, "invalid-token"))
        .await
        .unwrap();
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
    let mut wrong_gateway = rejected_batch.clone();
    wrong_gateway.gateway_id = "other-gateway".to_owned();
    let forbidden = router
        .clone()
        .oneshot(telemetry_request(&wrong_gateway, &enrolled.agent_token))
        .await
        .unwrap();
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    // Rejected batch must not be ACKed or recorded in SQLite / traffic engine.
    assert_eq!(state.stats().accepted_batches, 1);
    {
        let inner = state.lock();
        let (count, max_seq): (i64, i64) = inner
            .storage
            .connection()
            .query_row(
                "SELECT COUNT(*), COALESCE(MAX(sequence), 0) FROM ingest_batches WHERE gateway_id = ?1",
                [&enrolled.gateway_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(count, 1);
        assert_eq!(max_seq, 1);
    }
    let total_upload_before_retry = || -> u64 {
        let traffic = state.traffic_queries.as_ref().unwrap().lock().unwrap();
        traffic
            .backend
            .query_window(TimeWindow {
                from_ms: 0,
                to_ms: i64::MAX,
            })
            .unwrap()
            .iter()
            .map(|fact| fact.upload_bytes)
            .sum()
    };
    assert_eq!(total_upload_before_retry(), 8_500 * 100);

    // Advance maintenance past the 60s cooling window so hot contributions cool to cold.
    assert!(state.run_maintenance_at(false, now + 120_000).unwrap());

    // Agent retries the exact same batch and succeeds.
    let retried = router
        .clone()
        .oneshot(telemetry_request(&rejected_batch, &enrolled.agent_token))
        .await
        .unwrap();
    assert_eq!(retried.status(), StatusCode::NO_CONTENT);
    assert_eq!(state.stats().accepted_batches, 2);
    assert_eq!(total_upload_before_retry(), 8_500 * (100 + 250));
    {
        let inner = state.lock();
        let (count, max_seq): (i64, i64) = inner
            .storage
            .connection()
            .query_row(
                "SELECT COUNT(*), COALESCE(MAX(sequence), 0) FROM ingest_batches WHERE gateway_id = ?1",
                [&enrolled.gateway_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(count, 2);
        assert_eq!(max_seq, 2);
    }

    // Re-sending the now-accepted batch is treated as an idempotent duplicate.
    let duplicate = router
        .oneshot(telemetry_request(&rejected_batch, &enrolled.agent_token))
        .await
        .unwrap();
    assert_eq!(duplicate.status(), StatusCode::OK);
    assert_eq!(state.stats().dedupe_hits, 1);
}

#[tokio::test]
async fn internal_flow_detail_preserves_ui_isolation_and_auth() {
    let state = query_state();
    let list_response = internal_router(state.clone())
        .oneshot(
            Request::builder()
                .uri("/internal/flows?limit=1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_response.status(), StatusCode::OK);
    let list_body: serde_json::Value = serde_json::from_slice(
        &to_bytes(list_response.into_body(), 64 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let flow_id = list_body["data"][0]["id"].as_str().unwrap();
    let encoded_id =
        percent_encoding::utf8_percent_encode(flow_id, percent_encoding::NON_ALPHANUMERIC)
            .to_string();

    // Direct internal listener returns 200 for known flow ID and 404 for unknown ID.
    let detail_response = internal_router(state.clone())
        .oneshot(
            Request::builder()
                .uri(format!("/internal/flows/{encoded_id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(detail_response.status(), StatusCode::OK);
    let detail_body: serde_json::Value = serde_json::from_slice(
        &to_bytes(detail_response.into_body(), 64 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(detail_body["schema_version"], 1);
    assert_eq!(detail_body["data"]["id"], flow_id);

    let missing_response = internal_router(state.clone())
        .oneshot(
            Request::builder()
                .uri("/internal/flows/missing-flow-id")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_response.status(), StatusCode::NOT_FOUND);

    // UI listener continues isolating /internal/* routes and requiring session cookies on /api/*.
    let dist = tempfile::tempdir().unwrap();
    std::fs::write(dist.path().join("index.html"), "<main>ui</main>").unwrap();
    let ui_app = ui::listener::router(
        dist.path(),
        state.clone(),
        Arc::from("test-ui-secret"),
        internal_router(state),
    );
    let hidden_internal = ui_app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/internal/flows/{encoded_id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hidden_internal.status(), StatusCode::NOT_FOUND);

    let unauthenticated_api = ui_app
        .oneshot(
            Request::builder()
                .uri("/api/flows?limit=1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauthenticated_api.status(), StatusCode::UNAUTHORIZED);
}

fn cold_session_archive_files(state: &CollectorState) -> Vec<String> {
    let dir = state
        ._test_traffic_dir
        .as_ref()
        .expect("test_state configures _test_traffic_dir")
        .path()
        .join("sessions-archive");
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .filter_map(|entry| {
            let name = entry.ok()?.file_name().into_string().ok()?;
            (name.starts_with("spart-") || name.starts_with("sidx-")).then_some(name)
        })
        .collect();
    names.sort();
    names
}

async fn put_retention_http(router: &Router, flow_sessions_days: u32) -> serde_json::Value {
    let payload = serde_json::json!({
        "flow_sessions_days": flow_sessions_days,
        "dns_days": 7,
        "minute_days": 30,
        "hour_days": 365,
        "day_days": 0,
    });
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/internal/settings/retention")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    parse_json(response).await
}

async fn get_internal_json(router: &Router, uri: &str) -> (StatusCode, serde_json::Value) {
    let response = router
        .clone()
        .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let json = parse_json(response).await;
    (status, json)
}

#[tokio::test]
async fn put_retention_http_e2e_1_7_30_expand_30_1_shrink_and_7_no_backfill() {
    const DAY_MS: u64 = 86_400_000;
    const HOUR_MS: u64 = 3_600_000;
    const MINUTE_MS: u64 = 60_000;

    let encode_id = |id: &str| {
        percent_encoding::utf8_percent_encode(id, percent_encoding::NON_ALPHANUMERIC).to_string()
    };

    // Part 1: Verify 1 -> 7 -> 30 expansion makes cross-day cold sessions visible via /internal/flows.
    {
        let state = test_state();
        let pub_router = public_router(state.clone());
        let int_router = internal_router(state.clone());
        let enrolled = enroll_agent(&pub_router).await;
        let now = unix_time_ms();

        // Default policy starts at flow_sessions_days = 1.
        let (status, initial) =
            get_internal_json(&int_router, "/internal/settings/retention").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(initial["data"]["flow_sessions_days"], 1);

        // Expand 1 -> 7 via HTTP PUT.
        let put_7 = put_retention_http(&int_router, 7).await;
        assert_eq!(put_7["data"]["flow_sessions_days"], 7);

        // Ingest a cross-day session (now - 3d) and a recent session (now - 2h).
        let batch_1 = TelemetryBatch {
            gateway_id: enrolled.gateway_id.clone(),
            boot_id: "boot-ret-1".to_owned(),
            sequence: 1,
            sent_at: now,
            agent_version: "0.1.0".to_owned(),
            protocol_version: PROTOCOL_VERSION,
            flows: vec![
                d8_combination_flow(1, now - 3 * DAY_MS, 300),
                d8_combination_flow(2, now - 2 * HOUR_MS, 200),
            ],
            ..TelemetryBatch::default()
        };
        let ingest_res = pub_router
            .clone()
            .oneshot(telemetry_request(&batch_1, &enrolled.agent_token))
            .await
            .unwrap();
        assert_eq!(ingest_res.status(), StatusCode::NO_CONTENT);

        // Trigger retention run so both cooled sessions seal into cold sessions-archive partitions.
        let (run_status, _) = get_internal_json(&int_router, "/internal/flows?limit=20").await;
        assert_eq!(run_status, StatusCode::OK);
        let run_resp = int_router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/internal/settings/retention/run")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(run_resp.status(), StatusCode::OK);
        assert_eq!(cold_session_archive_files(&state).len(), 4); // 2 sparts + 2 sidxs

        let (list_7_status, list_7) =
            get_internal_json(&int_router, "/internal/flows?limit=20").await;
        assert_eq!(list_7_status, StatusCode::OK);
        assert_eq!(list_7["data"].as_array().unwrap().len(), 2);

        // Expand 7 -> 30 via HTTP PUT; cross-day cold session stays visible.
        let put_30 = put_retention_http(&int_router, 30).await;
        assert_eq!(put_30["data"]["flow_sessions_days"], 30);
        let (list_30_status, list_30) =
            get_internal_json(&int_router, "/internal/flows?limit=20").await;
        assert_eq!(list_30_status, StatusCode::OK);
        assert_eq!(list_30["data"].as_array().unwrap().len(), 2);
    }

    // Part 2: Verify 30 -> 1 immediate invisibility & cold partition deletion, followed by 1 -> 7 no-backfill.
    let state = test_state();
    let pub_router = public_router(state.clone());
    let int_router = internal_router(state.clone());
    let enrolled = enroll_agent(&pub_router).await;
    let now = unix_time_ms();

    let put_30 = put_retention_http(&int_router, 30).await;
    assert_eq!(put_30["data"]["flow_sessions_days"], 30);

    let batch_multi_day = TelemetryBatch {
        gateway_id: enrolled.gateway_id.clone(),
        boot_id: "boot-ret-2".to_owned(),
        sequence: 1,
        sent_at: now,
        agent_version: "0.1.0".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        flows: vec![
            d8_combination_flow(10, now - 10 * DAY_MS, 1_000),
            d8_combination_flow(11, now - 3 * DAY_MS, 300),
            d8_combination_flow(12, now - 2 * HOUR_MS, 200),
        ],
        ..TelemetryBatch::default()
    };
    let ingest_res = pub_router
        .clone()
        .oneshot(telemetry_request(&batch_multi_day, &enrolled.agent_token))
        .await
        .unwrap();
    assert_eq!(ingest_res.status(), StatusCode::NO_CONTENT);

    // Seal all 3 hourly buckets into cold sessions-archive via PUT (same 30d policy).
    put_retention_http(&int_router, 30).await;
    assert_eq!(cold_session_archive_files(&state).len(), 6); // 3 sparts + 3 sidxs

    let (status_30, flows_30) = get_internal_json(&int_router, "/internal/flows?limit=20").await;
    assert_eq!(status_30, StatusCode::OK);
    let items_30 = flows_30["data"].as_array().unwrap();
    assert_eq!(items_30.len(), 3);
    let id_10d = items_30
        .iter()
        .find(|row| row["upload_bytes"] == 1_000)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let id_3d = items_30
        .iter()
        .find(|row| row["upload_bytes"] == 300)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let id_2h = items_30
        .iter()
        .find(|row| row["upload_bytes"] == 200)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Shrink 30 -> 1 via HTTP PUT: cold partitions > 1d must be deleted immediately and disappear from /internal/flows.
    let put_1 = put_retention_http(&int_router, 1).await;
    assert_eq!(put_1["data"]["flow_sessions_days"], 1);
    assert_eq!(cold_session_archive_files(&state).len(), 2); // only the now-2h partition remains

    let (status_1, flows_1) = get_internal_json(&int_router, "/internal/flows?limit=20").await;
    assert_eq!(status_1, StatusCode::OK);
    let items_1 = flows_1["data"].as_array().unwrap();
    assert_eq!(items_1.len(), 1);
    assert_eq!(items_1[0]["id"], id_2h);

    for expired_id in [&id_10d, &id_3d] {
        let (detail_status, _) = get_internal_json(
            &int_router,
            &format!("/internal/flows/{}", encode_id(expired_id)),
        )
        .await;
        assert_eq!(detail_status, StatusCode::NOT_FOUND);
    }
    let (kept_status, kept_detail) = get_internal_json(
        &int_router,
        &format!("/internal/flows/{}", encode_id(&id_2h)),
    )
    .await;
    assert_eq!(kept_status, StatusCode::OK);
    assert_eq!(kept_detail["data"]["id"], id_2h);

    // Expand 1 -> 7 via HTTP PUT: old deleted sessions do NOT backfill, only new data accumulates.
    let put_back_7 = put_retention_http(&int_router, 7).await;
    assert_eq!(put_back_7["data"]["flow_sessions_days"], 7);
    assert_eq!(cold_session_archive_files(&state).len(), 2);

    let (status_back_7, flows_back_7) =
        get_internal_json(&int_router, "/internal/flows?limit=20").await;
    assert_eq!(status_back_7, StatusCode::OK);
    let items_back_7 = flows_back_7["data"].as_array().unwrap();
    assert_eq!(items_back_7.len(), 1);
    assert_eq!(items_back_7[0]["id"], id_2h);
    for expired_id in [&id_10d, &id_3d] {
        let (detail_status, _) = get_internal_json(
            &int_router,
            &format!("/internal/flows/{}", encode_id(expired_id)),
        )
        .await;
        assert_eq!(detail_status, StatusCode::NOT_FOUND);
    }

    // New telemetry ingested after 1 -> 7 accumulates and is visible.
    let batch_new = TelemetryBatch {
        gateway_id: enrolled.gateway_id.clone(),
        boot_id: "boot-ret-2".to_owned(),
        sequence: 2,
        sent_at: now + 1_000,
        agent_version: "0.1.0".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        flows: vec![d8_combination_flow(13, now - 30 * MINUTE_MS, 555)],
        ..TelemetryBatch::default()
    };
    let ingest_new = pub_router
        .oneshot(telemetry_request(&batch_new, &enrolled.agent_token))
        .await
        .unwrap();
    assert_eq!(ingest_new.status(), StatusCode::NO_CONTENT);

    let (status_after_new, flows_after_new) =
        get_internal_json(&int_router, "/internal/flows?limit=20").await;
    assert_eq!(status_after_new, StatusCode::OK);
    assert_eq!(flows_after_new["data"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn put_retention_http_hides_hot_flows_with_a_recent_end_and_old_traffic() {
    const DAY_MS: u64 = 86_400_000;
    let state = test_state();
    let pub_router = public_router(state.clone());
    let int_router = internal_router(state.clone());
    let enrolled = enroll_agent(&pub_router).await;
    let now = unix_time_ms();
    let traffic_at = now - 2 * DAY_MS;
    let mac = vec![2, 0, 0, 0, 0, 1];
    let traffic = FlowDelta {
        client_mac: mac.clone(),
        lifecycle: FlowLifecycle::Active as i32,
        policy_flow_id: "late-end".to_owned(),
        ..d8_combination_flow(1, traffic_at, 300)
    };
    let end = FlowDelta {
        lifecycle: FlowLifecycle::Ended as i32,
        last_seen_unix_ms: now,
        upload_bytes: 0,
        download_bytes: 0,
        packets: 0,
        ..traffic.clone()
    };
    let mut batch = TelemetryBatch {
        gateway_id: enrolled.gateway_id,
        boot_id: "boot-hot-retention".to_owned(),
        sequence: 1,
        sent_at: now,
        agent_version: "0.1.0".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        device_observations: vec![netqmon_protocol::v1::DeviceObservation {
            mac,
            ip: traffic.client_ip.clone(),
            last_seen_unix_ms: now,
            ..Default::default()
        }],
        flows: vec![traffic],
        ..TelemetryBatch::default()
    };
    put_retention_http(&int_router, 30).await;
    for sequence in [1, 2] {
        if sequence == 2 {
            batch.device_observations.clear();
            batch.flows = vec![end.clone()];
        }
        batch.sequence = sequence;
        let response = pub_router
            .clone()
            .oneshot(telemetry_request(&batch, &enrolled.agent_token))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
    }
    assert!(cold_session_archive_files(&state).is_empty());

    let list_uri = "/internal/flows?limit=10";
    let sorted_uri = "/internal/flows?limit=10&sort=upload";
    let client_uri = format!("/internal/clients/1/flows?from={traffic_at}&to={now}&limit=10");
    let diagnostics_uri = "/internal/settings/diagnostics";
    let (status, before) = get_internal_json(&int_router, list_uri).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(before["data"].as_array().unwrap().len(), 1);
    let flow = &before["data"][0];
    assert_eq!(flow["last_seen"], traffic_at);
    assert_eq!(flow["ended_at"], now);
    let id = flow["id"].as_str().unwrap();
    let detail_uri = format!(
        "/internal/flows/{}",
        percent_encoding::utf8_percent_encode(id, percent_encoding::NON_ALPHANUMERIC)
    );
    for uri in [sorted_uri, client_uri.as_str()] {
        let (status, before) = get_internal_json(&int_router, uri).await;
        assert_eq!(status, StatusCode::OK, "{uri}");
        assert_eq!(before["data"][0]["id"], id, "{uri}");
    }
    let (status, before) = get_internal_json(&int_router, diagnostics_uri).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(before["data"]["session_records"], 1);
    assert_eq!(
        get_internal_json(&int_router, &detail_uri).await.0,
        StatusCode::OK
    );

    for days in [1, 7] {
        put_retention_http(&int_router, days).await;
        for uri in [list_uri, sorted_uri, client_uri.as_str()] {
            let (status, after) = get_internal_json(&int_router, uri).await;
            assert_eq!(status, StatusCode::OK, "{uri}");
            assert!(after["data"].as_array().unwrap().is_empty(), "{uri}");
        }
        let (status, after) = get_internal_json(&int_router, diagnostics_uri).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(after["data"]["session_records"], 0);
        assert_eq!(
            get_internal_json(&int_router, &detail_uri).await.0,
            StatusCode::NOT_FOUND
        );
    }
}

#[tokio::test]
async fn put_retention_releases_collector_inner_lock_before_traffic_store_and_handles_concurrent_requests()
 {
    let state = test_state();
    let pub_router = public_router(state.clone());
    let int_router = internal_router(state.clone());
    let enrolled = enroll_agent(&pub_router).await;

    // 1. Prove PUT /internal/settings/retention releases CollectorInner before locking traffic_queries.
    {
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let traffic_queries = state.traffic_queries.as_ref().unwrap().clone();
        let holder = std::thread::spawn(move || {
            let _traffic_guard = traffic_queries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            locked_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        locked_rx.recv().unwrap();
        let put_router = int_router.clone();
        let put_task = tokio::spawn(async move { put_retention_http(&put_router, 7).await });

        // Wait until SQLite has persisted flow_sessions_days = 7 while put_task is blocked on traffic_guard.
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if let Ok(inner) = state.inner.try_lock()
                    && inner
                        .storage
                        .load_retention_policy()
                        .unwrap()
                        .flow_sessions_days
                        == 7
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("put_retention should write SQLite and release CollectorInner before locking the traffic store");

        // CollectorInner must NOT be held while put_task waits on traffic_queries.
        assert!(
            state.inner.try_lock().is_ok(),
            "CollectorInner lock must be released before traffic store retention runs"
        );
        assert!(!put_task.is_finished());

        release_tx.send(()).unwrap();
        holder.join().unwrap();
        let put_res = tokio::time::timeout(std::time::Duration::from_secs(5), put_task)
            .await
            .expect("put_retention should finish once traffic store lock is released")
            .unwrap();
        assert_eq!(put_res["data"]["flow_sessions_days"], 7);
    }

    // 2. Concurrent PUT /internal/settings/retention + GET /internal/flows + POST /v1/ingest/telemetry must not deadlock.
    let now = unix_time_ms();
    let mut handles = Vec::new();
    for worker in 0..4 {
        let router = int_router.clone();
        handles.push(tokio::spawn(async move {
            for step in 0..5 {
                let days = match (worker + step) % 3 {
                    0 => 1,
                    1 => 7,
                    _ => 30,
                };
                let body = put_retention_http(&router, days).await;
                assert_eq!(body["data"]["flow_sessions_days"], days);
            }
        }));
    }
    for _ in 0..4 {
        let router = int_router.clone();
        handles.push(tokio::spawn(async move {
            for _ in 0..5 {
                let (status, body) = get_internal_json(&router, "/internal/flows?limit=10").await;
                assert!(
                    status == StatusCode::OK
                        || (status == StatusCode::SERVICE_UNAVAILABLE
                            && body["error"]["code"] == "query_busy"),
                    "unexpected /internal/flows status {status}: {body}"
                );
                let (ret_status, _) =
                    get_internal_json(&router, "/internal/settings/retention").await;
                assert_eq!(ret_status, StatusCode::OK);
            }
        }));
    }
    let ingest_router = pub_router.clone();
    let gateway_id = enrolled.gateway_id.clone();
    let agent_token = enrolled.agent_token.clone();
    handles.push(tokio::spawn(async move {
        for seq in 1..=6_u64 {
            let batch = TelemetryBatch {
                gateway_id: gateway_id.clone(),
                boot_id: "boot-concurrent-ret".to_owned(),
                sequence: seq,
                sent_at: now + seq * 1_000,
                agent_version: "0.1.0".to_owned(),
                protocol_version: PROTOCOL_VERSION,
                flows: vec![d8_combination_flow(
                    usize::try_from(seq).unwrap(),
                    now - 120_000,
                    100 + seq,
                )],
                ..TelemetryBatch::default()
            };
            let res = ingest_router
                .clone()
                .oneshot(telemetry_request(&batch, &agent_token))
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::NO_CONTENT);
        }
    }));

    tokio::time::timeout(std::time::Duration::from_secs(15), async {
        for handle in handles {
            handle.await.unwrap();
        }
    })
    .await
    .expect("concurrent PUT retention, queries, and ingest must not deadlock");

    let (post_status, _) = get_internal_json(&int_router, "/internal/flows?limit=10").await;
    assert_eq!(post_status, StatusCode::OK);
}

#[tokio::test]
async fn put_retention_concurrent_short_long_ordering_and_traffic_failure_retry() {
    const DAY_MS: u64 = 86_400_000;
    const HOUR_MS: u64 = 3_600_000;

    let encode_id = |id: &str| {
        percent_encoding::utf8_percent_encode(id, percent_encoding::NON_ALPHANUMERIC).to_string()
    };

    // 1. Short -> Long concurrent PUTs: serialized so old short task cannot advance watermark after new long PUT returns 200.
    {
        let state = test_state();
        let pub_router = public_router(state.clone());
        let int_router = internal_router(state.clone());
        let enrolled = enroll_agent(&pub_router).await;
        let now = unix_time_ms();

        put_retention_http(&int_router, 30).await;
        let batch = TelemetryBatch {
            gateway_id: enrolled.gateway_id.clone(),
            boot_id: "boot-ret-order-1".to_owned(),
            sequence: 1,
            sent_at: now,
            agent_version: "0.1.0".to_owned(),
            protocol_version: PROTOCOL_VERSION,
            flows: vec![
                d8_combination_flow(21, now - 10 * DAY_MS, 1_100),
                d8_combination_flow(22, now - 2 * HOUR_MS, 220),
            ],
            ..TelemetryBatch::default()
        };
        let ingest_res = pub_router
            .clone()
            .oneshot(telemetry_request(&batch, &enrolled.agent_token))
            .await
            .unwrap();
        assert_eq!(ingest_res.status(), StatusCode::NO_CONTENT);
        put_retention_http(&int_router, 30).await;

        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let traffic_queries = state.traffic_queries.as_ref().unwrap().clone();
        let holder = std::thread::spawn(move || {
            let _guard = traffic_queries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            locked_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        locked_rx.recv().unwrap();

        let short_router = int_router.clone();
        let short_task = tokio::spawn(async move { put_retention_http(&short_router, 1).await });

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if let Ok(inner) = state.inner.try_lock()
                    && inner
                        .storage
                        .load_retention_policy()
                        .unwrap()
                        .flow_sessions_days
                        == 1
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("short PUT should persist to SQLite and block on traffic_queries");

        let long_router = int_router.clone();
        let long_task = tokio::spawn(async move { put_retention_http(&long_router, 30).await });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        // Because PUTs are serialized, long_task must NOT overwrite SQLite or return before short_task completes.
        assert!(!long_task.is_finished());
        assert_eq!(
            state
                .lock()
                .storage
                .load_retention_policy()
                .unwrap()
                .flow_sessions_days,
            1
        );

        release_tx.send(()).unwrap();
        holder.join().unwrap();

        let short_res = tokio::time::timeout(std::time::Duration::from_secs(5), short_task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(short_res["data"]["flow_sessions_days"], 1);
        let long_res = tokio::time::timeout(std::time::Duration::from_secs(5), long_task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(long_res["data"]["flow_sessions_days"], 30);

        let wm_after_long = {
            let queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
            queries.backend.test_sessions_retained_from_ms().unwrap()
        };
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let wm_settled = {
            let queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
            queries.backend.test_sessions_retained_from_ms().unwrap()
        };
        assert_eq!(wm_settled, wm_after_long);
        let (get_status, get_body) =
            get_internal_json(&int_router, "/internal/settings/retention").await;
        assert_eq!(get_status, StatusCode::OK);
        assert_eq!(get_body["data"]["flow_sessions_days"], 30);
    }

    // 2. Long -> Short concurrent PUTs: final policy & archive watermark both shorten to 1d.
    {
        let state = test_state();
        let pub_router = public_router(state.clone());
        let int_router = internal_router(state.clone());
        let enrolled = enroll_agent(&pub_router).await;
        let now = unix_time_ms();

        put_retention_http(&int_router, 30).await;
        let batch = TelemetryBatch {
            gateway_id: enrolled.gateway_id.clone(),
            boot_id: "boot-ret-order-2".to_owned(),
            sequence: 1,
            sent_at: now,
            agent_version: "0.1.0".to_owned(),
            protocol_version: PROTOCOL_VERSION,
            flows: vec![
                d8_combination_flow(31, now - 10 * DAY_MS, 3_100),
                d8_combination_flow(32, now - 2 * HOUR_MS, 420),
            ],
            ..TelemetryBatch::default()
        };
        let ingest_res = pub_router
            .clone()
            .oneshot(telemetry_request(&batch, &enrolled.agent_token))
            .await
            .unwrap();
        assert_eq!(ingest_res.status(), StatusCode::NO_CONTENT);
        put_retention_http(&int_router, 15).await;

        let (_, flows_before) = get_internal_json(&int_router, "/internal/flows?limit=10").await;
        let id_10d = flows_before["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["upload_bytes"] == 3_100)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned();

        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let traffic_queries = state.traffic_queries.as_ref().unwrap().clone();
        let holder = std::thread::spawn(move || {
            let _guard = traffic_queries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            locked_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        locked_rx.recv().unwrap();

        let long_router = int_router.clone();
        let long_task = tokio::spawn(async move { put_retention_http(&long_router, 30).await });
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if let Ok(inner) = state.inner.try_lock()
                    && inner
                        .storage
                        .load_retention_policy()
                        .unwrap()
                        .flow_sessions_days
                        == 30
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("long PUT should persist to SQLite and block on traffic_queries");

        let short_router = int_router.clone();
        let short_task = tokio::spawn(async move { put_retention_http(&short_router, 1).await });
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        assert!(!short_task.is_finished());
        assert_eq!(
            state
                .lock()
                .storage
                .load_retention_policy()
                .unwrap()
                .flow_sessions_days,
            30
        );

        release_tx.send(()).unwrap();
        holder.join().unwrap();

        let long_res = long_task.await.unwrap();
        assert_eq!(long_res["data"]["flow_sessions_days"], 30);
        let short_res = short_task.await.unwrap();
        assert_eq!(short_res["data"]["flow_sessions_days"], 1);

        let (get_status, get_body) =
            get_internal_json(&int_router, "/internal/settings/retention").await;
        assert_eq!(get_status, StatusCode::OK);
        assert_eq!(get_body["data"]["flow_sessions_days"], 1);
        assert_eq!(
            get_internal_json(
                &int_router,
                &format!("/internal/flows/{}", encode_id(&id_10d))
            )
            .await
            .0,
            StatusCode::NOT_FOUND
        );
        let wm = {
            let queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
            queries.backend.test_sessions_retained_from_ms().unwrap()
        };
        assert!(wm >= i64::try_from(now - DAY_MS).unwrap());
    }

    // 3. traffic store apply failure returns retryable 503, rolls back SQLite, invalidates cache, and retry succeeds.
    {
        let state = test_state();
        let pub_router = public_router(state.clone());
        let int_router = internal_router(state.clone());
        let enrolled = enroll_agent(&pub_router).await;
        let now = unix_time_ms();

        put_retention_http(&int_router, 30).await;
        let batch = TelemetryBatch {
            gateway_id: enrolled.gateway_id.clone(),
            boot_id: "boot-ret-retry".to_owned(),
            sequence: 1,
            sent_at: now,
            agent_version: "0.1.0".to_owned(),
            protocol_version: PROTOCOL_VERSION,
            flows: vec![
                d8_combination_flow(41, now - 10 * DAY_MS, 4_100),
                d8_combination_flow(42, now - 2 * HOUR_MS, 520),
            ],
            ..TelemetryBatch::default()
        };
        let ingest_res = pub_router
            .clone()
            .oneshot(telemetry_request(&batch, &enrolled.agent_token))
            .await
            .unwrap();
        assert_eq!(ingest_res.status(), StatusCode::NO_CONTENT);
        put_retention_http(&int_router, 30).await;

        let (_, flows_before) = get_internal_json(&int_router, "/internal/flows?limit=10").await;
        let id_10d = flows_before["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["upload_bytes"] == 4_100)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let wm_before = {
            let queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
            queries.backend.test_sessions_retained_from_ms().unwrap()
        };
        let cache_gen_before = state.summary_pages.generation();

        {
            let mut queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
            queries
                .backend
                .set_test_disk_budgets(Some((u64::MAX, 1, 1)));
        }
        let fail_req = Request::builder()
            .method("PUT")
            .uri("/internal/settings/retention")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "flow_sessions_days": 1,
                    "dns_days": 7,
                    "minute_days": 30,
                    "hour_days": 365,
                    "day_days": 0
                }))
                .unwrap(),
            ))
            .unwrap();
        let fail_resp = int_router.clone().oneshot(fail_req).await.unwrap();
        assert_eq!(fail_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            fail_resp
                .headers()
                .get(super::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );
        let fail_bytes = to_bytes(fail_resp.into_body(), 16 * 1024).await.unwrap();
        let fail_json: serde_json::Value = serde_json::from_slice(&fail_bytes).unwrap();
        assert_eq!(fail_json["error"]["code"], "retention_apply_failed");

        // Cache must be invalidated even when traffic store apply fails, and GET + archive watermark must agree.
        assert!(state.summary_pages.generation() > cache_gen_before);
        let (get_after_fail_status, get_after_fail) =
            get_internal_json(&int_router, "/internal/settings/retention").await;
        assert_eq!(get_after_fail_status, StatusCode::OK);
        assert_eq!(get_after_fail["data"]["flow_sessions_days"], 30);
        let wm_after_fail = {
            let queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
            queries.backend.test_sessions_retained_from_ms().unwrap()
        };
        assert_eq!(wm_after_fail, wm_before);
        assert_eq!(
            get_internal_json(
                &int_router,
                &format!("/internal/flows/{}", encode_id(&id_10d))
            )
            .await
            .0,
            StatusCode::OK
        );

        // Clear fault and retry -> succeeds and shrinks watermark consistently.
        {
            let mut queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
            queries.backend.set_test_disk_budgets(None);
        }
        let retry_res = put_retention_http(&int_router, 1).await;
        assert_eq!(retry_res["data"]["flow_sessions_days"], 1);
        let (get_after_retry_status, get_after_retry) =
            get_internal_json(&int_router, "/internal/settings/retention").await;
        assert_eq!(get_after_retry_status, StatusCode::OK);
        assert_eq!(get_after_retry["data"]["flow_sessions_days"], 1);
        assert_eq!(
            get_internal_json(
                &int_router,
                &format!("/internal/flows/{}", encode_id(&id_10d))
            )
            .await
            .0,
            StatusCode::NOT_FOUND
        );
        let wm_after_retry = {
            let queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
            queries.backend.test_sessions_retained_from_ms().unwrap()
        };
        assert!(wm_after_retry >= i64::try_from(now - DAY_MS).unwrap());
    }
}

#[tokio::test]
async fn put_retention_post_commit_faults_preserve_sqlite_and_retry_in_same_process() {
    const DAY_MS: u64 = 86_400_000;
    const HOUR_MS: u64 = 3_600_000;

    let encode_id = |id: &str| {
        percent_encoding::utf8_percent_encode(id, percent_encoding::NON_ALPHANUMERIC).to_string()
    };
    let send_put_days = |router: &Router, days: u32| {
        let router = router.clone();
        async move {
            let req = Request::builder()
                .method("PUT")
                .uri("/internal/settings/retention")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "flow_sessions_days": days,
                        "dns_days": 7,
                        "minute_days": 30,
                        "hour_days": 365,
                        "day_days": 0
                    }))
                    .unwrap(),
                ))
                .unwrap();
            router.oneshot(req).await.unwrap()
        }
    };

    enum FaultKind {
        TrafficCheckpoint,
        Rotate,
        Reclaim,
        PreCommitSessionManifest,
    }

    for kind in [
        FaultKind::TrafficCheckpoint,
        FaultKind::Rotate,
        FaultKind::Reclaim,
        FaultKind::PreCommitSessionManifest,
    ] {
        let state = test_state();
        let pub_router = public_router(state.clone());
        let int_router = internal_router(state.clone());
        let enrolled = enroll_agent(&pub_router).await;
        let now = unix_time_ms();

        put_retention_http(&int_router, 30).await;
        let batch = TelemetryBatch {
            gateway_id: enrolled.gateway_id.clone(),
            boot_id: "boot-post-fault".to_owned(),
            sequence: 1,
            sent_at: now - 120_000,
            agent_version: "0.1.0".to_owned(),
            protocol_version: PROTOCOL_VERSION,
            flows: vec![
                d8_combination_flow(61, now - 10 * DAY_MS, 6_100),
                d8_combination_flow(62, now - 2 * HOUR_MS, 6_200),
            ],
            ..TelemetryBatch::default()
        };
        let ingest_res = pub_router
            .clone()
            .oneshot(telemetry_request(&batch, &enrolled.agent_token))
            .await
            .unwrap();
        assert_eq!(ingest_res.status(), StatusCode::NO_CONTENT);
        put_retention_http(&int_router, 30).await;
        // Ingest an additional un-evicted 5d flow so shrink triggers projection eviction + checkpoint + rotate.
        let batch2 = TelemetryBatch {
            gateway_id: enrolled.gateway_id.clone(),
            boot_id: "boot-post-fault-2".to_owned(),
            sequence: 2,
            sent_at: now,
            agent_version: "0.1.0".to_owned(),
            protocol_version: PROTOCOL_VERSION,
            flows: vec![d8_combination_flow(63, now - 5 * DAY_MS, 6_300)],
            ..TelemetryBatch::default()
        };
        let ingest_res2 = pub_router
            .clone()
            .oneshot(telemetry_request(&batch2, &enrolled.agent_token))
            .await
            .unwrap();
        assert_eq!(ingest_res2.status(), StatusCode::NO_CONTENT);

        let (_, flows_before) = get_internal_json(&int_router, "/internal/flows?limit=10").await;
        let find_id = |bytes: u64| {
            flows_before["data"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["upload_bytes"] == bytes)
                .unwrap()["id"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        let id_10d = find_id(6_100);
        let id_2h = find_id(6_200);
        let wm_before = {
            let queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
            queries.backend.test_sessions_retained_from_ms().unwrap()
        };
        let cache_gen_before = state.summary_pages.generation();

        let blocker = {
            let mut queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
            match kind {
                FaultKind::TrafficCheckpoint => {
                    let next_gen = queries.backend.test_next_archive_generation().unwrap();
                    queries
                        .backend
                        .test_archive_dir()
                        .join(format!("manifest-{next_gen}.json.tmp"))
                }
                FaultKind::Rotate => {
                    let next_seq = queries.backend.test_next_ingest_seq();
                    // Eviction no longer rewrites the dictionary base, so ask the
                    // engine to rotate explicitly before injecting the fault.
                    queries.backend.test_force_rotate_once();
                    queries
                        .backend
                        .test_ingest_dir()
                        .join(format!("ingest-base-{next_seq}.json.tmp"))
                }
                FaultKind::Reclaim => queries
                    .backend
                    .test_ingest_dir()
                    .join("projection-999999.json.zst.tmp"),
                FaultKind::PreCommitSessionManifest => {
                    let next_sgen = queries
                        .backend
                        .test_next_session_generation()
                        .unwrap()
                        .unwrap();
                    queries
                        .backend
                        .test_session_archive_dir()
                        .unwrap()
                        .join(format!("manifest-{next_sgen}.json.tmp"))
                }
            }
        };
        std::fs::create_dir(&blocker).unwrap();

        let fail_resp = send_put_days(&int_router, 1).await;
        assert_eq!(fail_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            fail_resp
                .headers()
                .get(super::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );
        let fail_bytes = to_bytes(fail_resp.into_body(), 16 * 1024).await.unwrap();
        let fail_json: serde_json::Value = serde_json::from_slice(&fail_bytes).unwrap();
        assert!(state.summary_pages.generation() > cache_gen_before);
        {
            let queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
            assert!(queries.backend.test_has_projection());
        }

        let (get_status, get_body) =
            get_internal_json(&int_router, "/internal/settings/retention").await;
        assert_eq!(get_status, StatusCode::OK);

        match kind {
            FaultKind::PreCommitSessionManifest => {
                assert_eq!(fail_json["error"]["code"], "retention_apply_failed");
                assert_eq!(get_body["data"]["flow_sessions_days"], 30);
                let wm_after = {
                    let queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
                    queries.backend.test_sessions_retained_from_ms().unwrap()
                };
                assert_eq!(wm_after, wm_before);
                assert_eq!(
                    get_internal_json(
                        &int_router,
                        &format!("/internal/flows/{}", encode_id(&id_10d))
                    )
                    .await
                    .0,
                    StatusCode::OK
                );
            }
            FaultKind::TrafficCheckpoint | FaultKind::Rotate | FaultKind::Reclaim => {
                assert_eq!(fail_json["error"]["code"], "retention_maintenance_pending");
                assert_eq!(get_body["data"]["flow_sessions_days"], 1);
                let wm_after = {
                    let queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
                    queries.backend.test_sessions_retained_from_ms().unwrap()
                };
                assert!(wm_after >= i64::try_from(now - DAY_MS).unwrap());
                assert_eq!(
                    get_internal_json(
                        &int_router,
                        &format!("/internal/flows/{}", encode_id(&id_10d))
                    )
                    .await
                    .0,
                    StatusCode::NOT_FOUND
                );
                assert_eq!(
                    get_internal_json(
                        &int_router,
                        &format!("/internal/flows/{}", encode_id(&id_2h))
                    )
                    .await
                    .0,
                    StatusCode::OK
                );
            }
        }

        std::fs::remove_dir(&blocker).unwrap();
        if matches!(kind, FaultKind::Rotate) {
            let run_resp = int_router
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/internal/settings/retention/run")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(run_resp.status(), StatusCode::OK);
        } else {
            let retry_res = put_retention_http(&int_router, 1).await;
            assert_eq!(retry_res["data"]["flow_sessions_days"], 1);
        }

        assert_eq!(
            get_internal_json(
                &int_router,
                &format!("/internal/flows/{}", encode_id(&id_10d))
            )
            .await
            .0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            get_internal_json(
                &int_router,
                &format!("/internal/flows/{}", encode_id(&id_2h))
            )
            .await
            .0,
            StatusCode::OK
        );
    }
}

#[tokio::test]
async fn put_retention_cancellation_preserves_order_rollback_cache_and_periodic_maintenance_isolation()
 {
    const DAY_MS: u64 = 86_400_000;
    const HOUR_MS: u64 = 3_600_000;

    let encode_id = |id: &str| {
        percent_encoding::utf8_percent_encode(id, percent_encoding::NON_ALPHANUMERIC).to_string()
    };

    // 1. Cancelled PUT waiting on traffic store lock keeps ordering guard until its blocking task completes;
    //    subsequent PUT runs strictly after it.
    {
        let state = test_state();
        let pub_router = public_router(state.clone());
        let int_router = internal_router(state.clone());
        let enrolled = enroll_agent(&pub_router).await;
        let now = unix_time_ms();

        put_retention_http(&int_router, 30).await;
        let batch = TelemetryBatch {
            gateway_id: enrolled.gateway_id.clone(),
            boot_id: "boot-cancel-order".to_owned(),
            sequence: 1,
            sent_at: now - 120_000,
            agent_version: "0.1.0".to_owned(),
            protocol_version: PROTOCOL_VERSION,
            flows: vec![
                d8_combination_flow(71, now - 10 * DAY_MS, 7_100),
                d8_combination_flow(72, now - 2 * HOUR_MS, 7_200),
            ],
            ..TelemetryBatch::default()
        };
        let ingest_res = pub_router
            .clone()
            .oneshot(telemetry_request(&batch, &enrolled.agent_token))
            .await
            .unwrap();
        assert_eq!(ingest_res.status(), StatusCode::NO_CONTENT);
        put_retention_http(&int_router, 30).await;

        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let traffic_queries = state.traffic_queries.as_ref().unwrap().clone();
        let holder = std::thread::spawn(move || {
            let _guard = traffic_queries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            locked_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        locked_rx.recv().unwrap();

        let short_router = int_router.clone();
        let short_task = tokio::spawn(async move { put_retention_http(&short_router, 1).await });
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if let Ok(inner) = state.inner.try_lock()
                    && inner
                        .storage
                        .load_retention_policy()
                        .unwrap()
                        .flow_sessions_days
                        == 1
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("short PUT should persist to SQLite and block on traffic_queries");

        // Cancel the waiting HTTP handler future!
        short_task.abort();
        let cancel_err = short_task.await.unwrap_err();
        assert!(cancel_err.is_cancelled());

        let long_router = int_router.clone();
        let long_task = tokio::spawn(async move { put_retention_http(&long_router, 30).await });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        // Guard must still be owned by the cancelled PUT's blocking task!
        assert!(!long_task.is_finished());
        assert_eq!(
            state
                .lock()
                .storage
                .load_retention_policy()
                .unwrap()
                .flow_sessions_days,
            1
        );

        release_tx.send(()).unwrap();
        holder.join().unwrap();

        let long_res = tokio::time::timeout(std::time::Duration::from_secs(5), long_task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(long_res["data"]["flow_sessions_days"], 30);

        let wm = {
            let queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
            queries.backend.test_sessions_retained_from_ms().unwrap()
        };
        assert!(wm >= i64::try_from(now - DAY_MS).unwrap());
        let (get_status, get_body) =
            get_internal_json(&int_router, "/internal/settings/retention").await;
        assert_eq!(get_status, StatusCode::OK);
        assert_eq!(get_body["data"]["flow_sessions_days"], 30);
    }

    // 2. Cancelled failing PUT still rolls back SQLite and invalidates summary cache;
    //    periodic maintenance and /retention/run wait on the same guard and never consume uncommitted 1d.
    {
        let state = test_state();
        let pub_router = public_router(state.clone());
        let int_router = internal_router(state.clone());
        let enrolled = enroll_agent(&pub_router).await;
        let now = unix_time_ms();

        put_retention_http(&int_router, 0).await;
        let batch = TelemetryBatch {
            gateway_id: enrolled.gateway_id.clone(),
            boot_id: "boot-cancel-rollback".to_owned(),
            sequence: 1,
            sent_at: now - 120_000,
            agent_version: "0.1.0".to_owned(),
            protocol_version: PROTOCOL_VERSION,
            flows: vec![
                d8_combination_flow(81, now - 10 * DAY_MS, 8_100),
                d8_combination_flow(82, now - 2 * HOUR_MS, 8_200),
            ],
            ..TelemetryBatch::default()
        };
        let ingest_res = pub_router
            .clone()
            .oneshot(telemetry_request(&batch, &enrolled.agent_token))
            .await
            .unwrap();
        assert_eq!(ingest_res.status(), StatusCode::NO_CONTENT);
        put_retention_http(&int_router, 0).await;

        let (_, flows_before) = get_internal_json(&int_router, "/internal/flows?limit=10").await;
        let id_10d = flows_before["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["upload_bytes"] == 8_100)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let wm_before = {
            let queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
            queries.backend.test_sessions_retained_from_ms().unwrap()
        };
        let cache_gen_before = state.summary_pages.generation();

        // Block session manifest publish so 0->1 fails pre-commit while 0->0 maintenance succeeds.
        let blocker = {
            let queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
            let next_sgen = queries
                .backend
                .test_next_session_generation()
                .unwrap()
                .unwrap();
            queries
                .backend
                .test_session_archive_dir()
                .unwrap()
                .join(format!("manifest-{next_sgen}.json.tmp"))
        };
        std::fs::create_dir(&blocker).unwrap();

        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let traffic_queries = state.traffic_queries.as_ref().unwrap().clone();
        let holder = std::thread::spawn(move || {
            let _guard = traffic_queries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            locked_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        locked_rx.recv().unwrap();

        let short_router = int_router.clone();
        let short_task = tokio::spawn(async move { put_retention_http(&short_router, 1).await });
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if let Ok(inner) = state.inner.try_lock()
                    && inner
                        .storage
                        .load_retention_policy()
                        .unwrap()
                        .flow_sessions_days
                        == 1
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("short PUT should persist 1d temporarily before blocking on traffic_queries");

        // Cancel the failing PUT before releasing traffic store lock.
        short_task.abort();
        let _ = short_task.await;

        // Start both periodic maintenance and /internal/settings/retention/run while cancelled PUT holds guard.
        let maint_handle =
            super::spawn_maintenance(state.clone(), std::time::Duration::from_millis(10), true);
        let run_router = int_router.clone();
        let run_task = tokio::spawn(async move {
            run_router
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/internal/settings/retention/run")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!run_task.is_finished());

        release_tx.send(()).unwrap();
        holder.join().unwrap();

        let run_resp = tokio::time::timeout(std::time::Duration::from_secs(5), run_task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(run_resp.status(), StatusCode::OK);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        maint_handle.abort();
        let _ = maint_handle.await;
        std::fs::remove_dir(&blocker).unwrap();

        assert!(state.summary_pages.generation() > cache_gen_before);
        let (get_status, get_body) =
            get_internal_json(&int_router, "/internal/settings/retention").await;
        assert_eq!(get_status, StatusCode::OK);
        assert_eq!(get_body["data"]["flow_sessions_days"], 0);
        let wm_after = {
            let queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
            queries.backend.test_sessions_retained_from_ms().unwrap()
        };
        assert_eq!(wm_after, wm_before);
        assert_eq!(
            get_internal_json(
                &int_router,
                &format!("/internal/flows/{}", encode_id(&id_10d))
            )
            .await
            .0,
            StatusCode::OK
        );
    }
}

#[tokio::test]
async fn reporting_settings_http_defaults_toggle_and_running_conflict() {
    let state = test_state();
    let router = internal_router(state.clone());

    let (status, body) = get_internal_json(&router, "/internal/settings/reporting").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["enabled"], false);
    assert_eq!(body["data"]["last_result"], "never");
    assert_eq!(body["data"]["reported_domains"], 0);

    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/internal/settings/reporting")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"enabled":true}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let (status, body) = get_internal_json(&router, "/internal/settings/reporting").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["enabled"], true);

    // Seed a running state so the manual trigger takes the 409 path without
    // starting a network report.
    let seeded = serde_json::json!({
        "enabled": true,
        "running": true,
        "last_result": "never",
        "reported_domains": {"example.com": unix_time_ms()},
        "reported_ndpi": {}
    });
    {
        let mut inner = state.lock();
        inner
            .storage
            .save_setting("recognition_reporting", &seeded.to_string(), unix_time_ms())
            .unwrap();
    }
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/settings/reporting/run")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);

    let (status, body) = get_internal_json(&router, "/internal/settings/reporting").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["reported_domains"], 1);
    assert_eq!(body["data"]["running"], true);
}
