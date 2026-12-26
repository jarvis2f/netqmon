use super::*;

#[test]
fn configured_wal_checkpoint_uses_independent_connection_and_preserves_data() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("collector-wal-checkpoint.db");
    let sqlite = SqliteStorage::open_control_plane(&path).unwrap();
    sqlite
        .connection()
        .execute_batch(
            "PRAGMA wal_autocheckpoint=0;
             CREATE TABLE checkpoint_fixture(payload BLOB NOT NULL);
             WITH RECURSIVE n(i) AS (
                 VALUES(1) UNION ALL SELECT i + 1 FROM n WHERE i < 1024
             )
             INSERT INTO checkpoint_fixture(payload)
             SELECT randomblob(4096) FROM n;",
        )
        .unwrap();
    let mut wal_path = path.as_os_str().to_os_string();
    wal_path.push("-wal");
    assert!(std::fs::metadata(&wal_path).unwrap().len() >= 32 * 1024);

    let state =
        CollectorState::with_storage(ENROLLMENT_TOKEN, sqlite, repository_rule_engine()).unwrap();
    state.checkpoint_sqlite_wal_if_larger_than(32 * 1024);
    drop(state);
    assert_eq!(
        std::fs::metadata(&wal_path)
            .map(|metadata| metadata.len())
            .unwrap_or(0),
        0
    );

    let reopened = SqliteStorage::open_control_plane(&path).unwrap();
    let count: i64 = reopened
        .connection()
        .query_row("SELECT COUNT(*) FROM checkpoint_fixture", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(count, 1024);
}

#[tokio::test]
async fn discovery_only_device_accumulates_evidence_and_field_confidence() {
    let state = test_state_with_repository_rules();
    let enrollment = state
        .enroll(&EnrollRequest {
            enrollment_token: ENROLLMENT_TOKEN.to_owned(),
            agent_version: "0.1.0".to_owned(),
            protocol_version: PROTOCOL_VERSION,
            boot_id: "discovery-boot".to_owned(),
            gateway_name: "router".to_owned(),
        })
        .unwrap();
    for sequence in 1..=2 {
        let observed_at = 1_700_000_000_000 + sequence;
        let batch = TelemetryBatch {
            gateway_id: enrollment.gateway_id.clone(),
            boot_id: "discovery-boot".to_owned(),
            sequence,
            sent_at: observed_at,
            agent_version: "0.1.0".to_owned(),
            protocol_version: PROTOCOL_VERSION,
            device_discovery_observations: vec![DeviceDiscoveryObservation {
                mac: vec![0, 1, 2, 3, 4, 5],
                ip: vec![192, 0, 2, 50],
                protocol: "mdns".to_owned(),
                service: "_ipp._tcp.local".to_owned(),
                instance: "Office Printer._ipp._tcp.local".to_owned(),
                hostname: "printer.local".to_owned(),
                port: 631,
                attributes: [("md".to_owned(), "LaserJet".to_owned())].into(),
                observed_at_unix_ms: observed_at,
            }],
            ..TelemetryBatch::default()
        };
        assert_eq!(
            state.accept_batch(&batch).unwrap(),
            BatchDisposition::Accepted
        );
    }

    let response = internal_router(state)
        .oneshot(
            Request::builder()
                .uri("/internal/clients?limit=10")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 65536).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(json["data"][0]["last_traffic_seen"].is_null());
    let identity = &json["data"][0]["identity"];
    assert_eq!(identity["device_type"], "printer");
    assert!(identity["device_type_confidence"].as_f64().unwrap() > 0.9);
    assert!(
        identity["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["hit_count"] == 2)
    );
}

#[tokio::test]
async fn public_and_internal_health_routes_are_available() {
    let state = test_state();
    for uri in ["/health", "/v1/ingest/health"] {
        let response = public_router(state.clone())
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }
    let response = internal_router(state)
        .oneshot(
            Request::builder()
                .uri("/internal/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn unavailable_classifier_defers_ingestion_and_strict_apis_return_503() {
    let state = unavailable_classifier_state();
    let enrollment = state
        .enroll(&EnrollRequest {
            enrollment_token: ENROLLMENT_TOKEN.to_owned(),
            agent_version: "0.1.0".to_owned(),
            protocol_version: PROTOCOL_VERSION,
            boot_id: "missing-classifier".to_owned(),
            gateway_name: "test-gateway".to_owned(),
        })
        .unwrap();
    let batch = TelemetryBatch {
        gateway_id: enrollment.gateway_id,
        boot_id: "missing-classifier".to_owned(),
        sequence: 1,
        sent_at: 1_700_000_000_000,
        agent_version: "0.1.0".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        flows: vec![FlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: vec![192, 0, 2, 10],
            remote_ip: vec![203, 0, 113, 10],
            remote_port: 443,
            last_seen_unix_ms: 1_700_000_000_000,
            ..Default::default()
        }],
        ..Default::default()
    };

    assert!(matches!(
        state.accept_batch(&batch),
        Err(TelemetryIngestError::ClassifierUnavailable(_))
    ));
    assert_eq!(state.lock().accepted_batches, 0);

    let health = public_router(state.clone())
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);

    let router = internal_router(state);
    let strict = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/settings/rules/reload")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(strict.status(), StatusCode::SERVICE_UNAVAILABLE);

    let diagnostics = router
        .oneshot(
            Request::builder()
                .uri("/internal/settings/diagnostics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let json = parse_json(diagnostics).await;
    assert_eq!(
        json["data"]["classification"]["availability"],
        "unavailable"
    );
}

#[tokio::test]
async fn late_start_classifier_recovers_and_switches_to_ready() {
    let temp = tempfile::tempdir().unwrap();
    let socket_path = temp.path().join("classifier.sock");

    let classifier = crate::classifier::ClassifierHandle::connect(socket_path.clone()).unwrap();
    let state = CollectorState::with_storage(
        ENROLLMENT_TOKEN,
        SqliteStorage::open_control_plane_in_memory().unwrap(),
        classifier.clone(),
    )
    .unwrap();
    assert!(classifier.health().is_err());
    let router = internal_router(state);
    let diagnostics = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/internal/settings/diagnostics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let json = parse_json(diagnostics).await;
    assert_eq!(
        json["data"]["classification"]["availability"],
        "unavailable"
    );

    let listener = std::os::unix::net::UnixListener::bind(&socket_path).unwrap();
    let server_handle = std::thread::spawn(move || {
        while let Ok((stream, _)) = listener.accept() {
            let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let mut line = String::new();
            while let Ok(n) = std::io::BufRead::read_line(&mut reader, &mut line) {
                if n == 0 {
                    break;
                }
                let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                let req_id = req
                    .get("request_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("test")
                    .to_owned();
                let resp = match req.get("type").and_then(|v| v.as_str()) {
                    Some("handshake") => {
                        let handshake: netqmon_classifier_client::Handshake =
                            serde_json::from_value(req["handshake"].clone()).unwrap();
                        netqmon_classifier_client::ServerResponse::Handshake {
                            request_id: req_id,
                            handshake: netqmon_classifier_client::Handshake {
                                min_protocol_version: 2,
                                max_protocol_version: 2,
                                capabilities: handshake.capabilities,
                                max_frame_bytes: 4 * 1024 * 1024,
                            },
                            accepted: true,
                            error: None,
                        }
                    }
                    Some("rule_stats") => netqmon_classifier_client::ServerResponse::RuleStats {
                        request_id: req_id,
                        stats: netqmon_classifier_client::RuleStats {
                            rule_version: "inline-test".to_owned(),
                            ..Default::default()
                        },
                    },
                    Some("version") => netqmon_classifier_client::ServerResponse::Version {
                        request_id: req_id,
                        rule_context: None,
                        version: netqmon_classifier_client::ClassifierVersion {
                            version: "inline-test".to_owned(),
                            build: None,
                        },
                    },
                    _ => netqmon_classifier_client::ServerResponse::Health {
                        request_id: req_id,
                        health: netqmon_classifier_client::ClassifierHealth {
                            ready: true,
                            detail: None,
                        },
                    },
                };
                use std::io::Write as _;
                writeln!(writer, "{}", serde_json::to_string(&resp).unwrap()).unwrap();
                writer.flush().unwrap();
                line.clear();
            }
        }
    });

    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;

    assert!(classifier.health().is_ok());

    let diagnostics = router
        .oneshot(
            Request::builder()
                .uri("/internal/settings/diagnostics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let json = parse_json(diagnostics).await;
    assert_eq!(json["data"]["classification"]["availability"], "ready");

    drop(server_handle);
}

#[tokio::test]
async fn realtime_sse_sends_initial_snapshot_after_every_reconnect() {
    let router = internal_router(query_state());
    for _ in 0..2 {
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/internal/realtime/stream")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap(),
            "text/event-stream"
        );
        let mut stream = response.into_body().into_data_stream();
        let first = stream.next().await.unwrap().unwrap();
        let text = String::from_utf8_lossy(&first);
        assert!(text.contains("event: snapshot"));
        assert!(text.contains("\"generated_at\""));
        assert!(text.contains("\"active_flows\""));
        assert!(text.contains("\"history\""));
    }
}

#[tokio::test]
async fn overview_summary_uses_counts_and_sse_reconnects_restore_history() {
    let state = query_state();
    spawn_realtime_publisher(&state);
    let router = internal_router(state.clone());
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/internal/overview?summary=true")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let value = parse_json(response).await;
    assert!(value["data"]["realtime"].get("active_flows").is_none());
    assert_eq!(
        value["data"]["realtime"]["active_client_count"],
        state.realtime_snapshot().clients.len()
    );
    for _ in 0..2 {
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/internal/realtime/stream?summary=true")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let mut stream = response.into_body().into_data_stream();
        let first = stream.next().await.unwrap().unwrap();
        let text = String::from_utf8_lossy(&first);
        let data = text
            .lines()
            .find_map(|line| line.strip_prefix("data: "))
            .unwrap();
        let snapshot: serde_json::Value = serde_json::from_str(data).unwrap();
        assert!(snapshot.get("active_flows").is_none());
        assert_eq!(snapshot["history_complete"], true);
        assert_eq!(
            snapshot["history"].as_array().unwrap().len(),
            state.realtime_snapshot().history.len()
        );
        state.lock().realtime.update(
            &sample_batch("test-gateway", 99),
            &[],
            1700000100000,
            1700000100000,
        );
        let next = stream.next().await.unwrap().unwrap();
        let text = String::from_utf8_lossy(&next);
        let mut text = text.into_owned();
        while !text.contains("event: snapshot") {
            text = String::from_utf8_lossy(&stream.next().await.unwrap().unwrap()).into_owned();
        }
        let data = text
            .lines()
            .find_map(|line| line.strip_prefix("data: "))
            .unwrap();
        let update: serde_json::Value = serde_json::from_str(data).unwrap();
        assert_eq!(update["history_complete"], false);
        assert_eq!(update["history"].as_array().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn realtime_sse_status_only_omits_traffic_and_preserves_gateway_events() {
    let state = query_state();
    let router = internal_router(state.clone());
    let response = router
        .oneshot(
            Request::builder()
                .uri("/internal/realtime/stream?status_only=true")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let mut stream = response.into_body().into_data_stream();
    let first = stream.next().await.unwrap().unwrap();
    let text = String::from_utf8_lossy(&first);
    assert!(text.contains("event: snapshot"));
    let data = text
        .lines()
        .find_map(|line| line.strip_prefix("data: "))
        .unwrap();
    let snapshot: serde_json::Value = serde_json::from_str(data).unwrap();
    assert_eq!(snapshot.as_object().unwrap().len(), 2);
    assert!(snapshot.get("generated_at").is_some());
    assert!(snapshot.get("gateway_health").is_some());
    assert!(snapshot.get("active_flows").is_none());
    assert!(snapshot.get("history").is_none());
    assert!(snapshot.get("clients").is_none());

    state
        .lock()
        .realtime
        .gateway_status("test-gateway", "offline", 1234);
    let next = tokio::time::timeout(Duration::from_secs(1), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let text = String::from_utf8_lossy(&next);
    assert!(text.contains("event: gateway_status"));
    assert!(text.contains("\"status\":\"offline\""));
    assert!(text.contains("\"observed_at\":1234"));
}

#[tokio::test]
async fn internal_query_api_covers_all_core_resources_with_stable_schema() {
    let router = internal_router(query_state());
    for uri in [
        "/internal/overview?limit=10&offset=0",
        "/internal/traffic?from=1699999999000&to=1700000061000&limit=10&offset=0",
        "/internal/traffic?from=1699999999000&to=1700000061000&group_by=client&limit=10",
        "/internal/clients?limit=10&offset=0",
        "/internal/clients/1?limit=10&offset=0",
        "/internal/clients/1/traffic?from=1699999999000&to=1700000061000&limit=10",
        "/internal/clients/1/applications?from=1699999999000&to=1700000061000&limit=10",
        "/internal/clients/1/domains?from=1699999999000&to=1700000061000&limit=10",
        "/internal/clients/1/destinations?from=1699999999000&to=1700000061000&limit=10",
        "/internal/clients/1/flows?from=1699999999000&to=1700000061000&limit=10",
        "/internal/applications?limit=10&offset=0",
        "/internal/applications/unknown?limit=10&offset=0",
        "/internal/applications/unknown/traffic?from=1699999999000&to=1700000061000&limit=10",
        "/internal/applications/unknown/clients?from=1699999999000&to=1700000061000&limit=10",
        "/internal/applications/unknown/domains?from=1699999999000&to=1700000061000&limit=10",
        "/internal/applications/unknown/destinations?from=1699999999000&to=1700000061000&limit=10",
        "/internal/applications/unknown/flows?from=1699999999000&to=1700000061000&limit=10",
        "/internal/domains?limit=10&offset=0",
        "/internal/destinations?limit=10&offset=0",
        "/internal/insights?from=1699999980000&to=1700000061000&limit=10",
        "/internal/flows?limit=10",
    ] {
        let response = router
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{uri}");
        let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["schema_version"], 1, "{uri}");
        assert!(value.get("data").is_some(), "{uri}");
        assert!(value.get("pagination").is_some(), "{uri}");
    }
}

#[tokio::test]
async fn client_queries_expose_last_traffic_seen_separately_from_discovery() {
    let router = internal_router(query_state());

    let list = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/internal/clients?limit=10")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let list_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(list.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(
        list_json["data"][0]["last_traffic_seen"],
        serde_json::json!(1_700_000_000_000_i64)
    );

    let detail = router
        .oneshot(
            Request::builder()
                .uri("/internal/clients/1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let detail_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(detail.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(
        detail_json["data"]["client"]["last_traffic_seen"],
        serde_json::json!(1_700_000_000_000_i64)
    );
}

#[tokio::test]
async fn update_client_info_modifies_display_name_and_device_type() {
    let router = internal_router(query_state());

    let update_req = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/internal/clients/1")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "name": "My Custom Laptop",
                        "device_type": "laptop"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(update_req.status(), StatusCode::OK);
    let update_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(update_req.into_body(), 64 * 1024).await.unwrap())
            .unwrap();
    assert_eq!(update_json["data"]["client"]["name"], "My Custom Laptop");
    assert_eq!(
        update_json["data"]["client"]["identity"]["device_type"],
        "laptop"
    );

    let get_req = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/internal/clients/1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_req.status(), StatusCode::OK);
    let get_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(get_req.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(get_json["data"]["client"]["name"], "My Custom Laptop");
    assert_eq!(
        get_json["data"]["client"]["identity"]["device_type"],
        "laptop"
    );

    let clear_name_req = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/internal/clients/1")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "name": ""
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(clear_name_req.status(), StatusCode::OK);
    let clear_json: serde_json::Value = serde_json::from_slice(
        &to_bytes(clear_name_req.into_body(), 64 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(clear_json["data"]["client"]["name"], "laptop");

    let not_found_req = router
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/internal/clients/999999")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "name": "Ghost"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(not_found_req.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn client_device_type_override_is_used_by_queries_and_null_restores_auto() {
    let state = query_state();
    state
        .lock()
        .storage
        .connection()
        .execute(
            "UPDATE devices SET device_type='laptop', device_type_confidence=0.8 WHERE id=1",
            [],
        )
        .unwrap();
    let router = internal_router(state.clone());
    for (payload, expected_type, expected_override) in [
        (
            serde_json::json!({"device_type":"printer", "name":"Office"}),
            "printer",
            Some("printer"),
        ),
        (serde_json::json!({"name":null}), "printer", Some("printer")),
        (serde_json::json!({}), "printer", Some("printer")),
        (serde_json::json!({"device_type":null}), "desktop", None),
        (
            serde_json::json!({"device_type":"camera"}),
            "camera",
            Some("camera"),
        ),
        (serde_json::json!({"device_type":""}), "desktop", None),
    ] {
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/internal/clients/1")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let value: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 64 * 1024).await.unwrap())
                .unwrap();
        let client = &value["data"]["client"];
        assert_eq!(client["identity"]["device_type"], expected_type);
        assert_eq!(
            client["identity"]["device_type_override"],
            serde_json::json!(expected_override)
        );
        if payload.get("name").is_some_and(serde_json::Value::is_null) {
            assert_eq!(client["name"], "laptop");
        }

        state
            .lock()
            .storage
            .connection()
            .execute("UPDATE devices SET device_type='desktop' WHERE id=1", [])
            .unwrap();
        for uri in ["/internal/clients/1", "/internal/clients?limit=10"] {
            let response = router
                .clone()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{uri}");
            let value: serde_json::Value =
                serde_json::from_slice(&to_bytes(response.into_body(), 64 * 1024).await.unwrap())
                    .unwrap();
            let client = if uri.contains('?') {
                &value["data"][0]
            } else {
                &value["data"]["client"]
            };
            assert_eq!(client["identity"]["device_type"], expected_type, "{uri}");
            assert_eq!(
                client["identity"]["device_type_override"],
                serde_json::json!(expected_override)
            );
        }
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/internal/flows?limit=10")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let value: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 64 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(
            value["data"][0]["client_identity"]["device_type"],
            expected_type
        );
    }
}

#[tokio::test]
async fn insights_report_new_devices_with_explainable_evidence() {
    let response = internal_router(query_state())
        .oneshot(
            Request::builder()
                .uri("/internal/insights?from=1699999980000&to=1700000061000&limit=10")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let value = parse_json(response).await;
    let item = &value["data"][0];
    assert_eq!(item["category"], "device");
    assert_eq!(item["code"], "device.new_device");
    assert!(item.get("title").is_none());
    assert!(item.get("reason").is_none());
    assert_eq!(item["source"], "device-discovery");
    assert_eq!(item["time"], 1_700_000_000_000_i64);
    assert_eq!(item["affected_client"]["name"], "laptop");
    assert_eq!(item["evidence"]["mac"], "02:00:00:00:00:01");
}

#[tokio::test]
async fn insights_expose_the_unknown_application_ratio_and_rule_basis() {
    let response = internal_router(query_state())
        .oneshot(
            Request::builder()
                .uri("/internal/insights?from=1699999980000&to=1700000061000&limit=10")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let value = parse_json(response).await;
    let item = value["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["code"] == "classification.unknown_ratio_high")
        .unwrap();
    assert_eq!(item["category"], "classification");
    assert!(item.get("title").is_none());
    assert!(item.get("reason").is_none());
    assert_eq!(item["source"], "classifier");
    assert_eq!(item["evidence"]["unknown_bytes"], 150);
    assert_eq!(item["evidence"]["total_bytes"], 150);
    assert_eq!(item["evidence"]["rule"], "application_id = unknown");
}

#[tokio::test]
async fn insights_infer_encrypted_dns_without_claiming_a_domain() {
    let state = query_state();
    let gateway_id = state.lock().gateway.as_ref().unwrap().gateway_id.clone();
    let timestamp = 1_700_000_001_000;
    let batch = TelemetryBatch {
        gateway_id,
        boot_id: "boot-query".to_owned(),
        sequence: 2,
        sent_at: timestamp,
        agent_version: "0.1.0".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        flows: vec![FlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: vec![192, 0, 2, 10],
            client_port: 50_001,
            remote_ip: vec![1, 1, 1, 1],
            remote_port: 443,
            direction: 1,
            upload_bytes: 200,
            packets: 2,
            first_seen_unix_ms: timestamp,
            last_seen_unix_ms: timestamp,
            lifecycle: FlowLifecycle::Ended as i32,
            client_mac: vec![2, 0, 0, 0, 0, 1],
            ..FlowDelta::default()
        }],
        ..TelemetryBatch::default()
    };
    assert_eq!(
        state.accept_batch(&batch).unwrap(),
        BatchDisposition::Accepted
    );
    let response = internal_router(state)
        .oneshot(
            Request::builder()
                .uri("/internal/insights?from=1699999980000&to=1700000061000&limit=10")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let value = parse_json(response).await;
    let item = value["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["code"] == "dns.encrypted_dns_detected")
        .unwrap();
    assert_eq!(item["category"], "dns");
    assert!(item.get("title").is_none());
    assert!(item.get("reason").is_none());
    assert_eq!(item["source"], "flow-rules");
    assert_eq!(item["evidence"]["rule"], "known_doh_provider");
    assert_eq!(item["evidence"]["provider"], "Cloudflare");
    assert!(item["evidence"]["domain"].is_null());
    assert_eq!(
        item["evidence"]["domain_limit"],
        "Encrypted DNS contents are not visible"
    );
}

#[tokio::test]
async fn insights_correlate_private_tracker_and_bittorrent_peer_activity() {
    let state = query_state();
    let gateway_id = state.lock().gateway.as_ref().unwrap().gateway_id.clone();
    let timestamp = 1_700_000_002_000;
    let batch = TelemetryBatch {
        gateway_id,
        boot_id: "boot-query".to_owned(),
        sequence: 2,
        sent_at: timestamp,
        agent_version: "0.1.0".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        dns_observations: vec![DnsObservation {
            client_ip: vec![192, 0, 2, 10],
            domain: "tracker.hdtime.org".to_owned(),
            answer_ip: vec![203, 0, 113, 10],
            record_type: DnsRecordType::A as i32,
            ttl_seconds: 60,
            observed_at_unix_ms: timestamp,
        }],
        flows: vec![
            FlowDelta {
                ip_version: 4,
                protocol: 6,
                client_ip: vec![192, 0, 2, 10],
                client_port: 50_010,
                remote_ip: vec![203, 0, 113, 10],
                remote_port: 443,
                direction: 1,
                upload_bytes: 100,
                download_bytes: 200,
                packets: 3,
                first_seen_unix_ms: timestamp,
                last_seen_unix_ms: timestamp,
                lifecycle: FlowLifecycle::Ended as i32,
                client_mac: vec![2, 0, 0, 0, 0, 1],
                ..FlowDelta::default()
            },
            FlowDelta {
                ip_version: 4,
                protocol: 6,
                client_ip: vec![192, 0, 2, 10],
                client_port: 50_011,
                remote_ip: vec![203, 0, 113, 11],
                remote_port: 51_413,
                direction: 1,
                upload_bytes: 300,
                download_bytes: 400,
                packets: 4,
                first_seen_unix_ms: timestamp,
                last_seen_unix_ms: timestamp,
                lifecycle: FlowLifecycle::Ended as i32,
                client_mac: vec![2, 0, 0, 0, 0, 1],
                ..FlowDelta::default()
            },
        ],
        ..TelemetryBatch::default()
    };
    state
        .sampling
        .seed_for_test(&batch, &batch.flows[1], "bittorrent");
    assert_eq!(
        state.accept_batch(&batch).unwrap(),
        BatchDisposition::Accepted
    );
    let response = internal_router(state)
        .oneshot(
            Request::builder()
                .uri("/internal/insights?from=1699999980000&to=1700000061000&limit=20")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let value = parse_json(response).await;
    let item = value["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["code"] == "protocol.p2p_tracker_correlation")
        .unwrap();
    assert_eq!(item["category"], "protocol");
    assert!(item.get("title").is_none());
    assert!(item.get("reason").is_none());
    assert_eq!(item["source"], "classifier-correlation");
    assert_eq!(item["affected_client"]["name"], "laptop");
    assert_eq!(item["evidence"]["tracker_role"], "tracker_service");
    assert_eq!(item["evidence"]["peer_protocol"], "bittorrent");
    assert_eq!(item["evidence"]["action"], "observation_only");
}

#[tokio::test]
async fn pt_correlation_within_30_minutes_succeeds() {
    let state = query_state();
    let gateway_id = state.lock().gateway.as_ref().unwrap().gateway_id.clone();
    let tracker_time = 1_700_000_002_000;
    let peer_time = tracker_time + 20 * 60 * 1000;
    let batch = TelemetryBatch {
        gateway_id,
        boot_id: "boot-query".to_owned(),
        sequence: 2,
        sent_at: peer_time,
        agent_version: "0.1.0".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        dns_observations: vec![DnsObservation {
            client_ip: vec![192, 0, 2, 10],
            domain: "tracker.hdtime.org".to_owned(),
            answer_ip: vec![203, 0, 113, 10],
            record_type: DnsRecordType::A as i32,
            ttl_seconds: 60,
            observed_at_unix_ms: tracker_time,
        }],
        flows: vec![
            FlowDelta {
                ip_version: 4,
                protocol: 6,
                client_ip: vec![192, 0, 2, 10],
                client_port: 50_010,
                remote_ip: vec![203, 0, 113, 10],
                remote_port: 443,
                direction: 1,
                upload_bytes: 100,
                download_bytes: 200,
                packets: 3,
                first_seen_unix_ms: tracker_time,
                last_seen_unix_ms: tracker_time,
                lifecycle: FlowLifecycle::Ended as i32,
                client_mac: vec![2, 0, 0, 0, 0, 1],
                ..FlowDelta::default()
            },
            FlowDelta {
                ip_version: 4,
                protocol: 6,
                client_ip: vec![192, 0, 2, 10],
                client_port: 50_011,
                remote_ip: vec![203, 0, 113, 11],
                remote_port: 51_413,
                direction: 1,
                upload_bytes: 300,
                download_bytes: 400,
                packets: 4,
                first_seen_unix_ms: peer_time,
                last_seen_unix_ms: peer_time,
                lifecycle: FlowLifecycle::Ended as i32,
                client_mac: vec![2, 0, 0, 0, 0, 1],
                ..FlowDelta::default()
            },
        ],
        ..TelemetryBatch::default()
    };
    state
        .sampling
        .seed_for_test(&batch, &batch.flows[1], "bittorrent");
    assert_eq!(
        state.accept_batch(&batch).unwrap(),
        BatchDisposition::Accepted
    );
    let response = internal_router(state)
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/internal/insights?from=1699999980000&to={}&limit=20",
                    peer_time + 60000
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let value = parse_json(response).await;
    let item = value["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["code"] == "protocol.p2p_tracker_correlation");
    assert!(item.is_some());
}

#[tokio::test]
async fn pt_correlation_beyond_30_minutes_fails() {
    let state = query_state();
    let gateway_id = state.lock().gateway.as_ref().unwrap().gateway_id.clone();
    let tracker_time = 1_700_000_002_000;
    let peer_time = tracker_time + 120 * 60 * 1000;
    let batch = TelemetryBatch {
        gateway_id,
        boot_id: "boot-query".to_owned(),
        sequence: 2,
        sent_at: peer_time,
        agent_version: "0.1.0".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        dns_observations: vec![DnsObservation {
            client_ip: vec![192, 0, 2, 10],
            domain: "tracker.hdtime.org".to_owned(),
            answer_ip: vec![203, 0, 113, 10],
            record_type: DnsRecordType::A as i32,
            ttl_seconds: 60,
            observed_at_unix_ms: tracker_time,
        }],
        flows: vec![
            FlowDelta {
                ip_version: 4,
                protocol: 6,
                client_ip: vec![192, 0, 2, 10],
                client_port: 50_010,
                remote_ip: vec![203, 0, 113, 10],
                remote_port: 443,
                direction: 1,
                upload_bytes: 100,
                download_bytes: 200,
                packets: 3,
                first_seen_unix_ms: tracker_time,
                last_seen_unix_ms: tracker_time,
                lifecycle: FlowLifecycle::Ended as i32,
                client_mac: vec![2, 0, 0, 0, 0, 1],
                ..FlowDelta::default()
            },
            FlowDelta {
                ip_version: 4,
                protocol: 6,
                client_ip: vec![192, 0, 2, 10],
                client_port: 50_011,
                remote_ip: vec![203, 0, 113, 11],
                remote_port: 51_413,
                direction: 1,
                upload_bytes: 300,
                download_bytes: 400,
                packets: 4,
                first_seen_unix_ms: peer_time,
                last_seen_unix_ms: peer_time,
                lifecycle: FlowLifecycle::Ended as i32,
                client_mac: vec![2, 0, 0, 0, 0, 1],
                ..FlowDelta::default()
            },
        ],
        ..TelemetryBatch::default()
    };
    state
        .sampling
        .seed_for_test(&batch, &batch.flows[1], "bittorrent");
    assert_eq!(
        state.accept_batch(&batch).unwrap(),
        BatchDisposition::Accepted
    );
    let response = internal_router(state)
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/internal/insights?from=1699999980000&to={}&limit=20",
                    peer_time + 60000
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let value = parse_json(response).await;
    let item = value["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["code"] == "protocol.p2p_tracker_correlation");
    assert!(item.is_none());
}

#[tokio::test]
async fn l2tp_ipsec_correlation_reports_l2tp_and_ipsec_evidence() {
    let state = query_state();
    let gateway_id = state.lock().gateway.as_ref().unwrap().gateway_id.clone();
    let timestamp = 1_700_000_002_000;
    let batch = TelemetryBatch {
        gateway_id,
        boot_id: "boot-query".to_owned(),
        sequence: 2,
        sent_at: timestamp,
        agent_version: "0.1.0".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        flows: vec![
            FlowDelta {
                ip_version: 4,
                protocol: 17,
                client_ip: vec![192, 0, 2, 10],
                client_port: 50_020,
                remote_ip: vec![203, 0, 113, 20],
                remote_port: 1701,
                direction: 1,
                upload_bytes: 100,
                download_bytes: 200,
                packets: 3,
                first_seen_unix_ms: timestamp,
                last_seen_unix_ms: timestamp,
                lifecycle: FlowLifecycle::Ended as i32,
                client_mac: vec![2, 0, 0, 0, 0, 1],
                ..FlowDelta::default()
            },
            FlowDelta {
                ip_version: 4,
                protocol: 50,
                client_ip: vec![192, 0, 2, 10],
                client_port: 0,
                remote_ip: vec![203, 0, 113, 20],
                remote_port: 0,
                direction: 1,
                upload_bytes: 300,
                download_bytes: 400,
                packets: 4,
                first_seen_unix_ms: timestamp + 1_000,
                last_seen_unix_ms: timestamp + 1_000,
                lifecycle: FlowLifecycle::Ended as i32,
                client_mac: vec![2, 0, 0, 0, 0, 1],
                ..FlowDelta::default()
            },
        ],
        ..TelemetryBatch::default()
    };
    assert_eq!(
        state.accept_batch(&batch).unwrap(),
        BatchDisposition::Accepted
    );
    let response = internal_router(state)
        .oneshot(
            Request::builder()
                .uri("/internal/insights?from=1699999980000&to=1700000061000&limit=20")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let value = parse_json(response).await;
    let item = value["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["code"] == "protocol.l2tp_ipsec_detected")
        .unwrap();
    assert_eq!(item["category"], "protocol");
    assert!(item.get("title").is_none());
    assert!(item.get("reason").is_none());
    assert_eq!(item["source"], "classifier-correlation");
    assert_eq!(item["evidence"]["remote_ip"], "203.0.113.20");
    assert_eq!(item["evidence"]["l2tp_flows"], 1);
    assert_eq!(item["evidence"]["esp_flows"], 1);
}

#[tokio::test]
async fn l2tp_ipsec_correlation_ignores_l2tp_without_ipsec_evidence() {
    let timestamp = 1_700_000_002_000;
    let l2tp_only = query_state();
    let gateway_id = l2tp_only
        .lock()
        .gateway
        .as_ref()
        .unwrap()
        .gateway_id
        .clone();
    let batch = TelemetryBatch {
        gateway_id,
        boot_id: "boot-query".to_owned(),
        sequence: 2,
        sent_at: timestamp,
        agent_version: "0.1.0".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        flows: vec![FlowDelta {
            ip_version: 4,
            protocol: 17,
            client_ip: vec![192, 0, 2, 10],
            client_port: 50_020,
            remote_ip: vec![203, 0, 113, 21],
            remote_port: 1701,
            direction: 1,
            upload_bytes: 100,
            download_bytes: 200,
            packets: 3,
            first_seen_unix_ms: timestamp,
            last_seen_unix_ms: timestamp,
            lifecycle: FlowLifecycle::Ended as i32,
            client_mac: vec![2, 0, 0, 0, 0, 1],
            ..FlowDelta::default()
        }],
        ..TelemetryBatch::default()
    };
    assert_eq!(
        l2tp_only.accept_batch(&batch).unwrap(),
        BatchDisposition::Accepted
    );
    let response = internal_router(l2tp_only)
        .oneshot(
            Request::builder()
                .uri("/internal/insights?from=1699999980000&to=1700000061000&limit=20")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let value = parse_json(response).await;
    assert!(
        value["data"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["code"] != "protocol.l2tp_ipsec_detected")
    );
}

#[tokio::test]
async fn insights_explain_each_capture_quality_warning() {
    let response = internal_router(query_state())
        .oneshot(
            Request::builder()
                .uri("/internal/insights?from=1699999980000&to=1700000061000&limit=20")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let value = parse_json(response).await;
    let items = value["data"].as_array().unwrap();
    let codes = items
        .iter()
        .map(|item| item["code"].as_str().unwrap())
        .collect::<std::collections::HashSet<_>>();
    assert!(codes.contains("capture.hardware_flow_offload"));
    assert!(codes.contains("capture.dns_event_drops"));
    assert!(codes.contains("capture.telemetry_queue_drops"));
    assert!(codes.contains("capture.collector_lag"));
    let collector_lag = items
        .iter()
        .find(|item| item["code"] == "capture.collector_lag")
        .unwrap();
    assert_eq!(
        collector_lag["evidence"]["agent_batch_time"],
        1_700_000_000_000_u64
    );
    assert!(
        collector_lag["params"]["lag_ms"].as_u64().unwrap()
            >= crate::insights::collector_lag_threshold_ms()
    );
    for item in items {
        assert!(item.get("title").is_none());
        assert!(item.get("reason").is_none());
        assert!(item.get("time").is_some());
        assert!(item.get("source").is_some());
        assert!(item.get("category").is_some());
        assert!(item.get("code").is_some());
        assert!(item.get("params").is_some());
        assert!(item.get("evidence").is_some());
        if item["code"].as_str().unwrap().starts_with("capture.") {
            assert_eq!(item["category"], "capture");
        }
    }
}

#[tokio::test]
async fn gateway_public_address_is_recorded_once_and_exposed_in_status() {
    let state = query_state();
    let gateway_id = state.lock().storage.gateway().unwrap().unwrap().id;
    let batch = TelemetryBatch {
        gateway_id: gateway_id.clone(),
        boot_id: "boot-public-address".to_owned(),
        sequence: 2,
        sent_at: 1_700_000_001_000,
        agent_version: "0.1.0".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        health: Some(AgentHealth {
            observed_at_unix_ms: 1_700_000_001_000,
            public_address: "8.8.8.8".to_owned(),
            ..AgentHealth::default()
        }),
        ..TelemetryBatch::default()
    };
    assert_eq!(
        state.accept_batch(&batch).unwrap(),
        BatchDisposition::Accepted
    );
    assert_eq!(
        state.accept_batch(&batch).unwrap(),
        BatchDisposition::Duplicate,
        "a replayed batch must not append another history row"
    );
    let invalid = TelemetryBatch {
        gateway_id: gateway_id.clone(),
        boot_id: "boot-private-address".to_owned(),
        sequence: 1,
        sent_at: 1_700_000_002_000,
        agent_version: "0.1.0".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        health: Some(AgentHealth {
            observed_at_unix_ms: 1_700_000_002_000,
            public_address: "192.168.1.10".to_owned(),
            ..AgentHealth::default()
        }),
        ..TelemetryBatch::default()
    };
    assert_eq!(
        state.accept_batch(&invalid).unwrap(),
        BatchDisposition::Accepted,
        "the private address must not reject telemetry"
    );
    let rows: i64 = state
        .lock()
        .storage
        .connection()
        .query_row("SELECT COUNT(*) FROM gateway_public_addresses", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(rows, 1, "private addresses must never reach the history");

    let status = parse_json(
        internal_router(state.clone())
            .oneshot(
                Request::builder()
                    .uri("/internal/overview/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status["data"]["gateway"]["public_address"], "8.8.8.8");
    assert!(
        status["data"]["gateway"]["public_address_updated_at"]
            .as_u64()
            .is_some(),
        "the API exposes when the address was observed"
    );
    assert_eq!(
        status["data"]["gateway"]["latitude"],
        serde_json::Value::Null,
        "disabled GeoIP keeps coordinates unknown instead of guessing"
    );

    // A clock step backwards still orders the new row first, and a stale
    // observation is not served as the current WAN location.
    state
        .lock()
        .storage
        .record_gateway_public_address(&gateway_id, "1.1.1.1", 1_700_000_000_000)
        .unwrap();
    let status = parse_json(
        internal_router(state)
            .oneshot(
                Request::builder()
                    .uri("/internal/overview/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        status["data"]["gateway"]["public_address"],
        serde_json::Value::Null
    );
    assert_eq!(
        status["data"]["gateway"]["public_address_updated_at"],
        1_700_000_000_000_u64
    );
}

#[tokio::test]
async fn stable_gateway_public_address_refreshes_stale_record_on_next_batch() {
    let state = query_state();
    let gateway_id = state.lock().storage.gateway().unwrap().unwrap().id;
    let stale_at = 1_700_000_000_000_u64;
    state
        .lock()
        .storage
        .record_gateway_public_address(&gateway_id, "1.1.1.1", stale_at)
        .unwrap();

    // Before the agent reports again, the >24h-old record is treated as stale.
    let stale_status = parse_json(
        internal_router(state.clone())
            .oneshot(
                Request::builder()
                    .uri("/internal/overview/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        stale_status["data"]["gateway"]["public_address"],
        serde_json::Value::Null
    );

    // A new batch carrying the same stable WAN address refreshes updated_at in place.
    let batch = TelemetryBatch {
        gateway_id: gateway_id.clone(),
        boot_id: "boot-stable-public-address".to_owned(),
        sequence: 1,
        sent_at: 1_700_000_005_000,
        agent_version: "0.1.0".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        health: Some(AgentHealth {
            observed_at_unix_ms: 1_700_000_005_000,
            public_address: "1.1.1.1".to_owned(),
            ..AgentHealth::default()
        }),
        ..TelemetryBatch::default()
    };
    assert_eq!(
        state.accept_batch(&batch).unwrap(),
        BatchDisposition::Accepted
    );

    let rows: i64 = state
        .lock()
        .storage
        .connection()
        .query_row("SELECT COUNT(*) FROM gateway_public_addresses", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(rows, 1, "refreshing a stable address must not append a row");

    let fresh_status = parse_json(
        internal_router(state)
            .oneshot(
                Request::builder()
                    .uri("/internal/overview/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(fresh_status["data"]["gateway"]["public_address"], "1.1.1.1");
    assert!(
        fresh_status["data"]["gateway"]["public_address_updated_at"]
            .as_u64()
            .is_some_and(|ts| ts > stale_at),
        "updated_at must advance when the stable address is re-observed"
    );
}

#[tokio::test]
async fn topology_health_is_exposed_in_diagnostics_and_insights() {
    let state = query_state();
    let gateway_id = state.lock().storage.gateway().unwrap().unwrap().id;
    let batch = TelemetryBatch {
        gateway_id,
        boot_id: "boot-query".to_owned(),
        sequence: 2,
        sent_at: 1_700_000_001_000,
        agent_version: "0.1.0".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        health: Some(AgentHealth {
            observed_at_unix_ms: 1_700_000_001_000,
            capture_interface: "br-lan".to_owned(),
            topology: Some(TopologySummary {
                topology_mode: "one-arm-router".to_owned(),
                agent_addresses: vec!["192.0.2.8".to_owned()],
                upstream_gateway: "192.0.2.1".to_owned(),
                ipv4_coverage: "full".to_owned(),
                ipv6_coverage: "partial".to_owned(),
                icmp_redirect: "enabled".to_owned(),
                software_flow_offload: OffloadStatus::Enabled as i32,
                hardware_flow_offload: OffloadStatus::Disabled as i32,
                confidence: 60,
                topology_warnings: vec!["Asymmetric routing suspected".to_owned()],
                ..TopologySummary::default()
            }),
            ..AgentHealth::default()
        }),
        ..TelemetryBatch::default()
    };
    assert_eq!(
        state.accept_batch(&batch).unwrap(),
        BatchDisposition::Accepted
    );
    state
        .lock()
        .realtime
        .publish_pending(tokio::time::Instant::now());
    let router = internal_router(state);
    let diagnostics = parse_json(
        router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/internal/settings/diagnostics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        diagnostics["data"]["topology"]["topology_mode"],
        "one-arm-router"
    );
    assert_eq!(
        diagnostics["data"]["topology"]["capture_interface"],
        "br-lan"
    );

    let status = parse_json(
        router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/internal/overview/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        status["data"]["topology"]["topology_mode"],
        "one-arm-router"
    );
    assert!(status["data"].get("recognition").is_none());

    let insights = parse_json(
        router
            .oneshot(
                Request::builder()
                    .uri("/internal/insights?from=1699999980000&to=1700000061000&limit=50")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let codes = insights["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["code"].as_str())
        .collect::<std::collections::HashSet<_>>();
    assert!(codes.contains("capture.icmp_redirect_enabled"));
    assert!(codes.contains("capture.ipv6_coverage"));
    assert!(codes.contains("capture.software_flow_offload"));
    assert!(codes.contains("capture.topology_confidence"));
    assert!(codes.contains("capture.asymmetric_routing"));
}

#[tokio::test]
async fn summary_page_cache_is_invalidated_after_accepted_file_ingest() {
    let directory = tempfile::tempdir().unwrap();
    let state = CollectorState::with_storage(
        ENROLLMENT_TOKEN,
        SqliteStorage::open_control_plane(directory.path().join("domain-cache-ingest.db")).unwrap(),
        repository_rule_engine(),
    )
    .unwrap();
    let enrollment = state
        .enroll(&EnrollRequest {
            enrollment_token: ENROLLMENT_TOKEN.to_owned(),
            agent_version: "0.1.0".to_owned(),
            protocol_version: PROTOCOL_VERSION,
            boot_id: "domain-cache-boot".to_owned(),
            gateway_name: "domain-cache-router".to_owned(),
        })
        .unwrap();
    let router = internal_router(state.clone());
    let request = || {
        Request::builder()
            .uri("/internal/domains?limit=50")
            .body(Body::empty())
            .unwrap()
    };
    let empty = parse_json(router.clone().oneshot(request()).await.unwrap()).await;
    assert_eq!(empty["pagination"]["total"], 0);
    for uri in [
        "/internal/organizations?limit=50",
        "/internal/protocols?limit=50",
    ] {
        let page = parse_json(
            router
                .clone()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(page["pagination"]["total"], 0);
    }

    let timestamp = 1_700_000_000_000;
    assert_eq!(
        state
            .accept_batch(&TelemetryBatch {
                gateway_id: enrollment.gateway_id,
                boot_id: "domain-cache-boot".to_owned(),
                sequence: 1,
                sent_at: timestamp,
                agent_version: "0.1.0".to_owned(),
                protocol_version: PROTOCOL_VERSION,
                flows: vec![FlowDelta {
                    ip_version: 4,
                    protocol: 6,
                    client_ip: vec![192, 0, 2, 10],
                    client_port: 50_000,
                    remote_ip: vec![198, 51, 100, 20],
                    remote_port: 443,
                    direction: Direction::Upload as i32,
                    upload_bytes: 100,
                    download_bytes: 25,
                    packets: 2,
                    first_seen_unix_ms: timestamp,
                    last_seen_unix_ms: timestamp,
                    lifecycle: FlowLifecycle::Ended as i32,
                    scope: FlowScope::Internet as i32,
                    ..FlowDelta::default()
                }],
                ..TelemetryBatch::default()
            })
            .unwrap(),
        BatchDisposition::Accepted
    );
    let populated = parse_json(router.clone().oneshot(request()).await.unwrap()).await;
    assert_eq!(populated["pagination"]["total"], 1);
    assert_eq!(populated["data"].as_array().unwrap().len(), 1);
    for uri in [
        "/internal/organizations?limit=50",
        "/internal/protocols?limit=50",
    ] {
        let page = parse_json(
            router
                .clone()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(page["pagination"]["total"], 1);
    }

    state
        .lock()
        .storage
        .save_retention_policy(
            &netqmon_storage::RetentionPolicy {
                minute_days: 1,
                hour_days: 2,
                day_days: 3,
                ..netqmon_storage::RetentionPolicy::default()
            },
            timestamp,
        )
        .unwrap();
    let retention_now = timestamp + 4 * 24 * 60 * 60 * 1_000;
    assert!(state.run_maintenance_at(true, retention_now).unwrap());
    let router = internal_router(state);
    let retained = parse_json(router.clone().oneshot(request()).await.unwrap()).await;
    assert_eq!(retained["pagination"]["total"], 0);
    assert_eq!(retained["data"], json!([]));
    for uri in [
        "/internal/organizations?limit=50",
        "/internal/protocols?limit=50",
    ] {
        let page = parse_json(
            router
                .clone()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(page["pagination"]["total"], 0);
    }
}

#[tokio::test]
async fn late_dpi_domain_reclassification_updates_domain_query_results() {
    let state = query_state();
    let router = internal_router(state.clone());
    let request = || {
        Request::builder()
            .uri("/internal/domains?limit=50")
            .body(Body::empty())
            .unwrap()
    };
    let before = parse_json(router.clone().oneshot(request()).await.unwrap()).await;
    let previous_domain = before["data"][0]["domain"].as_str().unwrap();
    assert_ne!(previous_domain, "www.youtube.com");
    let gateway_id: String = state
        .lock()
        .storage
        .connection()
        .query_row("SELECT id FROM gateways", [], |row| row.get(0))
        .unwrap();
    let sample = dpi::CachedResult::for_test(
        gateway_id,
        "boot-query".to_owned(),
        netqmon_protocol::v1::FlowSampleKey {
            ip_version: 4,
            protocol: 6,
            client_ip: vec![192, 0, 2, 10],
            client_port: 50_000,
            remote_ip: vec![198, 51, 100, 1],
            remote_port: 443,
            first_seen_unix_ms: 1_700_000_000_000,
        },
        1_700_000_000_000,
        Some(dpi::engine::DpiResult {
            protocol: "tls".to_owned(),
            confidence: 1.0,
            source: "ndpi".to_owned(),
            metadata: std::collections::BTreeMap::from([(
                "hostname".to_owned(),
                "www.youtube.com".to_owned(),
            )]),
        }),
    );
    let processing = state.processing.lock().unwrap();
    process_sample(&state.inner, &sample, &processing).unwrap();
    drop(processing);

    let after = parse_json(router.oneshot(request()).await.unwrap()).await;
    assert_eq!(after["pagination"]["total"], 1);
    assert_eq!(after["data"][0]["domain"], "www.youtube.com");
}

#[tokio::test]
async fn destinations_include_identity_traffic_clients_and_geo_placeholders() {
    let response = internal_router(query_state())
        .oneshot(
            Request::builder()
                .uri("/internal/destinations?limit=10")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let destination = &value["data"][0];
    assert_eq!(destination["remote_ip"], "198.51.100.1");
    assert_eq!(destination["client_count"], 1);
    assert_eq!(destination["flow_count"], 1);
    assert_eq!(destination["upload_bytes"], 100);
    assert_eq!(destination["download_bytes"], 50);
    assert!(destination.get("domain").is_some());
    assert!(destination.get("country_code").is_some());
    assert!(destination.get("asn").is_some());
    assert!(destination.get("organization").is_some());
}

#[tokio::test]
async fn overview_status_records_and_clears_ingest_rejection() {
    let dir = tempdir().unwrap();
    let state = CollectorState::open("secret", &dir.path().join("collector.db")).unwrap();
    let enrolled = state
        .enroll(&EnrollRequest {
            enrollment_token: "secret".into(),
            gateway_name: "router".into(),
            protocol_version: PROTOCOL_VERSION,
            ..EnrollRequest::default()
        })
        .unwrap();

    // 1. Rejected request with invalid bearer token is recorded in /internal/overview/status.
    let unauthorized = public_router(state.clone())
        .oneshot(
            Request::builder()
                .method(axum::http::Method::POST)
                .uri("/v1/ingest/telemetry")
                .header(AUTHORIZATION, "Bearer wrong-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);

    let status = parse_json(
        internal_router(state.clone())
            .oneshot(
                Request::builder()
                    .uri("/internal/overview/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        status["data"]["ingest"]["last_rejection"]["code"],
        "invalid_agent_token"
    );
    assert_eq!(
        status["data"]["ingest"]["last_rejection"]["http_status"],
        401
    );
    assert_eq!(
        status["data"]["ingest"]["last_rejection"]["consecutive_count"],
        1
    );

    // 2. Accepted telemetry batch clears the active ingest rejection.
    let batch = TelemetryBatch {
        gateway_id: enrolled.gateway_id.clone(),
        boot_id: "boot-diag".into(),
        sequence: 1,
        sent_at: 1_700_000_000_000,
        agent_version: "0.1.0".into(),
        protocol_version: PROTOCOL_VERSION,
        ..TelemetryBatch::default()
    };
    let accepted = public_router(state.clone())
        .oneshot(
            Request::builder()
                .method(axum::http::Method::POST)
                .uri("/v1/ingest/telemetry")
                .header(AUTHORIZATION, format!("Bearer {}", enrolled.agent_token))
                .header(CONTENT_TYPE, "application/x-protobuf")
                .body(Body::from(batch.encode_to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(accepted.status(), StatusCode::NO_CONTENT);

    let cleared = parse_json(
        internal_router(state)
            .oneshot(
                Request::builder()
                    .uri("/internal/overview/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        cleared["data"]["ingest"]["last_rejection"],
        serde_json::Value::Null
    );
}

#[tokio::test]
async fn overview_status_exposes_compaction_error_and_parts_pressure() {
    let dir = tempdir().unwrap();
    let state = CollectorState::open("secret", &dir.path().join("collector.db")).unwrap();
    state.update_archive_part_counts(1208, 1921, 908);
    let temp_err = std::io::Error::new(
        std::io::ErrorKind::StorageFull,
        "CapacityExhausted: merge temporary space contribution budget exceeded",
    );
    state.record_compaction_result("traffic", Some(&temp_err), 1_700_000_000_000);

    let status = parse_json(
        internal_router(state.clone())
            .oneshot(
                Request::builder()
                    .uri("/internal/overview/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let compaction = &status["data"]["storage"]["compaction"];
    assert_eq!(compaction["traffic_parts"], 1208);
    assert_eq!(compaction["parts_pressure"], true);
    assert_eq!(compaction["last_error"]["archive"], "traffic");
    assert_eq!(compaction["last_error"]["code"], "capacity_exhausted");
    assert_eq!(compaction["last_error"]["resource"], "merge_temp_space");
    assert_eq!(
        compaction["last_error"]["env_var"],
        "NETQMON_CONTRIB_TEMP_MAX_BYTES"
    );
    assert!(
        status["data"]["storage"]["warning"]
            .as_str()
            .unwrap_or_default()
            .contains("NETQMON_CONTRIB_TEMP_MAX_BYTES")
    );

    // Succeeding compaction clears the traffic compaction error.
    state.record_compaction_result("traffic", None, 1_700_000_060_000);
    state.update_archive_part_counts(12, 5, 4);
    let recovered = parse_json(
        internal_router(state)
            .oneshot(
                Request::builder()
                    .uri("/internal/overview/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        recovered["data"]["storage"]["compaction"]["last_error"],
        serde_json::Value::Null
    );
    assert_eq!(
        recovered["data"]["storage"]["compaction"]["parts_pressure"],
        false
    );
    assert!(
        !recovered["data"]["storage"]["warning"]
            .as_str()
            .unwrap_or_default()
            .contains("NETQMON_CONTRIB_TEMP_MAX_BYTES")
    );
}

#[tokio::test]
async fn scan_budget_exceeded_includes_structured_details() {
    let response = crate::query_api::store::scan_budget_exceeded_response("Parquet parts");
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let body = parse_json(response).await;
    assert_eq!(body["error"]["code"], "query_budget_exceeded");
    assert_eq!(body["error"]["message"], "Parquet parts");
    assert_eq!(body["error"]["details"]["resource"], "parquet_parts");
    assert_eq!(
        body["error"]["details"]["env_var"],
        "NETQMON_QUERY_SCAN_PARTS"
    );
    assert!(body["error"]["details"]["limit"].as_u64().unwrap_or(0) > 0);
}
