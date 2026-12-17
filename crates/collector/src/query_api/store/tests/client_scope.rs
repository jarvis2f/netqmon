use netqmon_protocol::v1::FlowLifecycle;
use netqmon_storage::engine::TrafficRetention;

use super::*;

const DEVICE_A_MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];

fn device_mac(device: u8) -> Vec<u8> {
    vec![2, 0, 0, 0, 1, device]
}

fn session_flow(device: u8, index: u32, at: u64) -> FlowDelta {
    let mut flow = flow(
        u8::try_from(index % 200).unwrap(),
        at + u64::from(index),
        100 + u64::from(index),
    );
    flow.client_mac = if device == 1 {
        DEVICE_A_MAC.to_vec()
    } else {
        device_mac(device)
    };
    flow.client_port = 20_000 + (index % 40_000);
    flow.lifecycle = FlowLifecycle::Ended as i32;
    flow
}

fn attribution() -> FlowAttribution {
    FlowAttribution {
        domain: Some("fixture.example".into()),
        organization_id: String::new(),
        application_id: "fixture-app".into(),
        category_id: "streaming".into(),
        traffic_role: String::new(),
        protocol_id: "tls".into(),
        organization_confidence: 0.0,
        application_confidence: 0.5,
        protocol_confidence: 0.5,
        confidence: 0.5,
        reason: "fixture rule".into(),
        evidence_json: String::new(),
    }
}

fn device_batch(
    sequence: u64,
    at: u64,
    device: u8,
    sessions: u32,
) -> (TelemetryBatch, Vec<FlowAttribution>) {
    let mut batch = batch(
        sequence,
        at,
        (0..sessions)
            .map(|index| session_flow(device, index, at))
            .collect(),
    );
    batch.device_observations = vec![DeviceObservation {
        mac: if device == 1 {
            DEVICE_A_MAC.to_vec()
        } else {
            device_mac(device)
        },
        ip: vec![10, 0, 0, 2],
        hostname: format!("device-{device}"),
        last_seen_unix_ms: at,
        dhcp: None,
    }];
    (batch, vec![attribution(); sessions as usize])
}

/// Cool every session into per-hour cold parts so only part pruning can reduce
/// the scan work.
fn cooled_client_fixture() -> (tempfile::TempDir, CollectorState) {
    cooled_client_fixture_with_hot_tail(false)
}

fn cooled_client_fixture_with_hot_tail(hot_tail: bool) -> (tempfile::TempDir, CollectorState) {
    let dir = tempfile::tempdir().unwrap();
    let mut sqlite = SqliteStorage::open_control_plane_in_memory().unwrap();
    sqlite
        .save_gateway("fixture-gateway", "fixture-router", "test", &[7; 32], DAY)
        .unwrap();
    let mut backend = TrafficEngine::open(dir.path()).unwrap();
    let base = 10 * DAY;
    // Device 1 owns hour 0; every other device owns its own later hour.
    let mut batches = vec![device_batch(1, base, 1, 100)];
    for device in 2..=11u8 {
        let hour = u64::from(device - 1);
        batches.push(device_batch(
            u64::from(device),
            base + hour * HOUR,
            device,
            300,
        ));
    }
    for (batch, attributions) in &batches {
        assert_eq!(
            sqlite
                .persist_traffic_batch(&mut backend, batch, attributions, &[], base)
                .unwrap(),
            PersistDisposition::Accepted
        );
    }
    backend
        .maintain_retention(
            base + 12 * HOUR,
            TrafficRetention {
                minute_days: 7,
                hour_days: 7,
                day_days: 7,
            },
            7,
        )
        .unwrap();
    if hot_tail {
        let (hot, hot_attributions) = device_batch(99, base + 11 * HOUR, 1, 1);
        assert_eq!(
            sqlite
                .persist_traffic_batch(&mut backend, &hot, &hot_attributions, &[], base + 11 * HOUR)
                .unwrap(),
            PersistDisposition::Accepted
        );
    }
    let summary = backend.session_counts_summary().unwrap();
    if hot_tail {
        assert_eq!(summary.hot_len, 1, "fixture must keep one hot session");
        assert_eq!(summary.cold_total_rows, 3_100);
    } else {
        assert_eq!(summary.hot_len, 0, "fixture must cool every session");
        assert_eq!(summary.cold_total_rows, 3_100);
    }
    drop(backend);
    let state =
        CollectorState::with_storage("test", sqlite, crate::ClassifierHandle::test_default())
            .unwrap()
            .with_traffic_store(dir.path())
            .unwrap();
    state.lock().geo_provider = Arc::new(FixtureGeo);
    *state.query_geo.write().unwrap() = Arc::new(FixtureGeo);
    (dir, state)
}

fn client_scan_stats(state: &CollectorState) -> netqmon_storage::engine::SessionClientScanStats {
    state
        .traffic_queries
        .as_ref()
        .unwrap()
        .lock()
        .unwrap()
        .last_client_scan
        .get()
        .expect("client relations scan statistics")
}

#[tokio::test]
async fn client_relations_prune_parts_without_the_device() {
    let (_dir, state) = cooled_client_fixture();
    let queries = state.traffic_queries.as_ref().unwrap();
    queries.lock().unwrap().engine = QueryEngine::new(QueryLimits {
        scan_rows: 600,
        hot_scan_rows: 600,
        ..QueryLimits::default()
    })
    .unwrap();
    let window = format!("from={}&to={}", 10 * DAY, 10 * DAY + 12 * HOUR);
    for relation in ["applications", "domains", "destinations"] {
        let uri = format!("/internal/clients/1/{relation}?{window}");
        let body = ok(&state, &uri).await;
        let items = body["data"].as_array().unwrap();
        assert!(!items.is_empty(), "{uri}: {body}");
        assert_eq!(body["truncated"], Value::Null, "{uri}: {body}");
        let scan_stats = client_scan_stats(&state);
        assert_eq!(scan_stats.parts_skipped, 10, "{uri}: {scan_stats:?}");
        assert_eq!(scan_stats.rows_matched, 100, "{uri}: {scan_stats:?}");
        assert!(scan_stats.rows_decoded <= 100, "{uri}: {scan_stats:?}");
    }
}

#[tokio::test]
async fn client_associations_match_the_three_legacy_relations() {
    let (_dir, state) = cooled_client_fixture();
    let window = format!("from={}&to={}", 10 * DAY, 10 * DAY + 12 * HOUR);
    let combined = ok(
        &state,
        &format!("/internal/clients/1/associations?{window}"),
    )
    .await;
    for relation in ["applications", "domains", "destinations"] {
        let legacy = ok(&state, &format!("/internal/clients/1/{relation}?{window}")).await;
        assert_eq!(
            combined["data"][relation], legacy["data"],
            "{relation} differs from the combined response"
        );
    }
}

#[tokio::test]
async fn client_associations_v2_is_explicitly_versioned_and_keeps_legacy_arrays() {
    let (_dir, state) = cooled_client_fixture();
    let window = format!("from={}&to={}", 10 * DAY, 10 * DAY + 12 * HOUR);
    let legacy = ok(
        &state,
        &format!("/internal/clients/1/associations?{window}"),
    )
    .await;
    assert!(legacy["data"]["applications"].is_array());
    assert!(legacy["data"]["domains"].is_array());
    assert!(legacy["data"]["destinations"].is_array());

    let v2 = ok(
        &state,
        &format!("/internal/clients/1/associations/v2?{window}"),
    )
    .await;
    let data = &v2["data"];
    assert_eq!(data["contract"], "client-associations-v2");
    for group in ["applications", "domains", "destinations"] {
        assert_eq!(data[group]["basis"], "rollup_window", "{group}");
        assert_eq!(data[group]["coverage_ref"], "coverage.rollup", "{group}");
        assert!(data[group]["items"].is_array(), "{group}");
    }
    assert_eq!(data["ports"]["basis"], "session_lifetime");
    assert_eq!(data["ports"]["coverage_ref"], "coverage.session");
    assert_eq!(data["coverage"]["rollup"]["basis"], "rollup_window");
    assert_eq!(data["coverage"]["session"]["basis"], "session_lifetime");
    for group in ["applications", "domains", "destinations"] {
        assert_eq!(
            data["session"][group]["basis"], "session_lifetime",
            "{group}"
        );
    }
    assert!(data["totals"]["rollup"].is_object());
    assert!(data["totals"]["session"].is_object());
}

#[tokio::test]
async fn unknown_device_returns_empty_association_groups() {
    let (_dir, state) = cooled_client_fixture();
    let body = ok(
        &state,
        &format!(
            "/internal/clients/999/associations?from={}&to={}",
            10 * DAY,
            10 * DAY + HOUR
        ),
    )
    .await;
    assert_eq!(
        body["data"],
        json!({ "applications": [], "domains": [], "destinations": [] })
    );
}

#[tokio::test]
async fn unknown_device_returns_empty_v2_groups() {
    let (_dir, state) = cooled_client_fixture();
    let body = ok(
        &state,
        &format!(
            "/internal/clients/999/associations/v2?from={}&to={}",
            10 * DAY,
            10 * DAY + HOUR
        ),
    )
    .await;
    for relation in ["applications", "domains", "destinations", "ports"] {
        assert_eq!(body["data"][relation]["items"], json!([]), "{relation}");
        assert_eq!(body["data"][relation]["total_items"], 0, "{relation}");
    }
    assert_eq!(
        body["data"]["coverage"]["session"]["requested"]["from"],
        10 * DAY
    );
    assert_eq!(
        body["data"]["coverage"]["session"]["requested"]["to"],
        10 * DAY + HOUR
    );
}

#[tokio::test]
async fn conflicting_device_reobservation_keeps_the_cold_session_sticky() {
    let dir = tempfile::tempdir().unwrap();
    let mut sqlite = SqliteStorage::open_control_plane_in_memory().unwrap();
    sqlite
        .save_gateway("fixture-gateway", "fixture-router", "test", &[7; 32], DAY)
        .unwrap();
    let mut backend = TrafficEngine::open(dir.path()).unwrap();
    let base = 10 * DAY;
    let (cold, cold_attributions) = device_batch(1, base, 1, 1);
    assert_eq!(
        sqlite
            .persist_traffic_batch(&mut backend, &cold, &cold_attributions, &[], base)
            .unwrap(),
        PersistDisposition::Accepted
    );
    backend
        .maintain_retention(
            base + HOUR,
            TrafficRetention {
                minute_days: 7,
                hour_days: 7,
                day_days: 7,
            },
            7,
        )
        .unwrap();
    assert_eq!(backend.session_counts_summary().unwrap().cold_total_rows, 1);
    // Re-observe the exact same session key from device 2. The session already
    // has an identified device, so the conflicting witness must not move it.
    let (mut moved, moved_attributions) = device_batch(2, base + 2 * HOUR, 2, 1);
    moved.flows[0].first_seen_unix_ms = base;
    moved.flows[0].last_seen_unix_ms = base + 2 * HOUR;
    assert_eq!(
        sqlite
            .persist_traffic_batch(
                &mut backend,
                &moved,
                &moved_attributions,
                &[],
                base + 2 * HOUR
            )
            .unwrap(),
        PersistDisposition::Accepted
    );
    drop(backend);

    let state =
        CollectorState::with_storage("test", sqlite, crate::ClassifierHandle::test_default())
            .unwrap()
            .with_traffic_store(dir.path())
            .unwrap();
    state.lock().geo_provider = Arc::new(FixtureGeo);
    *state.query_geo.write().unwrap() = Arc::new(FixtureGeo);

    let window = format!("from={}&to={}", base, base + 3 * HOUR);
    let former = ok(&state, &format!("/internal/clients/1/domains?{window}")).await;
    assert_eq!(
        former["data"].as_array().unwrap().len(),
        1,
        "the identified device keeps exactly one relation row"
    );
    let current = ok(&state, &format!("/internal/clients/2/domains?{window}")).await;
    assert_eq!(
        current["data"],
        json!([]),
        "conflicting evidence must not create rows for device 2"
    );

    let queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
    let budget = queries.engine.session_scan_budget();
    let devices = |mac: &[u8]| queries.backend.device_id("fixture-gateway", mac);
    let device_1 = devices(&DEVICE_A_MAC).unwrap();
    let device_2 = devices(&device_mac(2)).unwrap();
    assert_ne!(device_1, device_2);
    let rows = queries
        .backend
        .session_page(&budget, Some((base, base + 3 * HOUR)), None, false, 10)
        .unwrap();
    assert_eq!(rows.len(), 1, "no duplicate session row for either device");
    assert_eq!(rows[0].fact.device_id, device_1);
    assert_eq!(rows[0].fact.upload_bytes, 200);
    assert_eq!(rows[0].fact.download_bytes, 100);
    let mut former_rows = 0usize;
    queries
        .backend
        .visit_client_associations(
            &budget,
            (base, base + 3 * HOUR),
            device_1,
            None,
            &mut |_| {
                former_rows += 1;
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(former_rows, 1);
    let mut current_rows = 0usize;
    queries
        .backend
        .visit_client_associations(
            &budget,
            (base, base + 3 * HOUR),
            device_2,
            None,
            &mut |_| {
                current_rows += 1;
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(current_rows, 0);
}

#[tokio::test]
async fn unidentified_cold_session_moves_to_confirmed_client_across_restart() {
    let dir = tempfile::tempdir().unwrap();
    let mut sqlite = SqliteStorage::open_control_plane_in_memory().unwrap();
    sqlite
        .save_gateway("fixture-gateway", "fixture-router", "test", &[7; 32], DAY)
        .unwrap();
    let mut backend = TrafficEngine::open(dir.path()).unwrap();
    let base = 10 * DAY;
    let retention = TrafficRetention {
        minute_days: 7,
        hour_days: 7,
        day_days: 7,
    };

    let mut unknown = flow(0, base, 100);
    unknown.client_mac.clear();
    unknown.first_seen_unix_ms = base;
    unknown.last_seen_unix_ms = base;
    let initial = batch(1, base, vec![unknown]);
    assert_eq!(
        sqlite
            .persist_traffic_batch(&mut backend, &initial, &[], &[], base)
            .unwrap(),
        PersistDisposition::Accepted
    );

    // Cool contributions while the session is still hot, then archive and evict
    // it. This is the normal retention cadence and leaves a complete cold row.
    backend
        .maintain_retention(base + 2 * MINUTE, retention, 7)
        .unwrap();
    backend
        .maintain_retention(base + HOUR, retention, 7)
        .unwrap();
    let summary = backend.session_counts_summary().unwrap();
    assert_eq!(summary.hot_len, 0);
    assert_eq!(summary.cold_total_rows, 1);
    drop(backend);

    // Restart, then re-observe the exact same session key with a confirmed MAC.
    let mut backend = TrafficEngine::open(dir.path()).unwrap();
    let confirmed_at = base + 2 * HOUR;
    let mut confirmed = flow(0, base, 100);
    confirmed.client_mac = device_mac(2);
    confirmed.first_seen_unix_ms = base;
    confirmed.last_seen_unix_ms = confirmed_at;
    let mut confirmed_batch = batch(2, confirmed_at, vec![confirmed]);
    confirmed_batch.device_observations = vec![DeviceObservation {
        mac: device_mac(2),
        ip: vec![10, 0, 0, 2],
        hostname: "device-2".into(),
        last_seen_unix_ms: confirmed_at,
        dhcp: None,
    }];
    assert_eq!(
        sqlite
            .persist_traffic_batch(&mut backend, &confirmed_batch, &[], &[], confirmed_at)
            .unwrap(),
        PersistDisposition::Accepted
    );
    drop(backend);

    // Restart again, checkpoint the move, then archive/evict so the view is
    // served by the archived session row rather than a hot shadow.
    let mut backend = TrafficEngine::open(dir.path()).unwrap();
    backend
        .maintain_retention(confirmed_at + 2 * MINUTE, retention, 7)
        .unwrap();
    backend
        .maintain_retention(base + 4 * HOUR, retention, 7)
        .unwrap();
    let summary = backend.session_counts_summary().unwrap();
    assert_eq!(summary.hot_len, 0);
    assert_eq!(summary.cold_total_rows, 1);
    drop(backend);

    let state =
        CollectorState::with_storage("test", sqlite, crate::ClassifierHandle::test_default())
            .unwrap()
            .with_traffic_store(dir.path())
            .unwrap();
    state.lock().geo_provider = Arc::new(FixtureGeo);
    *state.query_geo.write().unwrap() = Arc::new(FixtureGeo);

    let window = format!("from={}&to={}&scope=all", base, base + 5 * HOUR);
    let flows = ok(
        &state,
        &format!("/internal/clients/2/flows?{window}&limit=10"),
    )
    .await;
    assert_eq!(
        flows["data"].as_array().unwrap().len(),
        1,
        "the confirmed client must have exactly one session row: {flows}"
    );

    let queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
    let budget = queries.engine.session_scan_budget();
    let device_2 = queries
        .backend
        .device_id("fixture-gateway", &device_mac(2))
        .unwrap();
    let rows = queries
        .backend
        .session_page(&budget, Some((base, base + 5 * HOUR)), None, false, 10)
        .unwrap();
    assert_eq!(rows.len(), 1, "no duplicate session row after the move");
    assert_eq!(rows[0].fact.device_id, device_2);
    assert_eq!(rows[0].fact.upload_bytes, 200);
    assert_eq!(rows[0].fact.download_bytes, 100);
    assert_eq!(rows[0].fact.key.started_at_ms, base);

    let mut unidentified_rows = 0usize;
    queries
        .backend
        .visit_client_associations(
            &budget,
            (base, base + 5 * HOUR),
            DeviceId::UNIDENTIFIED,
            None,
            &mut |_| {
                unidentified_rows += 1;
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(
        unidentified_rows, 0,
        "the UNIDENTIFIED view must be empty after the move"
    );
    let mut destination_rows = 0usize;
    queries
        .backend
        .visit_client_associations(
            &budget,
            (base, base + 5 * HOUR),
            device_2,
            None,
            &mut |_| {
                destination_rows += 1;
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(destination_rows, 1, "destination client row count");
}

/// Behavioral regression: a client relation scan must stay inside a budget that
/// only the device-scoped parts can satisfy. Uses only the HTTP contract so the
/// same test runs against `main`, where it fails with 422.
#[tokio::test]
async fn client_relations_stay_complete_under_a_small_budget() {
    let (_dir, state) = cooled_client_fixture();
    let queries = state.traffic_queries.as_ref().unwrap();
    queries.lock().unwrap().engine = QueryEngine::new(QueryLimits {
        scan_rows: 600,
        hot_scan_rows: 600,
        ..QueryLimits::default()
    })
    .unwrap();
    let window = format!("from={}&to={}", 10 * DAY, 10 * DAY + 12 * HOUR);
    for (relation, expected) in [("applications", 1), ("domains", 1), ("destinations", 100)] {
        let uri = format!("/internal/clients/1/{relation}?{window}&limit=200");
        let body = ok(&state, &uri).await;
        assert_eq!(
            body["data"].as_array().unwrap().len(),
            expected,
            "{uri}: {body}"
        );
    }
}

/// Guard: a request waiting for the traffic store must not keep the SQLite read
/// snapshot open. The positive control proves the checkpoint reports an open
/// reader, so `busy == 0` here is meaningful.
#[tokio::test]
async fn client_query_releases_sqlite_snapshot_before_serving() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("netqmon.db");
    let traffic_dir = dir.path().join("traffic");
    std::fs::create_dir_all(&traffic_dir).unwrap();
    let mut state = CollectorState::open("test-token", &db_path).unwrap();
    state = state.with_traffic_store(&traffic_dir).unwrap();
    {
        let mut inner = state.lock();
        inner
            .storage
            .connection()
            .pragma_update(None, "wal_autocheckpoint", 0)
            .unwrap();
        inner
            .storage
            .save_gateway("fixture-gateway", "fixture-router", "test", &[7; 32], DAY)
            .unwrap();
        inner
            .storage
            .create_admin("user-1", "admin", "hash", DAY)
            .unwrap();
    }
    // Positive control: an executed SELECT on a query connection holds a read mark.
    {
        let reader = state.query();
        let _: i64 = reader
            .storage
            .connection()
            .query_row("SELECT count(*) FROM devices", [], |row| row.get(0))
            .unwrap();
        let checkpoint = SqliteStorage::checkpoint_wal_if_larger_than(&db_path, 1)
            .unwrap()
            .expect("wal must have frames");
        assert_eq!(
            checkpoint.busy, 1,
            "positive control must observe the reader"
        );
    }
    let queries = state.traffic_queries.as_ref().unwrap().clone();
    let guard = queries.lock().unwrap();
    let request_state = state.clone();
    let request = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(get(
            &request_state,
            &format!(
                "/internal/clients/1/applications?from={DAY}&to={}",
                DAY + HOUR
            ),
        ))
    });
    // Give the request a chance to reach the traffic store before checking.
    std::thread::sleep(std::time::Duration::from_millis(150));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let checkpoint = SqliteStorage::checkpoint_wal_if_larger_than(&db_path, 1)
            .unwrap()
            .expect("wal must have frames");
        if checkpoint.busy == 0 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "a queued client request still holds the SQLite read snapshot"
        );
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    drop(guard);
    let (status, body) = request.join().unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
}

fn run_in_cold_sessions_disabled_process(test_suffix: &str) -> bool {
    if matches!(
        std::env::var("NETQMON_COLD_SESSIONS").as_deref(),
        Ok("false")
    ) {
        return false;
    }
    let test_name = format!(
        "{}::{test_suffix}",
        module_path!().split_once("::").unwrap().1
    );
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &test_name, "--nocapture"])
        .env("NETQMON_COLD_SESSIONS", "false")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !stderr.is_empty() {
        eprint!("{stderr}");
    }
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "child test {test_name} failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    true
}

#[tokio::test]
async fn client_flows_return_hot_rows_without_a_cold_archive() {
    if run_in_cold_sessions_disabled_process("client_flows_return_hot_rows_without_a_cold_archive")
    {
        return;
    }
    let (_dir, state) = fixture(
        &[(
            batch(
                1,
                DAY,
                vec![
                    flow(1, DAY, 100),
                    flow(2, DAY + 1, 200),
                    flow(3, DAY + 2, 300),
                ],
            ),
            vec![],
        )],
        false,
    );
    let uri = format!(
        "/internal/clients/1/flows?from={DAY}&to={}&scope=all&limit=10",
        DAY + HOUR
    );
    let body = ok(&state, &uri).await;
    assert_eq!(
        body["data"].as_array().unwrap().len(),
        3,
        "hot-only deployments must keep their client flows: {body}"
    );
}

/// Hot and cold rows share one row budget; a partial budget must fail instead
/// of letting the cold segment start counting from zero.
#[tokio::test]
async fn client_flow_scan_accumulates_hot_and_cold_rows() {
    let (_dir, state) = cooled_client_fixture_with_hot_tail(true);
    let window = format!("from={}&to={}", 10 * DAY, 10 * DAY + 12 * HOUR);
    let queries = state.traffic_queries.as_ref().unwrap();
    queries.lock().unwrap().engine = QueryEngine::new(QueryLimits {
        scan_rows: 100,
        hot_scan_rows: 100,
        ..QueryLimits::default()
    })
    .unwrap();
    let uri = format!("/internal/clients/1/flows?{window}&scope=all&limit=200");
    let (status, body) = get(&state, &uri).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["error"]["code"], "query_budget_exceeded", "{body}");

    queries.lock().unwrap().engine = QueryEngine::new(QueryLimits {
        scan_rows: 101,
        hot_scan_rows: 101,
        ..QueryLimits::default()
    })
    .unwrap();
    let body = ok(&state, &uri).await;
    assert_eq!(body["data"].as_array().unwrap().len(), 101, "{body}");
}
