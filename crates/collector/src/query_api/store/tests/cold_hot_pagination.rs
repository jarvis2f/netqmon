use super::*;

struct MixedColdHotFlows {
    _dir: tempfile::TempDir,
    state: CollectorState,
    base: u64,
    cold_only_id: String,
    overlap_id: String,
    hot_only_id: String,
    unidentified_hot_id: String,
    expected_total_sessions: usize,
}

fn run_in_isolated_hot_evict_process(test_suffix: &str) -> bool {
    if !matches!(
        std::env::var("NETQMON_HOT_SESSION_EVICT").as_deref(),
        Ok("false" | "0")
    ) {
        return false;
    }
    let test_name = format!(
        "{}::{test_suffix}",
        module_path!().split_once("::").unwrap().1
    );
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &test_name, "--nocapture"])
        .env("NETQMON_HOT_SESSION_EVICT", "true")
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

fn build_mixed_cold_hot_flows() -> MixedColdHotFlows {
    let dir = tempfile::tempdir().unwrap();
    let base = 10 * DAY;
    let mut sqlite = SqliteStorage::open_control_plane_in_memory().unwrap();
    sqlite
        .save_gateway("fixture-gateway", "fixture-router", "test", &[7; 32], base)
        .unwrap();
    let mut backend = TrafficEngine::open(dir.path()).unwrap();

    let mut cold_1 = flow(1, base, 100);
    cold_1.last_seen_unix_ms = base + 100;
    let mut cold_2 = flow(2, base, 200);
    cold_2.last_seen_unix_ms = base + 200;
    let mut overlap_cold = flow(3, base + 10, 400);
    overlap_cold.last_seen_unix_ms = base + 200;
    let mut cold_udp = flow(4, base, 300);
    cold_udp.protocol = 17;
    cold_udp.last_seen_unix_ms = base + 200;
    let mut cold_5 = flow(5, base + 20, 500);
    cold_5.last_seen_unix_ms = base + 350;

    let cold_batch = batch(
        1,
        base + 500,
        vec![cold_1, cold_2, overlap_cold, cold_udp, cold_5],
    );
    let cold_attrs = vec![
        FlowAttribution {
            application_id: "app-cold-1".into(),
            domain: Some("cold.example".into()),
            ..Default::default()
        },
        FlowAttribution {
            application_id: "app-cold-2".into(),
            domain: Some("cold.example".into()),
            ..Default::default()
        },
        FlowAttribution {
            application_id: "app-overlap-cold".into(),
            domain: Some("cold-stale.example".into()),
            ..Default::default()
        },
        FlowAttribution {
            application_id: "app-cold-udp".into(),
            domain: Some("cold.example".into()),
            ..Default::default()
        },
        FlowAttribution {
            application_id: "app-cold-5".into(),
            domain: Some("cold.example".into()),
            ..Default::default()
        },
    ];
    assert_eq!(
        sqlite
            .persist_traffic_batch(&mut backend, &cold_batch, &cold_attrs, &[], base + 500)
            .unwrap(),
        PersistDisposition::Accepted
    );

    // Move all ended batch-1 flows past the 60s cooling window into cold sessions-archive.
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
    let cold_summary = backend.session_counts_summary().unwrap();
    assert_eq!(cold_summary.cold_total_rows, 5);
    assert_eq!(cold_summary.hot_len, 0);

    // Keep hot flows (Active / within 60s of sent_at = base + HOUR), including:
    // - a tie at base + 200 with cold sessions,
    // - an update to overlap_cold (flow 3) so the same session_id exists in both hot and cold,
    // - an unidentified client flow (empty MAC).
    let mut hot_tie = flow(6, base + 5, 600);
    hot_tie.lifecycle = FlowLifecycle::Active as i32;
    hot_tie.last_seen_unix_ms = base + 200;

    let mut hot_udp = flow(7, base + 15, 700);
    hot_udp.protocol = 17;
    hot_udp.lifecycle = FlowLifecycle::Active as i32;
    hot_udp.last_seen_unix_ms = base + 300;

    let mut overlap_hot = flow(3, base + 10, 999);
    overlap_hot.lifecycle = FlowLifecycle::Active as i32;
    overlap_hot.last_seen_unix_ms = base + 300;

    let mut hot_top = flow(8, base + HOUR - 500, 800);
    hot_top.lifecycle = FlowLifecycle::Active as i32;
    hot_top.last_seen_unix_ms = base + HOUR;

    let mut hot_unidentified = flow(9, base + HOUR - 100, 50);
    hot_unidentified.lifecycle = FlowLifecycle::Active as i32;
    hot_unidentified.last_seen_unix_ms = base + HOUR - 50;
    hot_unidentified.client_mac.clear();

    let hot_batch = batch(
        2,
        base + HOUR,
        vec![hot_tie, hot_udp, overlap_hot, hot_top, hot_unidentified],
    );
    let hot_attrs = vec![
        FlowAttribution {
            application_id: "app-hot-tie".into(),
            ..Default::default()
        },
        FlowAttribution {
            application_id: "app-hot-udp".into(),
            ..Default::default()
        },
        FlowAttribution {
            application_id: "app-overlap-hot".into(),
            domain: Some("hot-updated.example".into()),
            ..Default::default()
        },
        FlowAttribution {
            application_id: "app-hot-top".into(),
            ..Default::default()
        },
        FlowAttribution {
            application_id: "app-hot-unidentified".into(),
            ..Default::default()
        },
    ];
    assert_eq!(
        sqlite
            .persist_traffic_batch(&mut backend, &hot_batch, &hot_attrs, &[], base + HOUR)
            .unwrap(),
        PersistDisposition::Accepted
    );

    let summary = backend.session_counts_summary().unwrap();
    assert_eq!(summary.cold_total_rows, 5);
    assert_eq!(summary.hot_len, 5);

    let id_for_ip = |ip_last_octet: u8| -> String {
        let target = IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, ip_last_octet));
        let budget = QueryEngine::new(QueryLimits::default())
            .unwrap()
            .session_scan_budget();
        let all = backend
            .session_page(&budget, None, None, false, 32)
            .unwrap();
        let rec = all
            .into_iter()
            .find(|r| r.fact.key.remote_ip == target)
            .unwrap();
        super::flows::session_id_string(&rec.fact.key, "fixture-gateway")
    };
    let cold_only_id = id_for_ip(1);
    let overlap_id = id_for_ip(3);
    let hot_only_id = id_for_ip(8);
    let unidentified_hot_id = id_for_ip(9);
    assert!(
        !backend
            .sessions()
            .unwrap()
            .any(|fact| fact.key.remote_ip == IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 1)))
    );
    drop(backend);

    let state =
        CollectorState::with_storage("test", sqlite, crate::ClassifierHandle::test_default())
            .unwrap()
            .with_traffic_store(dir.path())
            .unwrap();
    state.lock().geo_provider = Arc::new(FixtureGeo);
    *state.query_geo.write().unwrap() = Arc::new(FixtureGeo);
    assert_no_legacy_tables(&state);

    MixedColdHotFlows {
        _dir: dir,
        state,
        base,
        cold_only_id,
        overlap_id,
        hot_only_id,
        unidentified_hot_id,
        expected_total_sessions: 9,
    }
}

async fn collect_flow_pages(state: &CollectorState, base_uri: &str) -> Vec<Value> {
    let mut url = reqwest::Url::parse(&format!("http://localhost{base_uri}")).unwrap();
    let mut collected = Vec::new();
    for _ in 0..32 {
        let uri = format!("{}?{}", url.path(), url.query().unwrap());
        let body = ok(state, &uri).await;
        assert_eq!(body["schema_version"], 1, "{uri}");
        let items = body["data"].as_array().unwrap().clone();
        collected.extend(items);
        let Some(next) = body["pagination"]["next_cursor"].as_str() else {
            return collected;
        };
        url = reqwest::Url::parse(&format!("http://localhost{base_uri}")).unwrap();
        url.query_pairs_mut().append_pair("cursor", next);
    }
    panic!("pagination exceeded 32 pages for {base_uri}");
}

#[tokio::test]
async fn flows_last_seen_pagination_merges_hot_and_cold_hot_first_without_dups_or_gaps() {
    if run_in_isolated_hot_evict_process(
        "flows_last_seen_pagination_merges_hot_and_cold_hot_first_without_dups_or_gaps",
    ) {
        return;
    }
    let fixture = build_mixed_cold_hot_flows();

    for (uri_base, descending) in [
        ("/internal/flows?limit=2", true),
        ("/internal/flows?limit=2&sort=last_seen&order=desc", true),
        ("/internal/flows?limit=2&sort=last_seen&order=asc", false),
        ("/internal/flows?limit=3&sort=last_seen&order=asc", false),
    ] {
        let rows = collect_flow_pages(&fixture.state, uri_base).await;
        assert_eq!(
            rows.len(),
            fixture.expected_total_sessions,
            "{uri_base}: expected {} unique rows, got {}",
            fixture.expected_total_sessions,
            rows.len()
        );
        let mut seen = std::collections::HashSet::new();
        for pair in rows.windows(2) {
            let a_ls = pair[0]["last_seen"].as_i64().unwrap();
            let b_ls = pair[1]["last_seen"].as_i64().unwrap();
            let a_id = pair[0]["id"].as_str().unwrap();
            let b_id = pair[1]["id"].as_str().unwrap();
            let ordered = if descending {
                a_ls > b_ls || (a_ls == b_ls && a_id < b_id)
            } else {
                a_ls < b_ls || (a_ls == b_ls && a_id < b_id)
            };
            assert!(
                ordered,
                "{uri_base}: out of order ({a_ls}, {a_id}) vs ({b_ls}, {b_id})"
            );
        }
        for row in &rows {
            let id = row["id"].as_str().unwrap().to_owned();
            assert!(seen.insert(id.clone()), "{uri_base}: duplicate {id}");
        }
        let overlap = rows
            .iter()
            .find(|r| r["id"].as_str() == Some(&fixture.overlap_id))
            .unwrap();
        assert_eq!(overlap["application"], "app-overlap-hot");
        assert_eq!(overlap["domain"], "hot-updated.example");
        assert_eq!(overlap["last_seen"], (fixture.base + 300) as i64);
        assert!(overlap["upload_bytes"].as_u64().unwrap() >= 999);
    }

    // Filtered cross-cold-hot pagination must continue scanning via cursor until page fills.
    let udp_rows = collect_flow_pages(
        &fixture.state,
        "/internal/flows?limit=1&protocol=udp&order=desc",
    )
    .await;
    assert_eq!(udp_rows.len(), 2);
    assert_eq!(udp_rows[0]["application"], "app-hot-udp");
    assert_eq!(udp_rows[1]["application"], "app-cold-udp");

    // Windowed cross-cold-hot pagination excludes outside sessions and keeps boundary ties.
    let windowed_rows = collect_flow_pages(
        &fixture.state,
        &format!(
            "/internal/flows?limit=2&from={}&to={}&order=desc",
            fixture.base + 200,
            fixture.base + 350
        ),
    )
    .await;
    assert_eq!(windowed_rows.len(), 5);
}

#[tokio::test]
async fn client_history_includes_cooled_sessions_and_prefers_hot_revisions() {
    if run_in_isolated_hot_evict_process(
        "client_history_includes_cooled_sessions_and_prefers_hot_revisions",
    ) {
        return;
    }
    let fixture = build_mixed_cold_hot_flows();
    let window = format!(
        "from={}&to={}&scope=all",
        fixture.base,
        fixture.base + HOUR + 1
    );
    let flows_uri = format!("/internal/clients/1/flows?{window}");
    let flows = ok(&fixture.state, &flows_uri).await;
    let rows = flows["data"].as_array().unwrap();
    assert_eq!(rows.len(), fixture.expected_total_sessions - 1);
    assert!(rows.iter().any(|row| row["id"] == fixture.cold_only_id));
    assert!(
        rows.iter()
            .all(|row| row["id"] != fixture.unidentified_hot_id)
    );
    let overlap = rows
        .iter()
        .filter(|row| row["id"] == fixture.overlap_id)
        .collect::<Vec<_>>();
    assert_eq!(overlap.len(), 1);
    assert_eq!(overlap[0]["domain"], "hot-updated.example");
    assert_eq!(overlap[0]["last_seen"], fixture.base + 300);
    for (offset, row) in rows.iter().enumerate() {
        let page = ok(
            &fixture.state,
            &format!("{flows_uri}&limit=1&offset={offset}"),
        )
        .await;
        assert_eq!(
            page["data"].as_array().unwrap().as_slice(),
            std::slice::from_ref(row)
        );
    }

    let apps = ok(
        &fixture.state,
        &format!("/internal/clients/1/applications?{window}"),
    )
    .await;
    let apps = apps["data"].as_array().unwrap();
    assert_eq!(apps.len(), rows.len());
    assert!(
        apps.iter()
            .any(|row| row["application_id"] == "app-cold-1" && row["upload_bytes"] == 100)
    );
    assert!(
        apps.iter()
            .all(|row| row["application_id"] != "app-overlap-cold")
    );
    assert_eq!(apps[0]["application_id"], "app-overlap-hot");
    assert_eq!(apps[0]["flow_count"], 1);
    assert_eq!(apps[0]["upload_bytes"], overlap[0]["upload_bytes"]);

    let domains = ok(
        &fixture.state,
        &format!("/internal/clients/1/domains?{window}"),
    )
    .await;
    let domains = domains["data"].as_array().unwrap();
    assert_eq!(domains.len(), 2);
    let cold_domain = domains
        .iter()
        .find(|row| row["domain"] == "cold.example")
        .unwrap();
    let updated_domain = domains
        .iter()
        .find(|row| row["domain"] == "hot-updated.example")
        .unwrap();
    assert_eq!(cold_domain["flow_count"], 4);
    assert_eq!(cold_domain["upload_bytes"], 1100);
    assert_eq!(updated_domain["flow_count"], 1);
    assert_eq!(updated_domain["upload_bytes"], overlap[0]["upload_bytes"]);

    let destinations = ok(
        &fixture.state,
        &format!("/internal/clients/1/destinations?{window}"),
    )
    .await;
    let destinations = destinations["data"].as_array().unwrap();
    assert_eq!(destinations.len(), rows.len());
    assert!(
        destinations
            .iter()
            .any(|row| row["remote_ip"] == "198.51.100.1" && row["domain"] == "cold.example")
    );
    assert_eq!(destinations[0]["remote_ip"], "198.51.100.3");
    assert_eq!(destinations[0]["flow_count"], 1);
    assert_eq!(destinations[0]["upload_bytes"], overlap[0]["upload_bytes"]);

    // Even the cold overlap that never reaches the aggregation consumes a row.
    fixture
        .state
        .traffic_queries
        .as_ref()
        .unwrap()
        .lock()
        .unwrap()
        .engine = QueryEngine::new(QueryLimits {
        hot_scan_rows: fixture.expected_total_sessions,
        ..QueryLimits::default()
    })
    .unwrap();
    let uri = format!("/internal/clients/1/domains?{window}");
    let (status, body) = get(&fixture.state, &uri).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{uri}: {body}");
    assert_eq!(
        body["error"],
        json!({"code": "query_budget_exceeded", "message": "session rows"})
    );
}

#[tokio::test]
async fn client_history_keeps_row_budget_across_internal_pages() {
    let mut flows = vec![flow(1, DAY, 100)];
    flows.extend((2..=8).map(|index| {
        let mut other = flow(index, DAY + u64::from(index), 100);
        other.client_mac.clear();
        other
    }));
    let (_dir, state) = fixture(&[(batch(1, DAY + MINUTE, flows), vec![])], false);
    let queries = state.traffic_queries.as_ref().unwrap();
    queries.lock().unwrap().engine = QueryEngine::new(QueryLimits {
        scan_rows: 4,
        ..QueryLimits::default()
    })
    .unwrap();

    for (relation, from) in [
        ("flows", DAY),
        ("flows", DAY + 1),
        ("applications", DAY),
        ("domains", DAY),
        ("destinations", DAY),
    ] {
        let uri = format!(
            "/internal/clients/1/{relation}?from={from}&to={}&limit=1",
            DAY + MINUTE
        );
        let (status, body) = get(&state, &uri).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{uri}: {body}");
        assert_eq!(
            body["error"],
            json!({"code": "query_budget_exceeded", "message": "session rows"})
        );
    }

    let uri = format!(
        "/internal/clients/1/flows?from={DAY}&to={}&limit=1",
        DAY + 1
    );
    let body = ok(&state, &uri).await;
    assert_eq!(body["data"].as_array().unwrap().len(), 1);
    assert_eq!(body["data"][0]["remote_ip"], "198.51.100.1");
}

#[tokio::test]
async fn flows_non_last_seen_sort_scans_cold_within_budget_and_returns_422_on_overflow() {
    if run_in_isolated_hot_evict_process(
        "flows_non_last_seen_sort_scans_cold_within_budget_and_returns_422_on_overflow",
    ) {
        return;
    }
    let fixture = build_mixed_cold_hot_flows();

    // Within budget: non-last_seen sort must include cold sessions without silently dropping them.
    let upload_rows = collect_flow_pages(
        &fixture.state,
        "/internal/flows?sort=upload&order=desc&limit=3",
    )
    .await;
    assert_eq!(upload_rows.len(), fixture.expected_total_sessions);
    assert!(
        upload_rows
            .iter()
            .any(|row| row["id"].as_str() == Some(&fixture.cold_only_id)),
        "cold-only session must not be silently omitted when sorting by upload"
    );
    for pair in upload_rows.windows(2) {
        let a_up = pair[0]["upload_bytes"].as_i64().unwrap();
        let b_up = pair[1]["upload_bytes"].as_i64().unwrap();
        let a_id = pair[0]["id"].as_str().unwrap();
        let b_id = pair[1]["id"].as_str().unwrap();
        assert!(a_up > b_up || (a_up == b_up && a_id < b_id));
    }

    // Over row budget: must return 422 query_budget_exceeded with resource and window details.
    let queries = fixture.state.traffic_queries.as_ref().unwrap();
    queries.lock().unwrap().engine = QueryEngine::new(QueryLimits {
        hot_scan_rows: 4,
        ..QueryLimits::default()
    })
    .unwrap();

    let (status, body) = get(
        &fixture.state,
        "/internal/flows?sort=upload&order=desc&limit=2",
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["schema_version"], 1);
    assert_eq!(body["error"]["code"], "query_budget_exceeded");
    assert_eq!(body["error"]["resource"], "session rows");
    assert!(body["error"]["window"].is_null(), "{body}");
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("session rows")
            && body["error"]["message"]
                .as_str()
                .unwrap()
                .contains("unbounded"),
        "{body}"
    );

    let from = fixture.base;
    let to = fixture.base + HOUR + 1;
    let (status_win, body_win) = get(
        &fixture.state,
        &format!("/internal/flows?sort=download&order=asc&limit=2&from={from}&to={to}"),
    )
    .await;
    assert_eq!(status_win, StatusCode::UNPROCESSABLE_ENTITY, "{body_win}");
    assert_eq!(body_win["error"]["code"], "query_budget_exceeded");
    assert_eq!(body_win["error"]["resource"], "session rows");
    assert_eq!(
        body_win["error"]["window"],
        json!({ "from": from, "to": to })
    );

    // Over byte budget also returns 422 query_budget_exceeded with resource="session bytes".
    queries.lock().unwrap().engine = QueryEngine::new(QueryLimits {
        scan_bytes: 1,
        ..QueryLimits::default()
    })
    .unwrap();
    let (status_bytes, body_bytes) = get(
        &fixture.state,
        "/internal/flows?sort=started&order=desc&limit=2",
    )
    .await;
    assert_eq!(
        status_bytes,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{body_bytes}"
    );
    assert_eq!(body_bytes["error"]["code"], "query_budget_exceeded");
    assert_eq!(body_bytes["error"]["resource"], "session bytes");
}

#[tokio::test]
async fn flow_detail_returns_hot_and_cold_sessions_with_client_meta_and_404_when_missing() {
    if run_in_isolated_hot_evict_process(
        "flow_detail_returns_hot_and_cold_sessions_with_client_meta_and_404_when_missing",
    ) {
        return;
    }
    let fixture = build_mixed_cold_hot_flows();
    let encode_id = |id: &str| {
        percent_encoding::utf8_percent_encode(id, percent_encoding::NON_ALPHANUMERIC).to_string()
    };

    // 1. Hot session lookup with SQLite client metadata
    let hot_body = ok(
        &fixture.state,
        &format!("/internal/flows/{}", encode_id(&fixture.hot_only_id)),
    )
    .await;
    assert_eq!(hot_body["schema_version"], 1);
    assert!(hot_body["pagination"].is_null());
    assert_eq!(hot_body["data"]["id"], fixture.hot_only_id);
    assert_eq!(hot_body["data"]["application"], "app-hot-top");
    assert_eq!(hot_body["data"]["upload_bytes"], 800);
    assert_eq!(hot_body["data"]["client_id"], 1);
    assert_eq!(hot_body["data"]["client_name"], "fixture-laptop");
    assert_eq!(hot_body["data"]["client_mac"], "02:00:00:00:00:01");

    // 2. Unidentified client session returns null client_id / empty client_name
    let unid_body = ok(
        &fixture.state,
        &format!(
            "/internal/flows/{}",
            encode_id(&fixture.unidentified_hot_id)
        ),
    )
    .await;
    assert_eq!(unid_body["data"]["id"], fixture.unidentified_hot_id);
    assert!(unid_body["data"]["client_id"].is_null());
    assert_eq!(unid_body["data"]["client_name"], "");
    assert!(unid_body["data"]["client_mac"].is_null());

    // 3. Cold-only session lookup via .sidx + single RowGroup + SQLite client metadata
    let started = std::time::Instant::now();
    let cold_body = ok(
        &fixture.state,
        &format!("/internal/flows/{}", encode_id(&fixture.cold_only_id)),
    )
    .await;
    let cold_elapsed = started.elapsed();
    eprintln!("P2B-7c cold /internal/flows/{{id}} debug latency: {cold_elapsed:?}");
    assert_eq!(cold_body["data"]["id"], fixture.cold_only_id);
    assert_eq!(cold_body["data"]["application"], "app-cold-1");
    assert_eq!(cold_body["data"]["domain"], "cold.example");
    assert_eq!(cold_body["data"]["upload_bytes"], 100);
    assert_eq!(cold_body["data"]["client_id"], 1);
    assert_eq!(cold_body["data"]["client_name"], "fixture-laptop");
    assert_eq!(cold_body["data"]["client_mac"], "02:00:00:00:00:01");

    // 4. Overlapping session resolves hot-first
    let overlap_body = ok(
        &fixture.state,
        &format!("/internal/flows/{}", encode_id(&fixture.overlap_id)),
    )
    .await;
    assert_eq!(overlap_body["data"]["application"], "app-overlap-hot");
    assert_eq!(overlap_body["data"]["domain"], "hot-updated.example");

    // 5. Missing, malformed, and non-canonical IDs return 404 not_found
    let non_canonical = fixture
        .cold_only_id
        .replace("[a, 0, 0, 2]", "[0a, 0, 0, 2]");
    for missing_id in [
        "not-a-session-id",
        "   ",
        "fixture-gateway:4:6:[a, 0, 0, 2]:59999:[c6, 33, 64, 99]:443:1:864000000",
        &non_canonical,
    ] {
        let (status, body) = get(
            &fixture.state,
            &format!("/internal/flows/{}", encode_id(missing_id)),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{missing_id}: {body}");
        assert_eq!(body["schema_version"], 1);
        assert_eq!(body["error"]["code"], "not_found");
    }

    // 6. Retention shrink immediately hides expired cold session from point lookup
    {
        let mut queries = fixture
            .state
            .traffic_queries
            .as_ref()
            .unwrap()
            .lock()
            .unwrap();
        queries
            .backend
            .maintain_retention(
                fixture.base + 5 * DAY,
                TrafficRetention {
                    minute_days: 7,
                    hour_days: 7,
                    day_days: 7,
                },
                1,
            )
            .unwrap();
    }
    let (expired_status, expired_body) = get(
        &fixture.state,
        &format!("/internal/flows/{}", encode_id(&fixture.cold_only_id)),
    )
    .await;
    assert_eq!(expired_status, StatusCode::NOT_FOUND, "{expired_body}");
    assert_eq!(expired_body["error"]["code"], "not_found");
}

#[tokio::test]
async fn apply_flow_sessions_retention_tracks_1_7_30_1_7_across_simulated_days_without_backfill() {
    let dir = tempfile::tempdir().unwrap();
    let t0 = 100 * DAY;
    let mut sqlite = SqliteStorage::open_control_plane_in_memory().unwrap();
    sqlite
        .save_gateway("fixture-gateway", "fixture-router", "test", &[7; 32], t0)
        .unwrap();
    let state =
        CollectorState::with_storage("test", sqlite, crate::ClassifierHandle::test_default())
            .unwrap()
            .with_traffic_store(dir.path())
            .unwrap();
    state.lock().geo_provider = Arc::new(FixtureGeo);
    *state.query_geo.write().unwrap() = Arc::new(FixtureGeo);

    let encode_id = |id: &str| {
        percent_encoding::utf8_percent_encode(id, percent_encoding::NON_ALPHANUMERIC).to_string()
    };
    let partition_files = || -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir.path().join("sessions-archive"))
            .unwrap()
            .filter_map(|entry| {
                let name = entry.ok()?.file_name().into_string().ok()?;
                (name.starts_with("spart-") || name.starts_with("sidx-")).then_some(name)
            })
            .collect();
        names.sort();
        names
    };
    let policy_with_days = |flow_sessions_days: u32| netqmon_storage::RetentionPolicy {
        flow_sessions_days,
        dns_days: 7,
        minute_days: 30,
        hour_days: 365,
        day_days: 0,
    };

    // Day 0: start at default 1d, ingest S0, then expand 1 -> 7.
    let s0_at = t0 - 2 * HOUR;
    let mut s0 = flow(1, s0_at, 111);
    s0.last_seen_unix_ms = s0_at;
    {
        let mut inner = state.lock();
        let disposed = inner
            .persist_classified_batch(
                &batch(1, t0, vec![s0]),
                &[FlowAttribution {
                    application_id: "app-day0".into(),
                    ..Default::default()
                }],
                &[],
                t0,
            )
            .unwrap();
        assert_eq!(disposed, PersistDisposition::Accepted);
    }
    {
        let mut queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
        queries
            .apply_flow_sessions_retention(t0, &policy_with_days(7))
            .unwrap();
    }
    let list_day0 = ok(&state, "/internal/flows?limit=10").await;
    assert_eq!(list_day0["data"].as_array().unwrap().len(), 1);
    let s0_id = list_day0["data"][0]["id"].as_str().unwrap().to_owned();
    assert_eq!(partition_files().len(), 2); // 1 spart + 1 sidx

    // Day 3: expand 7 -> 30; S0 (> 1d, <= 7d) remains cold and visible.
    let t3 = t0 + 3 * DAY;
    {
        let mut queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
        queries
            .apply_flow_sessions_retention(t3, &policy_with_days(30))
            .unwrap();
    }
    let list_day3 = ok(&state, "/internal/flows?limit=10").await;
    assert_eq!(list_day3["data"].as_array().unwrap().len(), 1);
    assert_eq!(list_day3["data"][0]["id"], s0_id);

    // Day 10: S0 (> 10d old, <= 30d) is still visible; ingest S1 at t10 - 2h.
    let t10 = t0 + 10 * DAY;
    let s1_at = t10 - 2 * HOUR;
    let mut s1 = flow(2, s1_at, 222);
    s1.last_seen_unix_ms = s1_at;
    {
        let mut inner = state.lock();
        let disposed = inner
            .persist_classified_batch(
                &batch(2, t10, vec![s1]),
                &[FlowAttribution {
                    application_id: "app-day10".into(),
                    ..Default::default()
                }],
                &[],
                t10,
            )
            .unwrap();
        assert_eq!(disposed, PersistDisposition::Accepted);
    }
    {
        let mut queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
        queries
            .apply_flow_sessions_retention(t10, &policy_with_days(30))
            .unwrap();
    }
    let list_day10 = ok(&state, "/internal/flows?limit=10").await;
    assert_eq!(list_day10["data"].as_array().unwrap().len(), 2);
    let s1_id = list_day10["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["application"] == "app-day10")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(partition_files().len(), 4); // 2 sparts + 2 sidxs

    // Shrink 30 -> 1 at Day 10: S0 cold partition deleted and immediately invisible; S1 kept.
    {
        let mut queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
        queries
            .apply_flow_sessions_retention(t10, &policy_with_days(1))
            .unwrap();
    }
    assert_eq!(partition_files().len(), 2);
    let after_shrink = ok(&state, "/internal/flows?limit=10").await;
    assert_eq!(after_shrink["data"].as_array().unwrap().len(), 1);
    assert_eq!(after_shrink["data"][0]["id"], s1_id);
    let (s0_status, _) = get(&state, &format!("/internal/flows/{}", encode_id(&s0_id))).await;
    assert_eq!(s0_status, StatusCode::NOT_FOUND);

    // Expand 1 -> 7 at Day 10: S0 does NOT backfill.
    {
        let mut queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
        queries
            .apply_flow_sessions_retention(t10, &policy_with_days(7))
            .unwrap();
    }
    let after_expand = ok(&state, "/internal/flows?limit=10").await;
    assert_eq!(after_expand["data"].as_array().unwrap().len(), 1);
    assert_eq!(after_expand["data"][0]["id"], s1_id);
    let (s0_status_after, _) = get(&state, &format!("/internal/flows/{}", encode_id(&s0_id))).await;
    assert_eq!(s0_status_after, StatusCode::NOT_FOUND);

    // Day 12: S1 (now > 2d old, <= 7d) continues accumulating and remains visible.
    let t12 = t0 + 12 * DAY;
    {
        let mut queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
        queries
            .apply_flow_sessions_retention(t12, &policy_with_days(7))
            .unwrap();
    }
    let list_day12 = ok(&state, "/internal/flows?limit=10").await;
    assert_eq!(list_day12["data"].as_array().unwrap().len(), 1);
    assert_eq!(list_day12["data"][0]["id"], s1_id);
    let s1_detail = ok(&state, &format!("/internal/flows/{}", encode_id(&s1_id))).await;
    assert_eq!(s1_detail["data"]["id"], s1_id);
}

#[tokio::test]
async fn thirty_day_cold_endpoints_return_200_without_cold_session_scan() {
    if run_in_isolated_hot_evict_process(
        "thirty_day_cold_endpoints_return_200_without_cold_session_scan",
    ) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let now = now_ms();
    let t_day0 = (now - 29 * DAY) / MINUTE * MINUTE;
    let t_day15 = (now - 15 * DAY) / MINUTE * MINUTE;
    let t_day29 = (now - 3 * HOUR) / MINUTE * MINUTE;

    let mut sqlite = SqliteStorage::open_control_plane_in_memory().unwrap();
    sqlite
        .save_gateway(
            "fixture-gateway",
            "fixture-router",
            "test",
            &[7; 32],
            t_day0,
        )
        .unwrap();
    let state =
        CollectorState::with_storage("test", sqlite, crate::ClassifierHandle::test_default())
            .unwrap()
            .with_traffic_store(dir.path())
            .unwrap();
    state.lock().geo_provider = Arc::new(FixtureGeo);
    *state.query_geo.write().unwrap() = Arc::new(FixtureGeo);

    let attr = FlowAttribution {
        application_id: "cold-30d-app".into(),
        organization_id: "cold-30d-org".into(),
        protocol_id: "tls".into(),
        category_id: "web".into(),
        domain: Some("cold30d.example".into()),
        ..Default::default()
    };

    let batches = [
        (1_u64, t_day0, 1_u8..=20_u8),
        (2_u64, t_day15, 21_u8..=30_u8),
        (3_u64, t_day29, 31_u8..=40_u8),
    ];
    for (seq, ts, range) in batches {
        let flows: Vec<_> = range.map(|idx| flow(idx, ts, 100)).collect();
        let attrs = vec![attr.clone(); flows.len()];
        let mut inner = state.lock();
        let disposed = inner
            .persist_classified_batch(&batch(seq, ts, flows), &attrs, &[], ts)
            .unwrap();
        assert_eq!(disposed, PersistDisposition::Accepted);
    }

    {
        let mut queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
        queries
            .backend
            .maintain_retention(
                now,
                TrafficRetention {
                    minute_days: 30,
                    hour_days: 365,
                    day_days: 0,
                },
                30,
            )
            .unwrap();
        let summary = queries.backend.session_counts_summary().unwrap();
        assert_eq!(summary.cold_total_rows, 40);
        assert_eq!(summary.hot_len, 0);
        // Set a strict session scan budget (10 < 40) to prove these endpoints
        // do not trigger a full cold session scan.
        queries.engine = QueryEngine::new(QueryLimits {
            hot_scan_rows: 10,
            ..QueryLimits::default()
        })
        .unwrap();
    }

    // Confirm a full session scan endpoint indeed hits 422 under this budget.
    let (flows_status, flows_body) = get(&state, "/internal/flows?sort=upload&limit=1").await;
    assert_eq!(
        flows_status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{flows_body}"
    );
    assert_eq!(flows_body["error"]["code"], "query_budget_exceeded");

    // 1. diagnostics
    let diag = ok(&state, "/internal/settings/diagnostics").await;
    assert_eq!(diag["data"]["session_records"], 40);
    assert_eq!(diag["data"]["active_flows"], 0);
    assert_eq!(diag["data"]["recognition"]["traffic"]["total_flows"], 10);

    // 2. flow_groups (organizations & protocols)
    let orgs = ok(&state, "/internal/organizations?limit=10").await;
    let org_row = orgs["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == "cold-30d-org")
        .unwrap();
    assert_eq!(org_row["flows"], 40);
    assert_eq!(org_row["clients"], 1);
    assert!(org_row["last_seen"].as_i64().is_some());

    let protos = ok(&state, "/internal/protocols?limit=10").await;
    let proto_row = protos["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == "tls")
        .unwrap();
    assert_eq!(proto_row["flows"], 40);
    assert!(proto_row["last_seen"].as_i64().is_some());

    // 3. applications
    let apps = ok(&state, "/internal/applications?limit=10").await;
    let app_row = apps["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["application_id"] == "cold-30d-app")
        .unwrap();
    assert_eq!(app_row["flow_count"], 40);
    assert_eq!(app_row["client_count"], 1);
    assert_eq!(app_row["organization_id"], "cold-30d-org");

    // 4. destinations
    let dests = ok(&state, "/internal/destinations?limit=50").await;
    assert_eq!(dests["pagination"]["total"], 40);
    let dest_row = &dests["data"][0];
    assert_eq!(dest_row["domain"], "cold30d.example");
    assert_eq!(dest_row["application"], "cold-30d-app");
    assert_eq!(dest_row["client_count"], 1);

    // 5. application_detail & application_related (destinations)
    let app_detail = ok(&state, "/internal/applications/cold-30d-app").await;
    assert_eq!(app_detail["data"]["application_id"], "cold-30d-app");
    assert_eq!(app_detail["data"]["flow_count"], 40);
    assert_eq!(app_detail["data"]["organization_id"], "cold-30d-org");
    assert_eq!(app_detail["data"]["client_count"], 1);
    assert_eq!(app_detail["data"]["domain_count"], 1);
    assert_eq!(app_detail["data"]["destination_count"], 40);

    let app_dests = ok(
        &state,
        &format!(
            "/internal/applications/cold-30d-app/destinations?from={t_day0}&to={}&limit=10",
            now + MINUTE
        ),
    )
    .await;
    assert_eq!(app_dests["data"].as_array().unwrap().len(), 10);
}

#[tokio::test]
async fn diagnostics_deduplicates_multi_delta_hot_cold_overlap_and_cow_shadowed_sessions() {
    let dir = tempfile::tempdir().unwrap();
    let now = now_ms();
    let t_old = (now - 3 * HOUR) / MINUTE * MINUTE;
    let t_recent = (now - 5 * MINUTE) / MINUTE * MINUTE;

    let mut sqlite = SqliteStorage::open_control_plane_in_memory().unwrap();
    sqlite
        .save_gateway("fixture-gateway", "fixture-router", "test", &[7; 32], t_old)
        .unwrap();
    let state =
        CollectorState::with_storage("test", sqlite, crate::ClassifierHandle::test_default())
            .unwrap()
            .with_traffic_store(dir.path())
            .unwrap();
    state.lock().geo_provider = Arc::new(FixtureGeo);
    *state.query_geo.write().unwrap() = Arc::new(FixtureGeo);

    // Force COW delta parts on any cold update (`cow_threshold = 0`) to test COW shadowing.
    {
        let mut queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
        queries.backend.set_test_session_cow_threshold(0);
    }

    let app_attr = FlowAttribution {
        application_id: "diag-app".into(),
        organization_id: "diag-org".into(),
        category_id: "streaming".into(),
        protocol_id: "tls".into(),
        domain: Some("diag.example".into()),
        application_confidence: 0.9,
        confidence: 0.9,
        reason: "domain_exact".into(),
        evidence_json: "[{\"type\":\"domain_application\"}]".into(),
        ..Default::default()
    };
    let unknown_attr = FlowAttribution::default();

    // 1) Two ended sessions at `t_old` (3h ago), then archive to cold (`hot_len = 0`, `cold_total_rows = 2`).
    let s1_part1 = flow(1, t_old, 100);
    let s2_cold = flow(2, t_old, 200);
    {
        let mut inner = state.lock();
        assert_eq!(
            inner
                .persist_classified_batch(
                    &batch(1, t_old, vec![s1_part1.clone(), s2_cold]),
                    &[app_attr.clone(), unknown_attr.clone()],
                    &[],
                    t_old,
                )
                .unwrap(),
            PersistDisposition::Accepted
        );
    }
    let retention_30d = netqmon_storage::RetentionPolicy {
        flow_sessions_days: 30,
        dns_days: 7,
        minute_days: 30,
        hour_days: 365,
        day_days: 0,
    };
    {
        let mut queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
        queries
            .apply_flow_sessions_retention(t_old + 2 * MINUTE, &retention_30d)
            .unwrap();
        let summary = queries.backend.session_counts_summary().unwrap();
        assert_eq!(summary.hot_len, 0);
        assert_eq!(summary.cold_total_rows, 2);
    }

    // 2) Send 4 more deltas for `s1` at `t_recent`: recalls `s1` from cold -> hot (hot/cold overlap!)
    //    plus a brand new hot session `s3` with 3 deltas -> total unique sessions = 3 (not 9 deltas, not 4 physical rows!).
    for seq in 2..=5_u64 {
        let ts = t_recent + seq * 1_000;
        let mut s1_delta = FlowDelta {
            lifecycle: FlowLifecycle::Active as i32,
            first_seen_unix_ms: t_old,
            last_seen_unix_ms: ts,
            ..s1_part1.clone()
        };
        s1_delta.upload_bytes = 50;
        let mut flows_batch = vec![s1_delta];
        let mut attrs_batch = vec![app_attr.clone()];
        if seq <= 4 {
            let mut s3_delta = flow(3, t_recent, 40);
            s3_delta.last_seen_unix_ms = ts;
            s3_delta.lifecycle = FlowLifecycle::Active as i32;
            flows_batch.push(s3_delta);
            attrs_batch.push(unknown_attr.clone());
        }
        let mut inner = state.lock();
        assert_eq!(
            inner
                .persist_classified_batch(&batch(seq, ts, flows_batch), &attrs_batch, &[], ts)
                .unwrap(),
            PersistDisposition::Accepted
        );
    }
    // End `s1` and `s3` so next maintenance writes a COW delta part while `s2_cold` stays in the base part.
    let mut s1_end = FlowDelta {
        lifecycle: FlowLifecycle::Ended as i32,
        first_seen_unix_ms: t_old,
        last_seen_unix_ms: t_recent + 6_000,
        ..s1_part1
    };
    s1_end.upload_bytes = 10;
    let mut s3_end = flow(3, t_recent, 10);
    s3_end.last_seen_unix_ms = t_recent + 6_000;
    s3_end.lifecycle = FlowLifecycle::Ended as i32;
    {
        let mut inner = state.lock();
        assert_eq!(
            inner
                .persist_classified_batch(
                    &batch(6, t_recent + 6_000, vec![s1_end, s3_end]),
                    &[app_attr.clone(), unknown_attr.clone()],
                    &[],
                    t_recent + 6_000,
                )
                .unwrap(),
            PersistDisposition::Accepted
        );
    }

    // Before archiving the updated `s1`, `s1` is hot AND still in cold (hot/cold overlap).
    let diag_overlap = ok(&state, "/internal/settings/diagnostics").await;
    assert_eq!(diag_overlap["data"]["session_records"], 3);
    assert_eq!(diag_overlap["data"]["active_flows"], 0);
    let recog = &diag_overlap["data"]["recognition"]["traffic"];
    assert_eq!(recog["denominator"], "stored_flow_sessions");
    assert_eq!(recog["total_flows"], 3);
    // 1 app (s1) + 2 unknown (s2, s3) -> unknown_ratio = 2/3, app_rate = 1/3, domain_hit_rate = 1/3.
    assert!((diag_overlap["data"]["unknown_ratio"].as_f64().unwrap() - 2.0 / 3.0).abs() < 1e-9);
    assert!((recog["application_identified_rate"].as_f64().unwrap() - 1.0 / 3.0).abs() < 1e-9);
    assert!((recog["domain_application_hit_rate"].as_f64().unwrap() - 1.0 / 3.0).abs() < 1e-9);
    assert!((recog["unknown_rate"].as_f64().unwrap() - 2.0 / 3.0).abs() < 1e-9);

    // 3) Archive `s1` into a COW delta part (so physical `cold_total_rows` > unique sessions due to COW shadowing!).
    {
        let mut queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
        queries
            .apply_flow_sessions_retention(t_recent + 2 * MINUTE, &retention_30d)
            .unwrap();
        let summary = queries.backend.session_counts_summary().unwrap();
        assert!(
            summary.cold_total_rows >= 3,
            "COW base+delta should inflate physical rows: {summary:?}"
        );
    }
    let diag_cow = ok(&state, "/internal/settings/diagnostics").await;
    assert_eq!(diag_cow["data"]["session_records"], 3);
    assert_eq!(diag_cow["data"]["recognition"]["traffic"]["total_flows"], 3);
    assert!((diag_cow["data"]["unknown_ratio"].as_f64().unwrap() - 2.0 / 3.0).abs() < 1e-9);

    // 4) Partially expired cold partition: place two sessions in the same hour bucket
    //    straddling the 1d retention watermark, shrink retention to 1d, and verify both
    //    `session_records` and 24h `recognition` exclude the expired row while keeping the retained one.
    let t_hour = (now - 23 * HOUR) / HOUR * HOUR;
    let t_part_start = t_hour + 5 * MINUTE;
    let t_cross = t_hour + 10 * MINUTE;
    let s4_expiring = flow(4, t_part_start, 300);
    let s5_retained = flow(5, t_cross, 400);
    {
        let mut inner = state.lock();
        assert_eq!(
            inner
                .persist_classified_batch(
                    &batch(7, t_cross, vec![s4_expiring, s5_retained]),
                    &[unknown_attr.clone(), unknown_attr],
                    &[],
                    t_cross,
                )
                .unwrap(),
            PersistDisposition::Accepted
        );
    }
    let retention_1d = netqmon_storage::RetentionPolicy {
        flow_sessions_days: 1,
        dns_days: 7,
        minute_days: 30,
        hour_days: 365,
        day_days: 0,
    };
    {
        let mut queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
        // First archive both into one mixed cold partition under 30d retention, then shrink to 1d at `t_cross + 1d`
        // so `cutoff = t_cross`: `s4_expiring` (< t_cross) expires while `s5_retained` (>= t_cross) stays visible.
        queries
            .apply_flow_sessions_retention(t_recent + 3 * MINUTE, &retention_30d)
            .unwrap();
        queries
            .apply_flow_sessions_retention(t_cross + DAY, &retention_1d)
            .unwrap();
    }
    let diag_retained = ok(&state, "/internal/settings/diagnostics").await;
    assert_eq!(diag_retained["data"]["session_records"], 4);
    assert_eq!(
        diag_retained["data"]["recognition"]["traffic"]["total_flows"],
        4
    );

    // 5) Reopen traffic store from disk and verify counts & 24h recognition persist.
    drop(state);
    let reopened = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(
        reopened
            .unique_session_count(netqmon_storage::query::TimeWindow {
                from_ms: 0,
                to_ms: i64::MAX,
            })
            .unwrap(),
        4
    );
    let groups = reopened
        .recognition_session_groups(netqmon_storage::query::TimeWindow {
            // Shrinking to one day moved the retention watermark to `t_cross`;
            // a window that starts earlier reports truncated coverage.
            from_ms: i64::try_from(t_cross).unwrap(),
            to_ms: (now + 1) as i64,
        })
        .unwrap();
    assert_eq!(groups.iter().map(|g| g.count).sum::<u64>(), 4);
}

#[tokio::test]
async fn application_detail_restores_confidence_and_classifier_reason() {
    let dir = tempfile::tempdir().unwrap();
    let now = now_ms();
    let t_older = (now - 2 * DAY) / MINUTE * MINUTE;
    let t_newer = (now - 3 * HOUR) / MINUTE * MINUTE;

    let mut sqlite = SqliteStorage::open_control_plane_in_memory().unwrap();
    sqlite
        .save_gateway(
            "fixture-gateway",
            "fixture-router",
            "test",
            &[7; 32],
            t_older,
        )
        .unwrap();
    let state =
        CollectorState::with_storage("test", sqlite, crate::ClassifierHandle::test_default())
            .unwrap()
            .with_traffic_store(dir.path())
            .unwrap();
    state.lock().geo_provider = Arc::new(FixtureGeo);
    *state.query_geo.write().unwrap() = Arc::new(FixtureGeo);

    let older_attr = FlowAttribution {
        application_id: "detail-app".into(),
        organization_id: "detail-org".into(),
        category_id: "streaming".into(),
        protocol_id: "tls".into(),
        domain: Some("old.example".into()),
        application_confidence: 0.72,
        confidence: 0.72,
        reason: "ndpi heuristic".into(),
        ..Default::default()
    };
    let newer_attr = FlowAttribution {
        application_id: "detail-app".into(),
        organization_id: "detail-org".into(),
        category_id: "streaming".into(),
        protocol_id: "quic".into(),
        domain: Some("new.example".into()),
        application_confidence: 0.96,
        confidence: 0.96,
        reason: "domain_exact match: new.example".into(),
        ..Default::default()
    };
    let proto_attr = FlowAttribution {
        protocol_id: "quic".into(),
        protocol_confidence: 0.65,
        confidence: 0.65,
        reason: "ndpi protocol quic".into(),
        ..Default::default()
    };

    {
        let mut inner = state.lock();
        assert_eq!(
            inner
                .persist_classified_batch(
                    &batch(1, t_older, vec![flow(1, t_older, 100)]),
                    &[older_attr],
                    &[],
                    t_older,
                )
                .unwrap(),
            PersistDisposition::Accepted
        );
        assert_eq!(
            inner
                .persist_classified_batch(
                    &batch(
                        2,
                        t_newer,
                        vec![flow(2, t_newer, 200), flow(3, t_newer, 50)]
                    ),
                    &[newer_attr, proto_attr],
                    &[],
                    t_newer,
                )
                .unwrap(),
            PersistDisposition::Accepted
        );
    }

    // Archive to cold and apply a strict scan budget to prove summary restoration works without full scan.
    {
        let mut queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
        queries
            .backend
            .maintain_retention(
                now,
                TrafficRetention {
                    minute_days: 30,
                    hour_days: 365,
                    day_days: 0,
                },
                30,
            )
            .unwrap();
        queries.engine = QueryEngine::new(QueryLimits {
            hot_scan_rows: 10,
            ..QueryLimits::default()
        })
        .unwrap();
    }

    let detail = ok(&state, "/internal/applications/detail-app").await;
    let d = &detail["data"];
    assert_eq!(d["application_id"], "detail-app");
    assert_eq!(d["category_id"], "streaming");
    assert_eq!(d["organization_id"], "detail-org");
    assert_eq!(d["flow_count"], 2);
    assert!((d["confidence"].as_f64().unwrap() - 0.96).abs() < 1e-9);
    assert_eq!(d["classifier_reason"], "domain_exact match: new.example");
    // Verify legacy response field set is preserved.
    for key in [
        "application_id",
        "category_id",
        "upload_bytes",
        "download_bytes",
        "packets",
        "flow_count",
        "last_seen",
        "name",
        "client_count",
        "domain_count",
        "destination_count",
        "confidence",
        "classifier_reason",
        "organization_id",
        "organization_name",
        "observed_protocols",
        "icon",
    ] {
        assert!(d.get(key).is_some(), "missing field {key}: {d}");
    }

    let proto_detail = ok(&state, "/internal/applications/protocol:quic").await;
    assert!((proto_detail["data"]["confidence"].as_f64().unwrap() - 0.65).abs() < 1e-9);
    assert_eq!(
        proto_detail["data"]["classifier_reason"],
        "ndpi protocol quic"
    );

    // Historical sub-window excluding the latest session falls back to filtered cold lookup of the in-window session.
    let hist_detail = ok(
        &state,
        &format!(
            "/internal/applications/detail-app?from={}&to={}",
            t_older,
            t_older + MINUTE
        ),
    )
    .await;
    assert!((hist_detail["data"]["confidence"].as_f64().unwrap() - 0.72).abs() < 1e-9);
    assert_eq!(hist_detail["data"]["classifier_reason"], "ndpi heuristic");

    // Reopen traffic store from disk and verify classification summary survives checkpoint restore.
    drop(state);
    let reopened = TrafficEngine::open(dir.path()).unwrap();
    let app_summary = reopened
        .application_classification("detail-app", Some("streaming"))
        .unwrap()
        .unwrap();
    assert!((app_summary.confidence - 0.96).abs() < 1e-9);
    assert_eq!(app_summary.reason, "domain_exact match: new.example");
}

#[tokio::test]
async fn application_detail_uses_neutral_classification_for_traffic_without_in_window_session() {
    let at = (now_ms() - HOUR) / MINUTE * MINUTE;
    let later = at + 2 * MINUTE;
    let mut tail = flow(1, later, 200);
    tail.first_seen_unix_ms = at;
    let attr = FlowAttribution {
        application_id: "extended-app".into(),
        category_id: "streaming".into(),
        application_confidence: 0.95,
        confidence: 0.95,
        reason: "classification from the later session".into(),
        ..Default::default()
    };
    let (_dir, state) = hg7_fixture(
        "fixture-gateway",
        at,
        &[
            (batch(1, at, vec![flow(1, at, 100)]), vec![attr.clone()], at),
            (batch(2, later, vec![tail]), vec![attr], later),
        ],
    );
    let detail = ok(&state, "/internal/applications/extended-app").await;
    assert_eq!(detail["data"]["confidence"], 0.95);

    let detail = ok(
        &state,
        &format!(
            "/internal/applications/extended-app?from={at}&to={}",
            at + MINUTE,
        ),
    )
    .await;
    assert_eq!(detail["data"]["upload_bytes"], 100);
    assert_eq!(detail["data"]["confidence"], 0.0);
    assert_eq!(detail["data"]["classifier_reason"], "no matching rule");
}

#[tokio::test]
async fn rare_30d_application_flows_uses_dict_ref_pruning_and_column_projection() {
    let dir = tempfile::tempdir().unwrap();
    let now = now_ms();
    let t_day0 = (now - 29 * DAY) / MINUTE * MINUTE;
    let t_day15 = (now - 15 * DAY) / MINUTE * MINUTE;
    let t_day29 = (now - 3 * HOUR) / MINUTE * MINUTE;

    let mut sqlite = SqliteStorage::open_control_plane_in_memory().unwrap();
    sqlite
        .save_gateway(
            "fixture-gateway",
            "fixture-router",
            "test",
            &[7; 32],
            t_day0,
        )
        .unwrap();
    let state =
        CollectorState::with_storage("test", sqlite, crate::ClassifierHandle::test_default())
            .unwrap()
            .with_traffic_store(dir.path())
            .unwrap();
    state.lock().geo_provider = Arc::new(FixtureGeo);
    *state.query_geo.write().unwrap() = Arc::new(FixtureGeo);

    let common_attr = FlowAttribution {
        application_id: "common-30d-app".into(),
        organization_id: "common-org".into(),
        protocol_id: "tls".into(),
        category_id: "web".into(),
        ..Default::default()
    };
    let rare_attr = FlowAttribution {
        application_id: "rare-30d-app".into(),
        organization_id: "rare-org".into(),
        protocol_id: "tls".into(),
        category_id: "tools".into(),
        domain: Some("rare.example".into()),
        application_confidence: 0.91,
        confidence: 0.91,
        reason: "domain_exact".into(),
        ..Default::default()
    };
    let crowded_rare_attr = FlowAttribution {
        application_id: "crowded-rare-app".into(),
        organization_id: "rare-org".into(),
        protocol_id: "tls".into(),
        category_id: "tools".into(),
        ..Default::default()
    };

    // Day 0: 30 common sessions; Day 15: 2 rare sessions; Day 29: 20 common + 1 crowded-rare session.
    let day0_flows: Vec<_> = (1_u8..=30_u8).map(|i| flow(i, t_day0, 100)).collect();
    let day0_attrs = vec![common_attr.clone(); day0_flows.len()];

    let day15_flows = vec![flow(40, t_day15, 777), flow(41, t_day15 + 1_000, 888)];
    let day15_attrs = vec![rare_attr.clone(), rare_attr.clone()];

    let mut day29_flows: Vec<_> = (60_u8..=79_u8).map(|i| flow(i, t_day29, 150)).collect();
    let mut day29_attrs = vec![common_attr; day29_flows.len()];
    day29_flows.push(flow(80, t_day29 + 1_000, 999));
    day29_attrs.push(crowded_rare_attr);

    for (seq, ts, flows, attrs) in [
        (1_u64, t_day0, day0_flows, day0_attrs),
        (2_u64, t_day15, day15_flows, day15_attrs),
        (3_u64, t_day29, day29_flows, day29_attrs),
    ] {
        let mut inner = state.lock();
        assert_eq!(
            inner
                .persist_classified_batch(&batch(seq, ts, flows), &attrs, &[], ts)
                .unwrap(),
            PersistDisposition::Accepted
        );
    }

    {
        let mut queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
        queries
            .backend
            .maintain_retention(
                now,
                TrafficRetention {
                    minute_days: 30,
                    hour_days: 365,
                    day_days: 0,
                },
                30,
            )
            .unwrap();
        let summary = queries.backend.session_counts_summary().unwrap();
        assert_eq!(summary.hot_len, 0);
        assert_eq!(summary.cold_total_rows, 53);

        // Enforce strict row budget (10 << 53): rare-30d-app must succeed (only Day 15 part has 2 rows),
        // while crowded-rare-app in the 21-row Day 29 part must return 422 without scanning Day 0/Day 15.
        queries.engine = QueryEngine::new(QueryLimits {
            hot_scan_rows: 10,
            ..QueryLimits::default()
        })
        .unwrap();

        let rare_id = queries
            .backend
            .dictionary_id(DictionaryKind::Application, "rare-30d-app")
            .unwrap();
        let budget = queries.engine.session_scan_budget();
        let (rows, stats) = queries
            .backend
            .session_page_filtered_with_stats(
                &budget,
                Some((t_day0, now + MINUTE)),
                None,
                true,
                10,
                netqmon_storage::engine::SessionPageFilter {
                    application_id: Some(netqmon_storage::engine::SessionDictMatch::Exact(rare_id)),
                    protocol_id: None,
                    category_id: None,
                },
            )
            .unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(stats.parts_total, 3);
        assert_eq!(stats.parts_skipped, 2);
        assert_eq!(stats.parts_examined, 1);
        assert!(stats.columns_projected_max <= 3, "{stats:?}");
    }

    let rare_uri = format!(
        "/internal/applications/rare-30d-app/flows?category=tools&from={t_day0}&to={}&limit=10",
        now + MINUTE
    );
    let rare_flows = ok(&state, &rare_uri).await;
    let items = rare_flows["data"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["application"], "rare-30d-app");
    assert_eq!(items[0]["upload_bytes"], 888);
    assert_eq!(items[1]["upload_bytes"], 777);

    // Mismatched category returns 200 empty without scanning non-matching partitions.
    let wrong_cat_uri = format!(
        "/internal/applications/rare-30d-app/flows?category=web&from={t_day0}&to={}&limit=10",
        now + MINUTE
    );
    let wrong_cat = ok(&state, &wrong_cat_uri).await;
    assert!(wrong_cat["data"].as_array().unwrap().is_empty());

    // Oversized partition containing crowded-rare-app hits explicit 422 budget exceeded.
    let crowded_uri = format!(
        "/internal/applications/crowded-rare-app/flows?from={t_day0}&to={}&limit=10",
        now + MINUTE
    );
    let (status, body) = get(&state, &crowded_uri).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["error"]["code"], "query_budget_exceeded");
}
