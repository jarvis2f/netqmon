use netqmon_protocol::v1::FlowLifecycle;

use super::*;

fn attribution(application_id: &str, domain: Option<&str>, confidence: f64) -> FlowAttribution {
    FlowAttribution {
        application_id: application_id.to_owned(),
        category_id: if application_id.is_empty() {
            String::new()
        } else {
            "streaming".to_owned()
        },
        protocol_id: if application_id.is_empty() {
            String::new()
        } else {
            "tls".to_owned()
        },
        domain: domain.map(ToOwned::to_owned),
        organization_confidence: confidence,
        application_confidence: confidence,
        protocol_confidence: confidence,
        confidence,
        ..FlowAttribution::default()
    }
}

fn coverage_state() -> (tempfile::TempDir, CollectorState) {
    let mut flows: Vec<FlowDelta> = (1_u8..=6)
        .map(|index| {
            let mut flow = flow(index, DAY, u64::from(7_u8 - index) * 10 + 40);
            flow.lifecycle = FlowLifecycle::Ended as i32;
            flow
        })
        .collect();
    // Distinct remote ports exercise the on-demand top-N derivation.
    flows[2].remote_port = 80;
    flows[3].remote_port = 53;
    flows[4].remote_port = 0;
    flows[5].remote_port = 8080;
    let attributions = vec![
        attribution("app-a", Some("a.example"), 0.9),
        attribution("app-a", Some("b.example"), 0.9),
        attribution("app-b", None, 0.8),
        attribution("", None, 0.1),
        attribution("app-b", Some("c.example"), 0.8),
        attribution("", None, 0.1),
    ];
    fixture(&[(batch(1, DAY, flows), attributions)], false)
}

fn group_bytes(group: &Value) -> u64 {
    group["upload_bytes"].as_u64().unwrap_or(0) + group["download_bytes"].as_u64().unwrap_or(0)
}

fn items_bytes(group: &Value) -> u64 {
    group["items"]
        .as_array()
        .map(|items| items.iter().map(group_bytes).sum())
        .unwrap_or(0)
}

fn assert_group_conserves(group: &Value) {
    assert_eq!(
        items_bytes(group)
            + group_bytes(&group["unattributed"]["unknown"])
            + group_bytes(&group["unattributed"]["other"]),
        group_bytes(&group["total"]),
        "group does not conserve bytes: {group}"
    );
}

#[tokio::test]
async fn v2_associations_conserve_each_basis_and_expose_unknown_and_coverage() {
    let (_dir, state) = coverage_state();
    let window = format!("from={DAY}&to={}", DAY + MINUTE);
    let body = ok(
        &state,
        &format!("/internal/clients/1/associations/v2?{window}&scope=all"),
    )
    .await;
    let data = &body["data"];
    assert_eq!(data["contract"], "client-associations-v2");
    assert_eq!(data["coverage"]["rollup"]["basis"], "rollup_window");
    assert_eq!(data["coverage"]["session"]["basis"], "session_lifetime");
    assert_eq!(data["coverage"]["session"]["requested"]["from"], DAY);
    assert_eq!(data["coverage"]["session"]["requested"]["to"], DAY + MINUTE);
    assert_eq!(data["totals"]["rollup"]["upload_bytes"], 450);
    assert_eq!(data["totals"]["session"]["upload_bytes"], 450);

    for group in ["applications", "domains", "destinations"] {
        assert_eq!(data[group]["basis"], "rollup_window", "{group}");
        assert_group_conserves(&data[group]);
        assert_eq!(group_bytes(&data[group]["total"]), 675, "{group}");
        assert_eq!(
            data["session"][group]["basis"], "session_lifetime",
            "{group}"
        );
        assert_group_conserves(&data["session"][group]);
    }
    assert_group_conserves(&data["ports"]);

    assert_eq!(
        data["applications"]["unattributed"]["unknown"]["upload_bytes"],
        120
    );
    assert_eq!(
        data["session"]["applications"]["unattributed"]["unknown"]["upload_bytes"],
        120
    );
    assert_eq!(
        data["domains"]["unattributed"]["unknown"]["upload_bytes"],
        200
    );
    assert_eq!(
        data["session"]["domains"]["unattributed"]["unknown"]["upload_bytes"],
        200
    );

    let ports = data["ports"]["items"].as_array().unwrap();
    assert_eq!(ports.len(), 4);
    let port = |protocol: u64, value: u64| {
        ports
            .iter()
            .find(|item| item["protocol"] == protocol && item["port"] == value)
            .unwrap_or_else(|| panic!("port {protocol}/{value} missing: {ports:?}"))
    };
    assert_eq!(port(6, 443)["upload_bytes"], 190);
    assert_eq!(port(6, 443)["flow_count"], 2);
    assert_eq!(port(6, 443)["first_seen"], DAY);
    assert_eq!(port(6, 443)["last_seen"], DAY);
    assert_eq!(port(6, 80)["upload_bytes"], 80);
    assert_eq!(port(6, 8080)["upload_bytes"], 50);
    assert_eq!(data["ports"]["unattributed"]["unknown"]["upload_bytes"], 60);

    let destinations = data["destinations"]["items"].as_array().unwrap();
    assert_eq!(destinations.len(), 6);
    let destination = &destinations[0];
    assert_eq!(destination["asn"], 64_496);
    assert_eq!(destination["isp"], "Example Network");
    assert_eq!(destination["country_code"], "US");
}

#[tokio::test]
async fn mixed_transport_ports_and_destination_labels_are_deterministic() {
    let mut tcp_high_confidence = flow(1, DAY, 100);
    tcp_high_confidence.remote_ip = vec![198, 51, 100, 1];
    tcp_high_confidence.remote_port = 443;
    tcp_high_confidence.protocol = 6;
    let mut tcp_low_confidence = flow(2, DAY, 1_000);
    tcp_low_confidence.remote_ip = vec![198, 51, 100, 1];
    tcp_low_confidence.remote_port = 443;
    tcp_low_confidence.protocol = 6;
    let mut udp = flow(3, DAY, 200);
    udp.remote_ip = vec![198, 51, 100, 1];
    udp.remote_port = 443;
    udp.protocol = 17;
    let (_dir, state) = fixture(
        &[(
            batch(1, DAY, vec![tcp_high_confidence, tcp_low_confidence, udp]),
            vec![
                attribution("high-confidence", Some("z.example"), 0.9),
                attribution("low-confidence", Some("a.example"), 0.2),
                attribution("high-confidence", Some("z.example"), 0.9),
            ],
        )],
        false,
    );
    let window = format!("from={DAY}&to={}", DAY + MINUTE);
    let body = ok(
        &state,
        &format!("/internal/clients/1/associations/v2?{window}&scope=all"),
    )
    .await;
    let data = &body["data"];
    let ports = data["ports"]["items"].as_array().unwrap();
    assert_eq!(ports.len(), 2);
    let tcp = &ports
        .iter()
        .find(|item| item["protocol"] == 6 && item["port"] == 443)
        .unwrap();
    let udp = &ports
        .iter()
        .find(|item| item["protocol"] == 17 && item["port"] == 443)
        .unwrap();
    assert_eq!(tcp["upload_bytes"], 1_100);
    assert_eq!(udp["upload_bytes"], 200);

    for group in [&data["destinations"], &data["session"]["destinations"]] {
        let items = group["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["application"], "high-confidence");
        assert_eq!(items[0]["domain"], "a.example");
    }
}

#[tokio::test]
async fn long_lived_session_lifetime_bytes_are_not_rollup_window_bytes() {
    let mut before = flow(1, DAY, 1_000);
    before.lifecycle = FlowLifecycle::Active as i32;
    before.download_bytes = 500;
    let mut inside = flow(1, DAY + MINUTE + 100, 10);
    inside.first_seen_unix_ms = DAY;
    inside.last_seen_unix_ms = DAY + MINUTE + 100;
    inside.lifecycle = FlowLifecycle::Ended as i32;
    inside.download_bytes = 5;
    let attribution = attribution("long-app", Some("long.example"), 0.9);
    let (_dir, state) = fixture(
        &[
            (batch(1, DAY, vec![before]), vec![attribution.clone()]),
            (
                batch(2, DAY + MINUTE + 100, vec![inside]),
                vec![attribution],
            ),
        ],
        false,
    );
    let from = DAY + MINUTE;
    let to = DAY + 2 * MINUTE;
    let body = ok(
        &state,
        &format!("/internal/clients/1/associations/v2?from={from}&to={to}&scope=all"),
    )
    .await;
    let data = &body["data"];
    assert_eq!(data["totals"]["rollup"]["upload_bytes"], 10);
    assert_eq!(data["totals"]["session"]["upload_bytes"], 1_010);
    assert_eq!(data["applications"]["total"]["upload_bytes"], 10);
    assert_eq!(
        data["session"]["applications"]["total"]["upload_bytes"],
        1_010
    );
    assert_eq!(data["ports"]["total"]["upload_bytes"], 1_010);
    assert_ne!(
        data["totals"]["rollup"]["upload_bytes"],
        data["totals"]["session"]["upload_bytes"]
    );
    assert_eq!(data["coverage"]["rollup"]["basis"], "rollup_window");
    assert_eq!(data["coverage"]["session"]["basis"], "session_lifetime");
}

fn rollup_window_state() -> (tempfile::TempDir, CollectorState) {
    let dir = tempfile::tempdir().unwrap();
    let mut sqlite = SqliteStorage::open_control_plane_in_memory().unwrap();
    sqlite
        .save_gateway("fixture-gateway", "fixture-router", "test", &[7; 32], DAY)
        .unwrap();
    let mut backend = TrafficEngine::open(dir.path()).unwrap();
    let base = 10 * DAY;
    let now = base + 7 * DAY;
    for (sequence, at, upload) in [(1_u64, base + DAY, 1_000), (2, base + 6 * DAY, 100)] {
        let mut flow = flow(u8::try_from(sequence).unwrap(), at, upload);
        flow.lifecycle = FlowLifecycle::Ended as i32;
        let batch = batch(sequence, at, vec![flow]);
        let attributions = vec![attribution("rollup-app", Some("rollup.example"), 0.9)];
        assert_eq!(
            sqlite
                .persist_traffic_batch(&mut backend, &batch, &attributions, &[], at)
                .unwrap(),
            PersistDisposition::Accepted
        );
    }
    backend
        .maintain_retention(
            now,
            TrafficRetention {
                minute_days: 7,
                hour_days: 30,
                day_days: 30,
            },
            1,
        )
        .unwrap();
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

#[tokio::test]
async fn client_flows_v2_states_session_retention_coverage() {
    let (_dir, state) = rollup_window_state();
    let base = 10 * DAY;
    let now = base + 7 * DAY;
    let body = ok(
        &state,
        &format!("/internal/clients/1/flows/v2?from={base}&to={now}&scope=all"),
    )
    .await;
    let data = &body["data"];
    assert_eq!(data["coverage"]["basis"], "session_lifetime");
    assert_eq!(data["coverage"]["retention_clipped"], true);
    assert_eq!(data["items"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn seven_and_thirty_day_rollup_totals_survive_session_retention() {
    let (_dir, state) = rollup_window_state();
    let base = 10 * DAY;
    let now = base + 7 * DAY;
    for days in [7_u64, 30] {
        let from = now.saturating_sub(days * DAY);
        let body = ok(
            &state,
            &format!("/internal/clients/1/associations/v2?from={from}&to={now}&scope=all"),
        )
        .await;
        let data = &body["data"];
        assert_eq!(
            data["totals"]["rollup"]["upload_bytes"], 1_100,
            "{days}d rollup"
        );
        assert_eq!(
            data["totals"]["session"]["upload_bytes"], 100,
            "{days}d session"
        );
        assert_eq!(data["coverage"]["session"]["retention_clipped"], true);
        assert_eq!(data["applications"]["basis"], "rollup_window");
        assert_eq!(data["session"]["applications"]["basis"], "session_lifetime");
    }
}
