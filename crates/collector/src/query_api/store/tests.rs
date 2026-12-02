use axum::body::{Body, to_bytes};
use axum::http::Request;
use netqmon_protocol::v1::{
    DeviceObservation, Direction, FlowDelta, FlowLifecycle, TelemetryBatch,
};
use netqmon_storage::engine::TrafficRetention;
use netqmon_storage::{FlowAttribution, PersistDisposition, SqliteStorage};
use tower::ServiceExt;

use super::*;

#[path = "tests/device_heartbeat_attribution.rs"]
mod device_heartbeat_attribution;
#[path = "tests/query_lock_contention.rs"]
mod query_lock_contention;

const DAY: u64 = 86_400_000;
const HOUR: u64 = 3_600_000;
const MINUTE: u64 = 60_000;

#[derive(Debug)]
struct FixtureGeo;

impl GeoProvider for FixtureGeo {
    fn is_enabled(&self) -> bool {
        true
    }

    fn lookup(&self, _: IpAddr) -> Result<Option<netqmon_geo::GeoRecord>, netqmon_geo::GeoError> {
        Ok(Some(netqmon_geo::GeoRecord {
            country_code: Some("US".into()),
            country_name: Some("United States".into()),
            asn: Some(64_496),
            organization: Some("Example Network".into()),
            ..Default::default()
        }))
    }
}

fn flow(index: u8, at: u64, upload_bytes: u64) -> FlowDelta {
    FlowDelta {
        ip_version: 4,
        protocol: 6,
        client_ip: vec![10, 0, 0, 2],
        client_port: 10_000 + u32::from(index),
        remote_ip: vec![198, 51, 100, index],
        remote_port: 443,
        scope: FlowScope::Internet as i32,
        direction: Direction::Upload as i32,
        lifecycle: FlowLifecycle::Ended as i32,
        first_seen_unix_ms: at,
        last_seen_unix_ms: at,
        client_mac: vec![2, 0, 0, 0, 0, 1],
        upload_bytes,
        download_bytes: upload_bytes / 2,
        packets: 4,
        ..FlowDelta::default()
    }
}

fn batch(sequence: u64, at: u64, flows: Vec<FlowDelta>) -> TelemetryBatch {
    TelemetryBatch {
        gateway_id: "fixture-gateway".into(),
        boot_id: "fixture-boot".into(),
        sequence,
        sent_at: at,
        flows,
        device_observations: vec![DeviceObservation {
            mac: vec![2, 0, 0, 0, 0, 1],
            ip: vec![10, 0, 0, 2],
            hostname: "fixture-laptop".into(),
            last_seen_unix_ms: at,
            dhcp: None,
        }],
        ..TelemetryBatch::default()
    }
}

fn fixture(
    batches: &[(TelemetryBatch, Vec<FlowAttribution>)],
    archive: bool,
) -> (tempfile::TempDir, CollectorState) {
    let dir = tempfile::tempdir().unwrap();
    let mut sqlite = SqliteStorage::open_control_plane_in_memory().unwrap();
    sqlite
        .save_gateway("fixture-gateway", "fixture-router", "test", &[7; 32], DAY)
        .unwrap();
    let mut backend = TrafficEngine::open(dir.path()).unwrap();
    for (batch, attributions) in batches {
        assert_eq!(
            sqlite
                .persist_v2_batch(&mut backend, batch, attributions, &[], DAY)
                .unwrap(),
            PersistDisposition::Accepted
        );
    }
    if archive {
        backend
            .maintain_traffic(
                3 * DAY + HOUR,
                TrafficRetention {
                    minute_days: 1,
                    hour_days: 2,
                    day_days: 0,
                },
            )
            .unwrap();
    }
    drop(backend);
    let state =
        CollectorState::with_storage("test", sqlite, crate::ClassifierHandle::test_default())
            .unwrap()
            .with_v2_traffic(dir.path())
            .unwrap();
    state.lock().geo_provider = Arc::new(FixtureGeo);
    *state.query_geo.write().unwrap() = Arc::new(FixtureGeo);
    assert_no_legacy_tables(&state);
    (dir, state)
}

async fn get(state: &CollectorState, uri: &str) -> (StatusCode, Value) {
    let response = crate::internal_router(state.clone())
        .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 256 * 1024).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}

async fn ok(state: &CollectorState, uri: &str) -> Value {
    let (status, body) = get(state, uri).await;
    assert_eq!(status, StatusCode::OK, "{uri}: {body}");
    body
}

fn strip_precision(mut value: Value) -> Value {
    value.as_object_mut().unwrap().remove("precision");
    value
}

#[tokio::test]
async fn query_api_parity_between_sqlite_and_v2_on_fixtures() {
    let internal = FlowDelta {
        scope: FlowScope::Internal as i32,
        direction: Direction::Download as i32,
        ..flow(3, DAY, 25)
    };
    let batch = batch(1, DAY, vec![flow(1, DAY, 100), flow(2, DAY, 50), internal]);
    let attrs = vec![
        FlowAttribution {
            application_id: "fixture-app".into(),
            organization_id: "fixture-org".into(),
            category_id: "fixture-category".into(),
            protocol_id: "tls".into(),
            domain: Some("fixture.example".into()),
            ..Default::default()
        },
        FlowAttribution::default(),
    ];
    let (_dir, v2) = fixture(&[(batch, attrs)], false);
    let window = format!("from={DAY}&to={}", DAY + MINUTE);
    for endpoint in [
        format!("/internal/traffic?{window}"),
        format!("/internal/clients?{window}"),
        format!("/internal/applications?{window}"),
        "/internal/organizations".to_owned(),
        "/internal/protocols".to_owned(),
        "/internal/domains".to_owned(),
        format!("/internal/destinations?{window}"),
        format!("/internal/geo?{window}"),
    ] {
        assert_eq!(
            frozen_v1_http("tests", 178, &endpoint),
            strip_precision(ok(&v2, &endpoint).await),
            "{endpoint}",
        );
    }
    // Exercise the SQLite session fields that enrich V2 rollups.
    let clients = ok(&v2, &format!("/internal/clients?{window}")).await;
    assert_eq!(clients["data"][0]["last_traffic_seen"], DAY);
    let applications = ok(&v2, &format!("/internal/applications?{window}")).await;
    assert_eq!(applications["data"][0]["client_count"], 1);
    assert_eq!(applications["data"][0]["organization_id"], "fixture-org");
    let organizations = ok(&v2, "/internal/organizations").await;
    let organization = organizations["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == "fixture-org")
        .unwrap();
    assert_eq!(organization["flows"], 1);
    assert_eq!(organization["clients"], 1);
    assert_eq!(organization["last_seen"], DAY);
    let destinations = ok(&v2, &format!("/internal/destinations?{window}")).await;
    assert_eq!(destinations["data"][0]["domain"], "fixture.example");
    assert_eq!(destinations["data"][0]["client_count"], 1);
    assert_eq!(destinations["data"][0]["application"], "fixture-app");
    // Web dashboard uses the summary variant and the grouped chart variants.
    for endpoint in [
        format!("/internal/applications?summary=true&{window}"),
        format!("/internal/traffic?group_by=client&{window}"),
        format!("/internal/traffic?group_by=application&{window}"),
        format!("/internal/traffic?group_by=category&{window}"),
        format!("/internal/traffic?group_by=protocol_l4&{window}"),
        format!("/internal/traffic?group_by=protocol_l7&{window}"),
        format!("/internal/traffic?scope=all&direction=download&{window}"),
    ] {
        assert_eq!(
            frozen_v1_http("tests", 214, &endpoint),
            strip_precision(ok(&v2, &endpoint).await),
            "{endpoint}"
        );
    }
}

#[tokio::test]
async fn precision_metadata_reported_when_tier_degraded() {
    let fixtures = [
        (batch(1, HOUR, vec![flow(1, HOUR, 100)]), vec![]),
        (batch(2, DAY, vec![flow(1, DAY, 200)]), vec![]),
        (batch(3, 2 * DAY, vec![flow(1, 2 * DAY, 400)]), vec![]),
        (
            batch(4, 2 * DAY + HOUR, vec![flow(1, 2 * DAY + HOUR, 800)]),
            vec![],
        ),
    ];
    let (_dir, v2) = fixture(&fixtures, true);
    let day = ok(&v2, &format!("/internal/destinations?from=0&to={DAY}")).await;
    assert_eq!(day["precision"]["tier"], "day");
    assert_eq!(day["precision"]["bucket_ms"], DAY);
    assert_eq!(day["data"][0]["upload_bytes"], 100);
    assert_eq!(day["data"][0]["last_seen"], Value::Null);
    let hour = ok(
        &v2,
        &format!("/internal/destinations?from={DAY}&to={}", DAY + HOUR),
    )
    .await;
    assert_eq!(hour["precision"]["tier"], "hour");
    assert_eq!(hour["precision"]["bucket_ms"], HOUR);
    let all = ok(
        &v2,
        &format!("/internal/traffic?from=0&to={}", 2 * DAY + HOUR + MINUTE),
    )
    .await;
    assert_eq!(all["precision"]["tier"], "mixed");
    assert_eq!(
        all["precision"]["slices"],
        json!([
            {"tier": "day", "bucket_ms": DAY, "from": 0, "to": DAY},
            {"tier": "hour", "bucket_ms": HOUR, "from": DAY, "to": 2 * DAY + HOUR},
            {"tier": "minute", "bucket_ms": MINUTE, "from": 2 * DAY + HOUR, "to": 2 * DAY + HOUR + MINUTE},
        ])
    );
    assert_eq!(all["data"]["bucket_ms"], DAY);
    assert_eq!(
        all["data"]["points"]
            .as_array()
            .unwrap()
            .iter()
            .map(|point| (
                point["timestamp"].as_u64().unwrap(),
                point["upload_bytes"].as_u64().unwrap()
            ))
            .collect::<Vec<_>>(),
        [(0, 100), (DAY, 200), (2 * DAY, 400), (2 * DAY + HOUR, 800)],
    );
    assert_eq!(all["data"]["breakdown"][0]["upload_bytes"], 1500);
    let minute = ok(
        &v2,
        &format!(
            "/internal/destinations?from={}&to={}",
            2 * DAY + HOUR,
            2 * DAY + HOUR + 1
        ),
    )
    .await;
    assert_eq!(minute["precision"]["tier"], "minute");
    assert_eq!(
        minute["precision"]["slices"][0]["to"],
        2 * DAY + HOUR + MINUTE
    );
    assert_eq!(minute["data"][0]["upload_bytes"], 800);
}

#[tokio::test]
async fn non_aligned_day_window_returns_precision_instead_of_422() {
    let fixtures = [
        (batch(1, HOUR, vec![flow(1, HOUR, 100)]), vec![]),
        (batch(2, DAY, vec![flow(1, DAY, 200)]), vec![]),
        (
            batch(3, 2 * DAY + HOUR, vec![flow(1, 2 * DAY + HOUR, 400)]),
            vec![],
        ),
    ];
    let (_dir, v2) = fixture(&fixtures, true);
    let day = ok(&v2, "/internal/traffic?from=1&to=2").await;
    assert_eq!(
        day["precision"],
        json!({
            "tier": "day", "bucket_ms": DAY, "effective_from": 0, "effective_to": DAY,
            "slices": [{"tier": "day", "bucket_ms": DAY, "from": 0, "to": DAY}],
        })
    );
    assert_eq!(day["data"]["breakdown"][0]["upload_bytes"], 100);
    assert_eq!(day["data"]["breakdown"][0]["last_seen"], Value::Null);
    let window = format!("from=1&to={}", 2 * DAY + HOUR + 1);
    let mixed = ok(&v2, &format!("/internal/traffic?{window}")).await;
    assert_eq!(mixed["precision"]["effective_from"], 0);
    assert_eq!(mixed["precision"]["effective_to"], 2 * DAY + HOUR + MINUTE);
    assert_eq!(
        mixed["precision"]["slices"],
        json!([
            {"tier": "day", "bucket_ms": DAY, "from": 0, "to": DAY},
            {"tier": "hour", "bucket_ms": HOUR, "from": DAY, "to": 2 * DAY + HOUR},
            {"tier": "minute", "bucket_ms": MINUTE, "from": 2 * DAY + HOUR,
             "to": 2 * DAY + HOUR + MINUTE},
        ])
    );
    assert_eq!(mixed["data"]["breakdown"][0]["upload_bytes"], 700);
    for summary in [true, false] {
        let ranking = ok(
            &v2,
            &format!("/internal/applications?summary={summary}&{window}"),
        )
        .await;
        assert_eq!(ranking["data"][0]["upload_bytes"], 700);
        assert_eq!(ranking["precision"], mixed["precision"]);
    }
    let hour = ok(
        &v2,
        &format!("/internal/traffic?from={}&to={}", DAY + 1, DAY + HOUR),
    )
    .await;
    assert_eq!(hour["precision"]["tier"], "hour");
    assert_eq!(hour["precision"]["effective_from"], DAY);
    assert_eq!(hour["precision"]["effective_to"], DAY + HOUR);
    assert_eq!(hour["data"]["breakdown"][0]["upload_bytes"], 200);
}

#[tokio::test]
async fn minute_partial_window_returns_partial_bucket() {
    let earlier = MINUTE - 1;
    let inside = MINUTE + 1;
    let end = 2 * MINUTE;
    let fixtures = [
        (batch(1, earlier, vec![flow(1, earlier, 100)]), vec![]),
        (batch(2, inside, vec![flow(2, inside, 200)]), vec![]),
        (batch(3, end, vec![flow(3, end, 400)]), vec![]),
    ];
    let (_dir, v2) = fixture(&fixtures, false);
    let chart = ok(&v2, &format!("/internal/traffic?from={inside}&to={end}")).await;
    assert_eq!(
        chart["precision"],
        json!({
            "tier": "minute", "bucket_ms": MINUTE, "effective_from": MINUTE, "effective_to": end,
            "slices": [{"tier": "minute", "bucket_ms": MINUTE, "from": MINUTE, "to": end}],
        })
    );
    assert_eq!(chart["data"]["points"].as_array().unwrap().len(), 1);
    assert_eq!(chart["data"]["points"][0]["timestamp"], MINUTE);
    assert_eq!(chart["data"]["points"][0]["upload_bytes"], 200);
}

#[tokio::test]
async fn applications_and_traffic_group_by_agree_on_unknown_protocol() {
    let batch = batch(
        1,
        DAY,
        (1..=4)
            .zip([100, 50, 30, 45])
            .map(|(index, bytes)| flow(index, DAY, bytes))
            .collect(),
    );
    let attrs = vec![
        FlowAttribution {
            protocol_id: "quic".into(),
            ..Default::default()
        },
        FlowAttribution::default(),
        FlowAttribution {
            application_id: "fixture-app".into(),
            protocol_id: "tls".into(),
            ..Default::default()
        },
        FlowAttribution {
            application_id: "fixture-app".into(),
            protocol_id: "quic".into(),
            ..Default::default()
        },
    ];
    let (_dir, v2) = fixture(&[(batch, attrs)], false);
    let window = format!("from={DAY}&to={}", DAY + MINUTE);
    let chart_uri = format!("/internal/traffic?group_by=application&{window}");
    let chart = ok(&v2, &chart_uri).await;
    assert_eq!(chart, frozen_v1_http("tests", 400, &chart_uri));
    for summary in [true, false] {
        let uri = format!("/internal/applications?summary={summary}&{window}");
        let applications = ok(&v2, &uri).await;
        assert_eq!(applications, frozen_v1_http("tests", 404, &uri));
        let applications = applications["data"].as_array().unwrap();
        let breakdown = chart["data"]["breakdown"].as_array().unwrap();
        assert_eq!(applications.len(), 3);
        assert_eq!(breakdown.len(), 3);
        for ((application, group), (id, upload)) in applications.iter().zip(breakdown).zip([
            ("protocol:quic", 100),
            ("fixture-app", 75),
            ("unknown", 50),
        ]) {
            assert_eq!(application["application_id"], id);
            assert_eq!(group["id"], id);
            assert_eq!(group["upload_bytes"], upload);
            for field in ["upload_bytes", "download_bytes", "packets", "flow_count"] {
                assert_eq!(application[field], group[field], "{id}: {field}");
            }
        }
        assert_eq!(applications[0]["category_id"], "unknown");
    }
    let protocols = ok(&v2, "/internal/protocols").await;
    assert_eq!(protocols["data"][0]["id"], "quic");
    assert_eq!(protocols["data"][0]["upload_bytes"], 145);
    assert_eq!(protocols["data"][0]["flows"], 2);
    assert_eq!(protocols["data"][1]["id"], "unknown");
}

#[tokio::test]
async fn pagination_stable_with_tie_breaker() {
    let batch = batch(1, DAY, vec![flow(2, DAY, 50), flow(1, DAY, 50)]);
    let (_dir, v2) = fixture(&[(batch, vec![])], false);
    for (offset, expected) in ["198.51.100.1", "198.51.100.2"].into_iter().enumerate() {
        let uri = format!("/internal/destinations?limit=1&offset={offset}");
        let first = ok(&v2, &uri).await;
        assert_eq!(first["data"][0]["remote_ip"], expected);
        assert_eq!(first["pagination"]["total"], 2);
        assert_eq!(ok(&v2, &uri).await, first);
    }
    let empty = ok(&v2, "/internal/destinations?limit=1&offset=1000000").await;
    assert_eq!(empty["data"], json!([]));
    assert_eq!(empty["pagination"]["total"], 2);
}

#[tokio::test]
async fn parity_covers_zero_byte_unknown_protocol_null_last_seen_and_paging() {
    let quic = FlowAttribution {
        protocol_id: "quic".into(),
        ..Default::default()
    };
    let active = FlowDelta {
        lifecycle: FlowLifecycle::Active as i32,
        ..flow(1, HOUR, 50)
    };
    let ended = FlowDelta {
        last_seen_unix_ms: HOUR + 1,
        packets: 0,
        ..flow(1, HOUR, 0)
    };
    let recent = now_ms() - MINUTE;
    let fixtures = [
        (
            batch(1, HOUR, vec![active, flow(2, HOUR, 50)]),
            vec![quic.clone()],
        ),
        (batch(2, HOUR + 1, vec![ended]), vec![quic]),
        (batch(3, recent, vec![flow(3, recent, 15)]), vec![]),
    ];
    let (_dir, v2) = fixture(&fixtures, true);
    for (offset, expected) in ["protocol:quic", "unknown"].into_iter().enumerate() {
        let uri = format!("/internal/applications?from=0&to={DAY}&limit=1&offset={offset}");
        let actual = ok(&v2, &uri).await;
        let mut legacy = frozen_v1_http("tests", 474, &uri);
        assert_eq!(actual["pagination"]["total"], 2);
        assert_eq!(actual["precision"]["tier"], "day");
        assert_eq!(actual["data"][0]["application_id"], expected);
        assert_eq!(actual["data"][0]["upload_bytes"], 50);
        assert_eq!(actual["data"][0]["flow_count"], 1);
        assert_eq!(actual["data"][0]["last_seen"], Value::Null);
        assert_eq!(legacy["data"][0]["last_seen"], HOUR);
        assert_eq!(
            legacy["data"][0]["flow_count"],
            if offset == 0 { 2 } else { 1 }
        );
        legacy["data"][0]["last_seen"] = Value::Null;
        legacy["data"][0]["flow_count"] = json!(1);
        assert_eq!(strip_precision(actual), legacy, "{uri}");
    }
    let uri = format!("/internal/applications?from=0&to={DAY}&limit=1&offset=1000000");
    let empty = ok(&v2, &uri).await;
    assert_eq!(empty["data"], json!([]));
    assert_eq!(empty["pagination"]["total"], 2);
    assert_eq!(strip_precision(empty), frozen_v1_http("tests", 494, &uri));

    let overview = ok(&v2, "/internal/overview?summary=true").await;
    assert_eq!(
        overview,
        frozen_v1_http("tests", 499, "/internal/overview?summary=true")
    );
    assert_eq!(overview["data"]["device_count"], 1);
    assert_eq!(overview["data"]["application_count"], 2);
    assert_eq!(overview["data"]["last_24_hours"]["upload_bytes"], 15);

    let flows = format!("/internal/flows?from=0&to={DAY}&limit=1");
    let first = ok(&v2, &flows).await;
    assert_eq!(first, frozen_v1_http("tests", 507, &flows));
    let cursor = first["pagination"]["next_cursor"].as_str().unwrap();
    let mut second_url = reqwest::Url::parse(&format!("http://localhost{flows}")).unwrap();
    second_url.query_pairs_mut().append_pair("cursor", cursor);
    let second_uri = format!("{}?{}", second_url.path(), second_url.query().unwrap());
    let second = ok(&v2, &second_uri).await;
    assert_eq!(second, frozen_v1_http("tests", 513, &second_uri));
    assert_eq!(second["pagination"]["next_cursor"], Value::Null);
    let mut sessions = [&first["data"][0], &second["data"][0]];
    sessions.sort_unstable_by_key(|item| item["remote_ip"].as_str().unwrap());
    assert_eq!(sessions[0]["remote_ip"], "198.51.100.1");
    assert_eq!(sessions[0]["upload_bytes"], 50);
    assert_eq!(sessions[0]["packets"], 4);
    assert_eq!(sessions[0]["ended_at"], HOUR + 1);
    assert_eq!(sessions[0]["application"], "unknown");
    assert_eq!(sessions[0]["protocol_id"], "quic");
    assert_eq!(sessions[1]["protocol_id"], "unknown");
}

#[tokio::test]
async fn empty_result_shape_unchanged() {
    let (_dir, v2) = fixture(&[], false);
    for uri in [
        "/internal/traffic?from=60000&to=120000",
        "/internal/clients",
        "/internal/applications",
        "/internal/organizations",
        "/internal/protocols",
        "/internal/domains",
        "/internal/destinations",
        "/internal/geo",
    ] {
        assert_eq!(
            ok(&v2, uri).await,
            frozen_v1_http("tests", 549, uri),
            "{uri}"
        );
    }
}

#[tokio::test]
async fn session_enrichment_matches_baseline_across_eviction_and_restart() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("control.sqlite");
    let v2_path = dir.path().join("v2");
    std::fs::create_dir(&v2_path).unwrap();
    let reopen = || {
        CollectorState::with_storage(
            "test",
            SqliteStorage::open_control_plane(&db_path).unwrap(),
            crate::ClassifierHandle::test_default(),
        )
        .unwrap()
        .with_v2_traffic(&v2_path)
        .unwrap()
    };

    let mut sqlite = SqliteStorage::open_control_plane(&db_path).unwrap();
    sqlite
        .save_gateway("fixture-gateway", "fixture-router", "test", &[7; 32], DAY)
        .unwrap();
    let mut backend = TrafficEngine::open(&v2_path).unwrap();
    for (sequence, at, app, org, protocol) in [
        (1, DAY, "older-app", "older-org", "tls"),
        (2, 3 * DAY, "newer-app", "newer-org", "quic"),
    ] {
        let attribution = FlowAttribution {
            application_id: app.into(),
            organization_id: org.into(),
            protocol_id: protocol.into(),
            ..Default::default()
        };
        let mut flow = flow(sequence as u8, at, 100);
        flow.client_mac[5] = sequence as u8;
        flow.client_ip[3] = sequence as u8 + 1;
        let mut batch = batch(sequence, at, vec![flow.clone()]);
        batch.device_observations[0].mac = flow.client_mac;
        batch.device_observations[0].ip = flow.client_ip;
        sqlite
            .persist_v2_batch(&mut backend, &batch, &[attribution], &[], at)
            .unwrap();
    }
    drop(backend);
    drop(sqlite);

    // Captured against the unmodified query implementation at d0ccbd7.
    let mut baseline = include_str!("tests/retention_http_baseline.jsonl").lines();
    let mut state = reopen();
    for phase in ["before", "evicted", "restarted"] {
        if phase == "evicted" {
            let mut v2 = state.v2_queries.as_ref().unwrap().lock().unwrap();
            v2.backend
                .maintain_retention(
                    3 * DAY + HOUR,
                    TrafficRetention {
                        minute_days: 7,
                        hour_days: 7,
                        day_days: 7,
                    },
                    1,
                )
                .unwrap();
            assert_eq!(v2.backend.sessions().unwrap().count(), 1);
        } else if phase == "restarted" {
            drop(state);
            state = reopen();
            let v2 = state.v2_queries.as_ref().unwrap().lock().unwrap();
            assert_eq!(v2.backend.sessions().unwrap().count(), 1);
        }
        for endpoint in ["applications", "clients", "organizations", "protocols"] {
            for offset in [0, 1, 100] {
                let mut uri = format!("/internal/{endpoint}?limit=1&offset={offset}");
                if matches!(endpoint, "applications" | "clients") {
                    uri.push_str(&format!("&from={DAY}&to={}", 4 * DAY));
                }
                let actual = ok(&state, &uri).await;
                let expected: Value = serde_json::from_str(baseline.next().unwrap()).unwrap();
                assert_eq!(json!([phase, uri, actual]), expected, "{phase} {uri}");
            }
        }
    }
    assert!(baseline.next().is_none());
}

#[tokio::test]
async fn device_last_traffic_seen_comes_from_v2() {
    let mac_one = vec![2, 0, 0, 0, 0, 1];
    let mac_two = vec![2, 0, 0, 0, 0, 2];
    let mac_idle = vec![2, 0, 0, 0, 0, 3];
    let mut b1 = batch(
        1,
        DAY,
        vec![
            FlowDelta {
                client_mac: mac_one.clone(),
                ..flow(1, DAY, 200)
            },
            FlowDelta {
                client_ip: vec![10, 0, 0, 3],
                client_mac: mac_two.clone(),
                ..flow(2, DAY, 100)
            },
        ],
    );
    b1.device_observations = vec![
        DeviceObservation {
            mac: mac_one.clone(),
            ip: vec![10, 0, 0, 2],
            hostname: "device-one".into(),
            last_seen_unix_ms: DAY,
            dhcp: None,
        },
        DeviceObservation {
            mac: mac_two.clone(),
            ip: vec![10, 0, 0, 3],
            hostname: "device-two".into(),
            last_seen_unix_ms: DAY,
            dhcp: None,
        },
        DeviceObservation {
            mac: mac_idle.clone(),
            ip: vec![10, 0, 0, 4],
            hostname: "device-idle".into(),
            last_seen_unix_ms: DAY,
            dhcp: None,
        },
    ];
    // Zero-byte Ended heartbeat at DAY + 5000 must not advance last_traffic_seen,
    // whereas traffic at DAY + MINUTE advances it for device-one only.
    let mut b2 = batch(
        2,
        DAY + MINUTE,
        vec![
            FlowDelta {
                client_mac: mac_one.clone(),
                last_seen_unix_ms: DAY + 5_000,
                packets: 0,
                ..flow(1, DAY, 0)
            },
            FlowDelta {
                client_mac: mac_one,
                client_port: 10_010,
                ..flow(3, DAY + MINUTE, 300)
            },
        ],
    );
    b2.device_observations.clear();

    let (_dir, v2) = fixture(&[(b1, vec![]), (b2, vec![])], false);
    let all_uri = "/internal/clients";
    let w1_uri = format!("/internal/clients?from={DAY}&to={}", DAY + MINUTE);
    let w2_uri = format!(
        "/internal/clients?from={}&to={}",
        DAY + MINUTE,
        DAY + 2 * MINUTE
    );
    let mut expected_all = frozen_v1_http("tests", 625, all_uri);
    let expected_w1 = frozen_v1_http("tests", 626, &w1_uri);
    let mut expected_w2 = frozen_v1_http("tests", 627, &w2_uri);

    assert_no_legacy_tables(&v2);

    let actual_all = strip_precision(ok(&v2, all_uri).await);
    assert_eq!(expected_all["data"][0]["flow_count"], 3);
    assert_eq!(actual_all["data"][0]["flow_count"], 2);
    expected_all["data"][0]["flow_count"] = json!(2);
    assert_eq!(actual_all, expected_all);
    let by_name = |body: &Value, name: &str| {
        body["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["name"] == name)
            .unwrap()
            .clone()
    };
    assert_eq!(
        by_name(&actual_all, "device-one")["last_traffic_seen"],
        DAY + MINUTE
    );
    assert_eq!(by_name(&actual_all, "device-two")["last_traffic_seen"], DAY);
    assert_eq!(
        by_name(&actual_all, "device-idle")["last_traffic_seen"],
        Value::Null
    );

    let actual_w1 = strip_precision(ok(&v2, &w1_uri).await);
    assert_eq!(actual_w1, expected_w1);
    assert_eq!(by_name(&actual_w1, "device-two")["last_traffic_seen"], DAY);

    let actual_w2 = strip_precision(ok(&v2, &w2_uri).await);
    assert_eq!(expected_w2["data"][0]["flow_count"], 2);
    assert_eq!(actual_w2["data"][0]["flow_count"], 1);
    expected_w2["data"][0]["flow_count"] = json!(1);
    assert_eq!(actual_w2, expected_w2);
    assert_eq!(
        by_name(&actual_w2, "device-one")["last_traffic_seen"],
        DAY + MINUTE
    );
    assert_eq!(
        by_name(&actual_w2, "device-two")["last_traffic_seen"],
        Value::Null
    );
}

#[tokio::test]
async fn application_dedup_client_count_and_org_are_v2_backed() {
    let mac_one = vec![2, 0, 0, 0, 0, 1];
    let mac_two = vec![2, 0, 0, 0, 0, 2];
    let mut b = batch(
        1,
        HOUR,
        vec![
            // Same device-one uses fixture-app over both tls and quic, plus device-two uses fixture-app.
            FlowDelta {
                client_mac: mac_one.clone(),
                ..flow(1, HOUR, 100)
            },
            FlowDelta {
                client_mac: mac_one.clone(),
                client_port: 10_011,
                ..flow(2, HOUR, 80)
            },
            FlowDelta {
                client_ip: vec![10, 0, 0, 3],
                client_mac: mac_two.clone(),
                ..flow(3, HOUR, 60)
            },
            // Same device-one hits (unknown, quic) twice -> client_count must deduplicate to 1.
            FlowDelta {
                client_mac: mac_one.clone(),
                client_port: 10_012,
                ..flow(4, HOUR, 50)
            },
            FlowDelta {
                client_mac: mac_one,
                client_port: 10_013,
                ..flow(5, HOUR, 40)
            },
            // Unidentified device -> client_count must be 0, persisted org preserved.
            FlowDelta {
                client_ip: vec![10, 0, 0, 99],
                client_mac: vec![],
                ..flow(6, HOUR, 30)
            },
        ],
    );
    b.device_observations = vec![
        DeviceObservation {
            mac: mac_one_val(),
            ip: vec![10, 0, 0, 2],
            hostname: "d1".into(),
            last_seen_unix_ms: HOUR,
            dhcp: None,
        },
        DeviceObservation {
            mac: mac_two,
            ip: vec![10, 0, 0, 3],
            hostname: "d2".into(),
            last_seen_unix_ms: HOUR,
            dhcp: None,
        },
    ];
    fn mac_one_val() -> Vec<u8> {
        vec![2, 0, 0, 0, 0, 1]
    }
    let attrs = vec![
        FlowAttribution {
            application_id: "fixture-app".into(),
            organization_id: "fixture-org".into(),
            category_id: "streaming".into(),
            protocol_id: "tls".into(),
            ..Default::default()
        },
        FlowAttribution {
            application_id: "fixture-app".into(),
            organization_id: "fixture-org".into(),
            category_id: "streaming".into(),
            protocol_id: "quic".into(),
            ..Default::default()
        },
        FlowAttribution {
            application_id: "fixture-app".into(),
            organization_id: "fixture-org".into(),
            category_id: "streaming".into(),
            protocol_id: "tls".into(),
            ..Default::default()
        },
        FlowAttribution {
            protocol_id: "quic".into(),
            ..Default::default()
        },
        FlowAttribution {
            protocol_id: "quic".into(),
            ..Default::default()
        },
        FlowAttribution {
            application_id: "unidentified-app".into(),
            organization_id: "unidentified-org".into(),
            category_id: "other".into(),
            protocol_id: "tls".into(),
            ..Default::default()
        },
    ];

    let (_dir, v2) = fixture(&[(b, attrs)], true);
    let uri = format!("/internal/applications?from=0&to={DAY}");
    let summary_uri = format!("/internal/applications?summary=true&from=0&to={DAY}");
    let expected = frozen_v1_http("tests", 777, &uri);
    let expected_summary = frozen_v1_http("tests", 778, &summary_uri);

    assert_no_legacy_tables(&v2);

    let actual = ok(&v2, &uri).await;
    assert_eq!(actual["precision"]["tier"], "day");
    let apps = actual["data"].as_array().unwrap();
    let find_app = |id: &str| {
        apps.iter()
            .find(|item| item["application_id"] == id)
            .unwrap()
            .clone()
    };
    let fixture_app = find_app("fixture-app");
    assert_eq!(fixture_app["upload_bytes"], 240);
    assert_eq!(fixture_app["client_count"], 2);
    assert_eq!(fixture_app["organization_id"], "fixture-org");

    let quic = find_app("protocol:quic");
    assert_eq!(quic["upload_bytes"], 90);
    assert_eq!(quic["client_count"], 1);
    assert_eq!(quic["organization_id"], Value::Null);

    let unid = find_app("unidentified-app");
    assert_eq!(unid["client_count"], 0);
    assert_eq!(unid["organization_id"], "unidentified-org");

    // Parity with SQLite (normalizing last_seen since Day tier intentionally nulls minute last_seen).
    let mut normalized_expected = expected;
    for row in normalized_expected["data"].as_array_mut().unwrap() {
        row["last_seen"] = Value::Null;
    }
    assert_eq!(strip_precision(actual), normalized_expected);
    let mut normalized_summary = expected_summary;
    for row in normalized_summary["data"].as_array_mut().unwrap() {
        row["last_seen"] = Value::Null;
    }
    assert_eq!(
        strip_precision(ok(&v2, &summary_uri).await),
        normalized_summary
    );
}

#[tokio::test]
async fn organization_protocol_session_stats_are_v2_backed() {
    let mac_one = vec![2, 0, 0, 0, 0, 1];
    let mac_two = vec![2, 0, 0, 0, 0, 2];
    // Session 1 sends two traffic deltas in two batches -> unique flows must be 1, last_seen = DAY + 500.
    let mut b1 = batch(
        1,
        DAY,
        vec![
            FlowDelta {
                lifecycle: FlowLifecycle::Active as i32,
                client_mac: mac_one.clone(),
                ..flow(1, DAY, 100)
            },
            FlowDelta {
                client_mac: mac_one.clone(),
                client_port: 10_020,
                ..flow(2, DAY + 200, 60)
            },
            FlowDelta {
                client_ip: vec![10, 0, 0, 3],
                client_mac: mac_two.clone(),
                ..flow(3, DAY + 300, 40)
            },
            FlowDelta {
                client_ip: vec![10, 0, 0, 9],
                client_mac: vec![],
                ..flow(4, DAY + 700, 20)
            },
        ],
    );
    b1.device_observations = vec![
        DeviceObservation {
            mac: mac_one.clone(),
            ip: vec![10, 0, 0, 2],
            hostname: "d1".into(),
            last_seen_unix_ms: DAY,
            dhcp: None,
        },
        DeviceObservation {
            mac: mac_two,
            ip: vec![10, 0, 0, 3],
            hostname: "d2".into(),
            last_seen_unix_ms: DAY,
            dhcp: None,
        },
    ];
    let org_attr = FlowAttribution {
        organization_id: "fixture-org".into(),
        protocol_id: "quic".into(),
        ..Default::default()
    };
    let unid_attr = FlowAttribution {
        organization_id: "unidentified-org".into(),
        protocol_id: "tls".into(),
        ..Default::default()
    };
    let attrs1 = vec![
        org_attr.clone(),
        org_attr.clone(),
        org_attr.clone(),
        unid_attr,
    ];

    let mut b2 = batch(
        2,
        DAY + 500,
        vec![FlowDelta {
            client_mac: mac_one,
            first_seen_unix_ms: DAY,
            last_seen_unix_ms: DAY + 500,
            ..flow(1, DAY, 50)
        }],
    );
    b2.device_observations.clear();

    let (_dir, v2) = fixture(&[(b1, attrs1), (b2, vec![org_attr])], false);
    let expected_orgs = frozen_v1_http("tests", 898, "/internal/organizations");
    let expected_protos = frozen_v1_http("tests", 899, "/internal/protocols");

    assert_no_legacy_tables(&v2);

    let orgs = ok(&v2, "/internal/organizations").await;
    assert_eq!(strip_precision(orgs.clone()), expected_orgs);
    let find = |body: &Value, id: &str| {
        body["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["id"] == id)
            .unwrap()
            .clone()
    };
    let fixture_org = find(&orgs, "fixture-org");
    assert_eq!(fixture_org["upload_bytes"], 250);
    assert_eq!(fixture_org["flows"], 3);
    assert_eq!(fixture_org["clients"], 2);
    assert_eq!(fixture_org["last_seen"], DAY + 500);

    let unid_org = find(&orgs, "unidentified-org");
    assert_eq!(unid_org["flows"], 1);
    assert_eq!(unid_org["clients"], 0);
    assert_eq!(unid_org["last_seen"], DAY + 700);

    let protos = ok(&v2, "/internal/protocols").await;
    assert_eq!(strip_precision(protos.clone()), expected_protos);
    let quic = find(&protos, "quic");
    assert_eq!(quic["upload_bytes"], 250);
    assert_eq!(quic["flows"], 3);
    assert_eq!(quic["last_seen"], DAY + 500);
}

#[tokio::test]
async fn destination_representative_fields_are_v2_backed() {
    let mac_one = vec![2, 0, 0, 0, 0, 1];
    let mac_two = vec![2, 0, 0, 0, 0, 2];
    let mut b = batch(
        1,
        DAY + 300,
        vec![
            // Older session on 198.51.100.1 with older domain & older app.
            FlowDelta {
                client_mac: mac_one.clone(),
                client_port: 10_001,
                ..flow(1, DAY + 100, 100)
            },
            // Newer session from same device on 198.51.100.1 with newer domain and unknown app.
            FlowDelta {
                client_mac: mac_one.clone(),
                client_port: 10_002,
                ..flow(1, DAY + 200, 80)
            },
            // Newest session from second device on 198.51.100.1 with no domain and newer app.
            FlowDelta {
                client_ip: vec![10, 0, 0, 3],
                client_mac: mac_two.clone(),
                client_port: 10_003,
                ..flow(1, DAY + 300, 50)
            },
            // Unidentified client on 198.51.100.2 with no domain and unknown app.
            FlowDelta {
                client_ip: vec![10, 0, 0, 9],
                client_mac: vec![],
                client_port: 10_004,
                ..flow(2, DAY + 300, 20)
            },
        ],
    );
    b.device_observations = vec![
        DeviceObservation {
            mac: mac_one,
            ip: vec![10, 0, 0, 2],
            hostname: "d1".into(),
            last_seen_unix_ms: DAY + 300,
            dhcp: None,
        },
        DeviceObservation {
            mac: mac_two,
            ip: vec![10, 0, 0, 3],
            hostname: "d2".into(),
            last_seen_unix_ms: DAY + 300,
            dhcp: None,
        },
    ];
    let attrs = vec![
        FlowAttribution {
            domain: Some("older.example".into()),
            application_id: "older-app".into(),
            ..Default::default()
        },
        FlowAttribution {
            domain: Some("newer.example".into()),
            application_id: "unknown".into(),
            ..Default::default()
        },
        FlowAttribution {
            domain: None,
            application_id: "newer-app".into(),
            ..Default::default()
        },
        FlowAttribution::default(),
    ];

    let (_dir, v2) = fixture(&[(b, attrs)], false);
    let all_uri = "/internal/destinations";
    let window_uri = format!("/internal/destinations?from={DAY}&to={}", DAY + MINUTE);
    let expected_all = frozen_v1_http("tests", 1007, all_uri);
    let expected_window = frozen_v1_http("tests", 1008, &window_uri);

    assert_no_legacy_tables(&v2);

    let actual_all = ok(&v2, all_uri).await;
    assert_eq!(strip_precision(actual_all.clone()), expected_all);
    let actual_window = ok(&v2, &window_uri).await;
    assert_eq!(strip_precision(actual_window), expected_window);

    let first = &actual_all["data"][0];
    assert_eq!(first["remote_ip"], "198.51.100.1");
    assert_eq!(first["domain"], "newer.example");
    assert_eq!(first["application"], "newer-app");
    assert_eq!(first["client_count"], 2);

    let second = &actual_all["data"][1];
    assert_eq!(second["remote_ip"], "198.51.100.2");
    assert_eq!(second["domain"], Value::Null);
    assert_eq!(second["application"], Value::Null);
    assert_eq!(second["client_count"], 0);
}

fn assert_no_legacy_tables(state: &CollectorState) {
    let inner = state.lock();
    let connection = inner.storage.connection();
    let mut stmt = connection
        .prepare(
            "SELECT name FROM sqlite_schema WHERE type='table'
             AND (name GLOB 'traffic_*' OR name GLOB 'flow_*')",
        )
        .unwrap();
    let tables: Vec<String> = stmt
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert!(
        tables.is_empty(),
        "V2 control-plane database must not create legacy tables: {tables:?}"
    );
}

async fn post_json(
    state: &CollectorState,
    uri: &str,
    token: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let response = crate::internal_router(state.clone())
        .oneshot(
            builder
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 256 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn put_json(state: &CollectorState, uri: &str, body: Value) -> (StatusCode, Value) {
    let response = crate::internal_router(state.clone())
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(uri)
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 256 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn get_auth(state: &CollectorState, uri: &str, token: &str) -> (StatusCode, Value) {
    let response = crate::internal_router(state.clone())
        .oneshot(
            Request::builder()
                .uri(uri)
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 256 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
async fn overview_is_v2_backed_when_legacy_tables_empty() {
    let recent = now_ms() - MINUTE;
    let older = DAY;
    let b1 = batch(1, older, vec![flow(1, older, 300)]);
    let attrs1 = vec![FlowAttribution {
        application_id: "legacy-app".into(),
        category_id: "web".into(),
        protocol_id: "tls".into(),
        ..Default::default()
    }];
    let b2 = batch(
        2,
        recent,
        vec![
            flow(2, recent, 200),
            flow(3, recent, 100),
            flow(4, recent, 50),
        ],
    );
    let attrs2 = vec![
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
    let (_dir, v2) = fixture(&[(b1, attrs1), (b2, attrs2)], false);
    let expected_full = frozen_v1_http("tests", 1156, "/internal/overview");
    let expected_summary = frozen_v1_http("tests", 1157, "/internal/overview?summary=true");

    assert_no_legacy_tables(&v2);

    let actual_full = ok(&v2, "/internal/overview").await;
    let actual_summary = ok(&v2, "/internal/overview?summary=true").await;
    assert_eq!(actual_full, expected_full);
    assert_eq!(actual_summary, expected_summary);
    assert_eq!(actual_summary["data"]["device_count"], 1);
    assert_eq!(actual_summary["data"]["application_count"], 4);
    assert_eq!(actual_summary["data"]["last_24_hours"]["upload_bytes"], 350);
    assert_eq!(
        actual_summary["data"]["last_24_hours"]["download_bytes"],
        175
    );
}

fn overview_fixture() -> (tempfile::TempDir, CollectorState, u64) {
    let recent = now_ms() - MINUTE;
    let first = batch(1, recent, vec![flow(1, recent, 100)]);
    let (dir, state) = fixture(&[(first, vec![FlowAttribution::default()])], false);
    (dir, state, recent)
}

fn overview_rollup_calls(state: &CollectorState) -> usize {
    let queries = state.v2_queries.as_ref().unwrap().lock().unwrap();
    queries.overview_cache.borrow().rollup_calls
}

#[tokio::test]
async fn overview_cache_hits_and_expires() {
    let (_dir, state, _) = overview_fixture();
    let cold = ok(&state, "/internal/overview").await;
    assert_eq!(overview_rollup_calls(&state), 2);
    assert_eq!(ok(&state, "/internal/overview").await, cold);
    assert_eq!(overview_rollup_calls(&state), 2);
    {
        let queries = state.v2_queries.as_ref().unwrap().lock().unwrap();
        let mut cache = queries.overview_cache.borrow_mut();
        cache.entry.as_mut().unwrap().started_at -= details::OVERVIEW_TTL;
    }
    assert_eq!(ok(&state, "/internal/overview").await, cold);
    assert_eq!(overview_rollup_calls(&state), 4);
}

#[tokio::test]
async fn overview_cache_invalidates_on_projection_and_manifest_changes() {
    let (_dir, state, recent) = overview_fixture();
    let cold = ok(&state, "/internal/overview").await;
    assert_eq!(cold["data"]["application_count"], 1);
    assert_eq!(cold["data"]["last_24_hours"]["upload_bytes"], 100);
    {
        let mut queries = state.v2_queries.as_ref().unwrap().lock().unwrap();
        let before = queries.backend.query_generation().unwrap();
        let new_batch = batch(2, recent, vec![flow(2, recent, 200)]);
        let attr = FlowAttribution {
            application_id: "new-app".into(),
            ..Default::default()
        };
        queries
            .backend
            .append_agent_batch(&new_batch, &[attr], recent)
            .unwrap();
        let after = queries.backend.query_generation().unwrap();
        assert_ne!(before.0, after.0);
        assert_eq!(before.1, after.1);
    }
    let updated = ok(&state, "/internal/overview").await;
    assert_eq!(updated["data"]["application_count"], 2);
    assert_eq!(updated["data"]["last_24_hours"]["upload_bytes"], 300);
    assert_eq!(overview_rollup_calls(&state), 4);
    {
        let mut queries = state.v2_queries.as_ref().unwrap().lock().unwrap();
        let before = queries.backend.query_generation().unwrap();
        queries
            .backend
            .maintain_traffic(
                recent + 3 * DAY,
                TrafficRetention {
                    minute_days: 1,
                    hour_days: 1,
                    day_days: 1,
                },
            )
            .unwrap();
        let after = queries.backend.query_generation().unwrap();
        assert_eq!(before.0, after.0);
        assert_ne!(before.1, after.1);
    }
    let expired = ok(&state, "/internal/overview").await;
    assert_eq!(expired["data"]["application_count"], 0);
    assert_eq!(expired["data"]["last_24_hours"]["upload_bytes"], 0);
    assert_eq!(overview_rollup_calls(&state), 6);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn overview_cache_shares_one_fill_across_concurrent_requests() {
    let (_dir, state, _) = overview_fixture();
    let barrier = Arc::new(tokio::sync::Barrier::new(4));
    let requests = (0..4)
        .map(|_| {
            let state = state.clone();
            let barrier = Arc::clone(&barrier);
            tokio::spawn(async move {
                barrier.wait().await;
                ok(&state, "/internal/overview").await
            })
        })
        .collect::<Vec<_>>();
    for request in requests {
        let body = request.await.unwrap();
        assert_eq!(body["data"]["application_count"], 1);
        assert_eq!(body["data"]["last_24_hours"]["upload_bytes"], 100);
    }
    assert_eq!(overview_rollup_calls(&state), 2);
}

#[tokio::test]
async fn client_detail_and_related_are_v2_backed() {
    let mac_one = vec![2, 0, 0, 0, 0, 1];
    let mac_two = vec![2, 0, 0, 0, 0, 2];
    let mut b = batch(
        1,
        DAY,
        vec![
            FlowDelta {
                client_mac: mac_one.clone(),
                ..flow(1, DAY, 100)
            },
            FlowDelta {
                client_mac: mac_one.clone(),
                client_port: 10_010,
                ..flow(2, DAY + 1_000, 60)
            },
            FlowDelta {
                client_mac: mac_one.clone(),
                client_port: 10_011,
                scope: FlowScope::Internal as i32,
                ..flow(3, DAY + 2_000, 40)
            },
            FlowDelta {
                client_ip: vec![10, 0, 0, 3],
                client_mac: mac_two.clone(),
                client_port: 10_012,
                ..flow(4, DAY + 3_000, 500)
            },
        ],
    );
    b.device_observations = vec![
        DeviceObservation {
            mac: mac_one,
            ip: vec![10, 0, 0, 2],
            hostname: "device-one".into(),
            last_seen_unix_ms: DAY,
            dhcp: None,
        },
        DeviceObservation {
            mac: mac_two,
            ip: vec![10, 0, 0, 3],
            hostname: "device-two".into(),
            last_seen_unix_ms: DAY,
            dhcp: None,
        },
    ];
    let attrs = vec![
        FlowAttribution {
            application_id: "fixture-app".into(),
            category_id: "streaming".into(),
            protocol_id: "tls".into(),
            domain: Some("fixture.example".into()),
            confidence: 0.9,
            ..Default::default()
        },
        FlowAttribution {
            protocol_id: "quic".into(),
            confidence: 0.5,
            ..Default::default()
        },
        FlowAttribution::default(),
        FlowAttribution {
            application_id: "other-app".into(),
            ..Default::default()
        },
    ];
    let (_dir, v2) = fixture(&[(b, attrs)], false);
    let window = format!("from={DAY}&to={}", DAY + MINUTE);
    let detail_uri = "/internal/clients/1";
    let traffic_uri = format!("/internal/clients/1/traffic?{window}&scope=all");
    let domains_uri = format!("/internal/clients/1/domains?{window}&scope=all");
    let destinations_uri = format!("/internal/clients/1/destinations?{window}&scope=all");
    let flows_uri = format!("/internal/clients/1/flows?{window}&scope=all");

    let expected_detail = frozen_v1_http("tests", 1249, detail_uri);
    let expected_traffic = frozen_v1_http("tests", 1250, &traffic_uri);
    let expected_domains = frozen_v1_http("tests", 1251, &domains_uri);
    let expected_destinations = frozen_v1_http("tests", 1252, &destinations_uri);
    let expected_flows = frozen_v1_http("tests", 1253, &flows_uri);

    assert_no_legacy_tables(&v2);

    assert_eq!(ok(&v2, detail_uri).await, expected_detail);
    assert_eq!(
        strip_precision(ok(&v2, &traffic_uri).await),
        expected_traffic
    );
    assert_eq!(
        strip_precision(ok(&v2, &domains_uri).await),
        expected_domains
    );
    assert_eq!(ok(&v2, &destinations_uri).await, expected_destinations);
    assert_eq!(ok(&v2, &flows_uri).await, expected_flows);

    let apps = ok(
        &v2,
        &format!("/internal/clients/1/applications?{window}&scope=all"),
    )
    .await;
    let app_rows = apps["data"].as_array().unwrap();
    assert_eq!(app_rows.len(), 3);
    assert_eq!(app_rows[0]["application_id"], "fixture-app");
    assert_eq!(app_rows[0]["upload_bytes"], 100);
    assert_eq!(app_rows[1]["application_id"], "protocol:quic");
    assert_eq!(app_rows[1]["category_id"], "unknown");
    assert_eq!(app_rows[1]["upload_bytes"], 60);
    assert_eq!(app_rows[2]["application_id"], "unknown");
    assert_eq!(app_rows[2]["upload_bytes"], 40);

    // PUT /internal/clients/1 keeps V2 traffic metrics while updating control-plane metadata.
    let (status, updated) = put_json(&v2, detail_uri, json!({ "name": "Renamed Laptop" })).await;
    assert_eq!(status, StatusCode::OK);
    let mut expected_updated = expected_detail;
    expected_updated["data"]["client"]["name"] = json!("Renamed Laptop");
    assert_eq!(updated, expected_updated);

    let (missing_status, _) = get(&v2, "/internal/clients/99999").await;
    assert_eq!(missing_status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn application_detail_and_related_are_v2_backed() {
    let mac_one = vec![2, 0, 0, 0, 0, 1];
    let mac_two = vec![2, 0, 0, 0, 0, 2];
    let mut b = batch(
        1,
        DAY,
        vec![
            FlowDelta {
                client_mac: mac_one.clone(),
                ..flow(1, DAY, 120)
            },
            FlowDelta {
                client_ip: vec![10, 0, 0, 3],
                client_mac: mac_two.clone(),
                client_port: 10_011,
                ..flow(2, DAY + 1_000, 80)
            },
            FlowDelta {
                client_mac: mac_one.clone(),
                client_port: 10_012,
                ..flow(3, DAY + 2_000, 90)
            },
            FlowDelta {
                client_mac: mac_one.clone(),
                client_port: 10_013,
                ..flow(4, DAY + 3_000, 30)
            },
        ],
    );
    b.device_observations = vec![
        DeviceObservation {
            mac: mac_one,
            ip: vec![10, 0, 0, 2],
            hostname: "d1".into(),
            last_seen_unix_ms: DAY,
            dhcp: None,
        },
        DeviceObservation {
            mac: mac_two,
            ip: vec![10, 0, 0, 3],
            hostname: "d2".into(),
            last_seen_unix_ms: DAY,
            dhcp: None,
        },
    ];
    let attrs = vec![
        FlowAttribution {
            application_id: "fixture-app".into(),
            organization_id: "fixture-org".into(),
            category_id: "streaming".into(),
            protocol_id: "tls".into(),
            domain: Some("a.example".into()),
            confidence: 0.9,
            ..Default::default()
        },
        FlowAttribution {
            application_id: "fixture-app".into(),
            organization_id: "fixture-org".into(),
            category_id: "streaming".into(),
            protocol_id: "quic".into(),
            domain: Some("b.example".into()),
            confidence: 0.7,
            ..Default::default()
        },
        FlowAttribution {
            protocol_id: "quic".into(),
            domain: Some("q.example".into()),
            ..Default::default()
        },
        FlowAttribution::default(),
    ];
    let (_dir, v2) = fixture(&[(b, attrs)], false);
    let window = format!("from={DAY}&to={}", DAY + MINUTE);
    let uris = [
        format!("/internal/applications/fixture-app?category=streaming&{window}"),
        "/internal/applications/protocol:quic".to_owned(),
        "/internal/applications/unknown".to_owned(),
        format!("/internal/applications/fixture-app/traffic?{window}"),
        format!("/internal/applications/fixture-app/clients?{window}"),
        format!("/internal/applications/fixture-app/domains?{window}"),
        format!("/internal/applications/fixture-app/destinations?{window}"),
        format!("/internal/applications/fixture-app/flows?{window}"),
        format!("/internal/applications/protocol:quic/flows?{window}"),
    ];
    let expected: Vec<Value> = {
        let mut out = Vec::new();
        for uri in &uris {
            out.push(frozen_v1_http("tests", 1383, uri));
        }
        out
    };

    assert_no_legacy_tables(&v2);

    for (uri, exp) in uris.iter().zip(expected) {
        let actual = ok(&v2, uri).await;
        let normalized = if actual.get("precision").is_some() {
            strip_precision(actual)
        } else {
            actual
        };
        assert_eq!(normalized, exp, "{uri}");
    }

    let proto_detail = ok(&v2, "/internal/applications/protocol:quic").await;
    assert_eq!(proto_detail["data"]["application_id"], "protocol:quic");
    assert_eq!(proto_detail["data"]["category_id"], "unknown");
    assert_eq!(proto_detail["data"]["upload_bytes"], 90);
    assert_eq!(proto_detail["data"]["organization_id"], "unknown");

    let unknown_detail = ok(&v2, "/internal/applications/unknown").await;
    assert_eq!(unknown_detail["data"]["upload_bytes"], 30);

    let (missing_status, _) = get(&v2, "/internal/applications/nonexistent-app").await;
    assert_eq!(missing_status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn flow_history_is_v2_backed_with_paging() {
    let b = batch(
        1,
        DAY,
        vec![
            FlowDelta {
                path_type: netqmon_protocol::v1::PathType::Forwarded as i32,
                nat: netqmon_protocol::v1::NatType::Snat as i32,
                source_segment: "lan".into(),
                destination_segment: "wan".into(),
                ..flow(1, DAY + 100, 100)
            },
            FlowDelta {
                client_port: 10_010,
                ..flow(2, DAY + 200, 200)
            },
            FlowDelta {
                client_port: 10_011,
                ..flow(3, DAY + 300, 300)
            },
        ],
    );
    let attrs = vec![
        FlowAttribution {
            application_id: "fixture-app".into(),
            organization_id: "fixture-org".into(),
            category_id: "web".into(),
            protocol_id: "tls".into(),
            domain: Some("one.example".into()),
            ..Default::default()
        },
        FlowAttribution {
            protocol_id: "quic".into(),
            domain: Some("two.example".into()),
            ..Default::default()
        },
        FlowAttribution::default(),
    ];
    let (_dir, v2) = fixture(&[(b, attrs)], false);
    let base = format!("/internal/flows?from={DAY}&to={}&limit=1", DAY + MINUTE);
    let append_cursor = |cursor: &str| {
        let mut url = reqwest::Url::parse(&format!("http://localhost{base}")).unwrap();
        url.query_pairs_mut().append_pair("cursor", cursor);
        format!("{}?{}", url.path(), url.query().unwrap())
    };
    let s1 = frozen_v1_http("tests", 1459, &base);
    let page2_uri = append_cursor(s1["pagination"]["next_cursor"].as_str().unwrap());
    let s2 = frozen_v1_http("tests", 1461, &page2_uri);
    let page3_uri = append_cursor(s2["pagination"]["next_cursor"].as_str().unwrap());
    let s3 = frozen_v1_http("tests", 1463, &page3_uri);
    let sort_uri = "/internal/flows?sort=upload&order=asc&limit=10";
    let expected_sort = frozen_v1_http("tests", 1465, sort_uri);
    let path_uri = "/internal/flows?path_type=forwarded&nat=snat&protocol=tcp&port=443";
    let expected_path = frozen_v1_http("tests", 1467, path_uri);

    assert_no_legacy_tables(&v2);

    assert_eq!(ok(&v2, &base).await, s1);
    assert_eq!(ok(&v2, &page2_uri).await, s2);
    let v3 = ok(&v2, &page3_uri).await;
    assert_eq!(v3, s3);
    assert_eq!(v3["pagination"]["next_cursor"], Value::Null);
    assert_eq!(ok(&v2, sort_uri).await, expected_sort);
    assert_eq!(ok(&v2, path_uri).await, expected_path);

    // Unified unknown vs protocol:<id> filter preserves raw business identifiers in flow items.
    let proto_flows = ok(&v2, "/internal/flows?application=protocol:quic").await;
    assert_eq!(proto_flows["data"].as_array().unwrap().len(), 1);
    assert_eq!(proto_flows["data"][0]["application"], "unknown");
    assert_eq!(proto_flows["data"][0]["protocol_id"], "quic");

    let pure_unknown = ok(&v2, "/internal/flows?application=unknown").await;
    assert_eq!(pure_unknown["data"].as_array().unwrap().len(), 1);
    assert_eq!(pure_unknown["data"][0]["remote_ip"], "198.51.100.3");
    assert_eq!(pure_unknown["data"][0]["protocol_id"], "unknown");
}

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
    let (_dir, v2) = fixture(&[(b, attrs)], false);
    assert_no_legacy_tables(&v2);

    let diag = ok(&v2, "/internal/settings/diagnostics").await;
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
        recent - HOUR,
        recent + MINUTE
    );
    let insights = ok(&v2, &insights_uri).await;
    let items = insights["data"].as_array().unwrap();
    let ratio_item = items
        .iter()
        .find(|item| item["code"] == "classification.unknown_ratio_high")
        .unwrap();
    // Pure unknown bytes = (1_000_000 + 1_200_000) * 1.5 = 3_300_000 (protocol:quic excluded).
    assert_eq!(ratio_item["evidence"]["unknown_bytes"], 3_300_000);
    assert_eq!(ratio_item["evidence"]["total_bytes"], 9_301_500);
    assert_eq!(ratio_item["severity"], "warning");
    assert_eq!(ratio_item["evidence"]["window_from"], recent - HOUR);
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
    assert!(
        items
            .iter()
            .any(|item| item["code"] == "dns.encrypted_dns_detected")
    );
    assert!(items.iter().any(|item| item["code"] == "device.new_device"));
}

#[tokio::test]
async fn policy_options_are_v2_backed() {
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
    let (_dir, v2) = fixture(&[(b, attrs)], false);
    {
        let mut inner = v2.lock();
        let now = now_ms();
        inner
            .storage
            .create_admin("user-1", "admin", "hash", now)
            .unwrap();
        inner
            .storage
            .create_session(
                "user-1",
                &crate::hash_token("v2-session"),
                now,
                now + 86_400_000,
            )
            .unwrap();
    }
    assert_no_legacy_tables(&v2);

    let (status, apps_p1) = get_auth(
        &v2,
        "/internal/policies/options?gateway_id=fixture-gateway&kind=applications&page=1&page_size=1",
        "v2-session",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(apps_p1["data"]["total"], 2);
    assert_eq!(apps_p1["data"]["items"][0]["id"], "fixture-app");

    let (status, apps_p2) = get_auth(
        &v2,
        "/internal/policies/options?gateway_id=fixture-gateway&kind=applications&page=2&page_size=1",
        "v2-session",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(apps_p2["data"]["total"], 2);
    assert_eq!(apps_p2["data"]["items"][0]["id"], "protocol:quic");

    let (status, apps_empty) = get_auth(
        &v2,
        "/internal/policies/options?gateway_id=fixture-gateway&kind=applications&page=5&page_size=1",
        "v2-session",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(apps_empty["data"]["total"], 2);
    assert_eq!(apps_empty["data"]["items"], json!([]));

    let (status, cats) = get_auth(
        &v2,
        "/internal/policies/options?gateway_id=fixture-gateway&kind=categories",
        "v2-session",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cats["data"]["total"], 1);
    assert_eq!(cats["data"]["items"][0]["id"], "streaming");

    let (status, clients) = get_auth(
        &v2,
        "/internal/policies/options?gateway_id=fixture-gateway&kind=clients",
        "v2-session",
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
        &v2,
        "/internal/policies/validate",
        Some("v2-session"),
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
        let (status, options) = get_auth(&v2, &uri, "v2-session").await;
        assert_eq!(status, StatusCode::OK, "{uri}: {options}");
        assert_eq!(options["data"]["total"], 0);
        assert_eq!(options["data"]["items"], json!([]));

        let mut invalid = payload.clone();
        invalid["spec"]["selectors"][kind] = json!(["unknown"]);
        let (status, rejected) = post_json(
            &v2,
            "/internal/policies/validate",
            Some("v2-session"),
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
    let (_dir, v2) = fixture(&fixtures, false);
    let to = DAY + 2 * MINUTE;
    let mut expected = Vec::new();
    for from in [DAY, DAY + MINUTE] {
        for relation in ["applications", "domains", "destinations"] {
            let uri = format!("/internal/clients/1/{relation}?from={from}&to={to}&scope=all");
            expected.push((frozen_v1_http("tests", 1818, &uri), uri));
        }
    }
    assert_no_legacy_tables(&v2);
    for (legacy, uri) in expected {
        let actual = ok(&v2, &uri).await;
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
        &v2,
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
    let (_dir, v2) = fixture(&[(b.clone(), attrs.clone())], false);
    {
        let mut inner = v2.lock();
        inner.realtime.update(&b, &attrs, at, at);
        inner.realtime.publish_pending(tokio::time::Instant::now());
    }
    assert_no_legacy_tables(&v2);

    let window = format!("from={at}&to={}", at + MINUTE);
    let overview = ok(&v2, "/internal/overview").await;
    let ranking = ok(&v2, &format!("/internal/applications?{window}")).await;
    let traffic = ok(
        &v2,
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
        (&traffic["data"]["breakdown"], "id"),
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
    let searched = ok(&v2, "/internal/flows?search=unknown").await;
    assert_eq!(searched["data"].as_array().unwrap().len(), 1);
    assert_eq!(searched["data"][0]["remote_ip"], "198.51.100.2");
}

#[tokio::test]
async fn v2_session_endpoints_enforce_scan_budgets_and_deadline() {
    let at = now_ms() - MINUTE;
    let flows = (1..=64)
        .map(|index| flow(index, at, u64::from(index)))
        .collect();
    let (_dir, v2) = fixture(&[(batch(1, at, flows), vec![])], false);
    assert_no_legacy_tables(&v2);
    let queries = v2.v2_queries.as_ref().unwrap();
    let endpoints = [
        "/internal/flows?limit=1&search=198.51.100.1".to_owned(),
        "/internal/settings/diagnostics".to_owned(),
        format!(
            "/internal/insights?from={}&to={}&limit=1",
            at + 1,
            at + MINUTE
        ),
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
        (
            QueryLimits {
                timeout: std::time::Duration::from_nanos(1),
                ..QueryLimits::default()
            },
            StatusCode::GATEWAY_TIMEOUT,
            "query_timeout",
            "V2 query timed out",
        ),
    ] {
        queries.lock().unwrap().engine = QueryEngine::new(limits).unwrap();
        for uri in &endpoints {
            let (actual_status, body) = get(&v2, uri).await;
            assert_eq!(actual_status, status, "{uri}: {body}");
            assert_eq!(
                body["error"],
                json!({ "code": code, "message": message }),
                "{uri}"
            );
        }
    }
}

// Captured on bd2a951. See tests/README.md for the capture command.
fn frozen_v1_http(module: &str, baseline_line: u32, uri: &str) -> Value {
    include_str!("tests/v1_http_baseline.jsonl")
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
    let path = dir.path().join("v2");
    std::fs::create_dir(&path).unwrap();
    let reopen = || {
        CollectorState::with_storage(
            "test",
            SqliteStorage::open_control_plane(&db).unwrap(),
            crate::ClassifierHandle::test_default(),
        )
        .unwrap()
        .with_v2_traffic(&path)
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
            .persist_v2_batch(&mut backend, &batch, &attributions, &[], batch.sent_at)
            .unwrap();
    }
    drop((backend, sqlite));
    let mut state = reopen();
    let mut digest = Sha256::new();
    for phase in ["before", "evicted", "restarted"] {
        if phase == "evicted" {
            let mut v2 = state.v2_queries.as_ref().unwrap().lock().unwrap();
            v2.backend
                .maintain_retention(
                    3 * DAY + HOUR,
                    TrafficRetention {
                        minute_days: 7,
                        hour_days: 7,
                        day_days: 7,
                    },
                    1,
                )
                .unwrap();
            assert_eq!(v2.backend.sessions().unwrap().count(), 2);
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
