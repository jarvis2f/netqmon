use axum::body::{Body, to_bytes};
use axum::http::Request;
use netqmon_protocol::v1::{
    DeviceObservation, Direction, FlowDelta, FlowLifecycle, TelemetryBatch,
};
use netqmon_storage::engine::TrafficRetention;
use netqmon_storage::{FlowAttribution, PersistDisposition, SqliteStorage};
use tower::ServiceExt;

use super::*;

mod client_coverage;
mod client_scope;
mod device_heartbeat_attribution;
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
    fixture_with_hot_session_budget(batches, archive, None)
}

fn fixture_with_hot_session_budget(
    batches: &[(TelemetryBatch, Vec<FlowAttribution>)],
    archive: bool,
    hot_session_budget: Option<u64>,
) -> (tempfile::TempDir, CollectorState) {
    let dir = tempfile::tempdir().unwrap();
    let mut sqlite = SqliteStorage::open_control_plane_in_memory().unwrap();
    sqlite
        .save_gateway("fixture-gateway", "fixture-router", "test", &[7; 32], DAY)
        .unwrap();
    let mut backend = TrafficEngine::open(dir.path()).unwrap();
    if let Some(budget) = hot_session_budget {
        backend.set_test_hot_session_max_bytes(budget);
    }
    for (batch, attributions) in batches {
        assert_eq!(
            sqlite
                .persist_traffic_batch(&mut backend, batch, attributions, &[], DAY)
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
            .with_traffic_store(dir.path())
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
        "local control-plane database must not create legacy tables: {tables:?}"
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

fn overview_fixture() -> (tempfile::TempDir, CollectorState, u64) {
    let recent = now_ms() - MINUTE;
    let first = batch(1, recent, vec![flow(1, recent, 100)]);
    let (dir, state) = fixture(&[(first, vec![FlowAttribution::default()])], false);
    (dir, state, recent)
}

fn overview_rollup_calls(state: &CollectorState) -> usize {
    let queries = state.traffic_queries.as_ref().unwrap().lock().unwrap();
    queries.overview_cache.borrow().rollup_calls
}

mod cold_hot_pagination;
mod hg7_equivalence;
mod insights_and_windows;
mod parity_and_overview;
use hg7_equivalence::hg7_fixture;
use insights_and_windows::frozen_v1_http;
