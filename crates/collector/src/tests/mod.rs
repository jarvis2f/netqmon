use axum::body::{Body, to_bytes};
use axum::http::header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use futures_util::StreamExt;
use netqmon_protocol::policy::FlowVerdict;
use netqmon_protocol::v1::probe_result::Outcome as ProbeOutcome;
use netqmon_protocol::v1::{
    AgentHealth, CounterSanityStatus, DeviceDiscoveryObservation, DnsRecordType, NatType,
    OffloadStatus, PathType, TopologySummary,
};
use netqmon_protocol::v1::{
    Direction, DnsObservation, EnrollRequest, EnrollResponse, FaviconProbeResult, FlowDelta,
    FlowLifecycle, FlowScope, ProbeResult, TelemetryBatch,
};
use netqmon_protocol::{PROTOCOL_VERSION, encode_telemetry_batch};
use prost::Message;
use tempfile::tempdir;
use tower::ServiceExt;

use super::*;

const ENROLLMENT_TOKEN: &str = "test-enrollment-token";
const UI_TEST_SESSION_SECRET: &str = "netqmon-collector-test-secret-32";

#[allow(unsafe_code)]
fn sqlite_memory_used_bytes() -> u64 {
    // sqlite3_memory_used takes no pointers and only reads SQLite's global byte counter.
    unsafe { rusqlite::ffi::sqlite3_memory_used() }.max(0) as u64
}

mod backend_switch;
mod clickhouse_compat;
mod client_pagination;
mod concurrency;
mod geo_bounded;
mod store_write;
mod ui_listener_e2e;

mod asn_and_ui;
mod auth_settings_samples;
mod dns_and_caches;
mod ingest_and_query;
mod overview_and_retention;
mod special_destinations;
use asn_and_ui::{recorded_attribution, test_ui_router, ui_policy_spec};

pub(crate) const LARGE_TEST_HOT_SESSION_BUDGET: u64 = 128 * 1024 * 1024;

fn test_state() -> CollectorState {
    CollectorState::new(ENROLLMENT_TOKEN)
}

fn repository_rule_engine() -> crate::classifier::ClassifierHandle {
    crate::classifier::ClassifierHandle::test_default()
}

fn test_state_with_repository_rules() -> CollectorState {
    CollectorState::with_storage(
        ENROLLMENT_TOKEN,
        SqliteStorage::open_control_plane_in_memory().unwrap(),
        repository_rule_engine(),
    )
    .unwrap()
}

fn unavailable_classifier_state() -> CollectorState {
    CollectorState::with_storage(
        ENROLLMENT_TOKEN,
        SqliteStorage::open_control_plane_in_memory().unwrap(),
        crate::classifier::ClassifierHandle::connect(PathBuf::from(
            "/missing/netqmon-classifierd.sock",
        ))
        .unwrap(),
    )
    .unwrap()
}

fn enrollment_request(token: &str) -> Request<Body> {
    let request = EnrollRequest {
        enrollment_token: token.to_owned(),
        agent_version: "0.1.0".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        boot_id: "boot-1".to_owned(),
        gateway_name: "test-gateway".to_owned(),
    };
    Request::builder()
        .method("POST")
        .uri("/v1/ingest/enroll")
        .header(CONTENT_TYPE, "application/x-protobuf")
        .body(Body::from(request.encode_to_vec()))
        .unwrap()
}

async fn enroll_agent(router: &Router) -> EnrollResponse {
    let response = router
        .clone()
        .oneshot(enrollment_request(ENROLLMENT_TOKEN))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 4096).await.unwrap();
    EnrollResponse::decode(body).unwrap()
}

fn query_state() -> CollectorState {
    let state = test_state_with_repository_rules();
    let enrollment = state
        .enroll(&EnrollRequest {
            enrollment_token: ENROLLMENT_TOKEN.to_owned(),
            agent_version: "0.1.0".to_owned(),
            protocol_version: PROTOCOL_VERSION,
            boot_id: "boot-query".to_owned(),
            gateway_name: "query-router".to_owned(),
        })
        .unwrap();
    let timestamp = 1_700_000_000_000;
    let batch = TelemetryBatch {
        gateway_id: enrollment.gateway_id,
        boot_id: "boot-query".to_owned(),
        sequence: 1,
        sent_at: timestamp,
        agent_version: "0.1.0".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        device_observations: vec![netqmon_protocol::v1::DeviceObservation {
            mac: vec![2, 0, 0, 0, 0, 1],
            ip: vec![192, 0, 2, 10],
            hostname: "laptop".to_owned(),
            last_seen_unix_ms: timestamp,
            dhcp: None,
        }],
        flows: vec![FlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: vec![192, 0, 2, 10],
            client_port: 50_000,
            remote_ip: vec![198, 51, 100, 1],
            remote_port: 443,
            direction: Direction::Upload as i32,
            upload_bytes: 100,
            download_bytes: 50,
            packets: 3,
            first_seen_unix_ms: timestamp,
            last_seen_unix_ms: timestamp,
            lifecycle: FlowLifecycle::Ended as i32,
            client_mac: vec![2, 0, 0, 0, 0, 1],
            scope: FlowScope::Internet as i32,
            path_type: PathType::Forwarded as i32,
            nat: NatType::Snat as i32,
            source_segment: "192.0.2.0/24".to_owned(),
            destination_segment: "internet".to_owned(),
            ..FlowDelta::default()
        }],
        health: Some(AgentHealth {
            observed_at_unix_ms: timestamp,
            uptime_seconds: 3_600,
            dropped_batches: 2,
            dns_dropped_events: 1,
            tracked_flows: 1,
            kernel_version: "6.6.73".to_owned(),
            openwrt_version: "24.10.0".to_owned(),
            hardware_flow_offload: OffloadStatus::Enabled as i32,
            capture_interface: "br-lan".to_owned(),
            interface_counter_sanity: CounterSanityStatus::Ok as i32,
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
    state
}

fn sample_batch(gateway_id: &str, sequence: u64) -> TelemetryBatch {
    TelemetryBatch {
        gateway_id: gateway_id.to_owned(),
        boot_id: "boot-1".to_owned(),
        sequence,
        sent_at: 1_700_000_000_000 + sequence,
        agent_version: "0.1.0".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        flows: vec![FlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: vec![192, 0, 2, 10],
            client_port: 50_000,
            remote_ip: vec![198, 51, 100, 1],
            remote_port: 443,
            direction: Direction::Upload.into(),
            scope: FlowScope::Internet.into(),
            first_seen_unix_ms: 1_700_000_000_000,
            last_seen_unix_ms: 1_700_000_000_000 + sequence,
            upload_bytes: 100,
            download_bytes: 50,
            ..FlowDelta::default()
        }],
        ..TelemetryBatch::default()
    }
}

fn telemetry_request(batch: &TelemetryBatch, token: &str) -> Request<Body> {
    let encoded = encode_telemetry_batch(batch, 1).unwrap();
    let mut builder = Request::builder()
        .method("POST")
        .uri("/v1/ingest/telemetry")
        .header(CONTENT_TYPE, "application/x-protobuf")
        .header(AUTHORIZATION, format!("Bearer {token}"));
    if let Some(encoding) = encoded.encoding.http_value() {
        builder = builder.header(CONTENT_ENCODING, encoding);
    }
    builder.body(Body::from(encoded.body)).unwrap()
}

fn auth_status_request() -> Request<Body> {
    Request::builder()
        .uri("/internal/auth/status")
        .body(Body::empty())
        .unwrap()
}

fn auth_setup_request(username: &str, password: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/internal/auth/setup")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({ "username": username, "password": password }).to_string(),
        ))
        .unwrap()
}

fn auth_login_request(username: &str, password: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/internal/auth/login")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({ "username": username, "password": password }).to_string(),
        ))
        .unwrap()
}

fn auth_verify_request(token: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/internal/auth/verify")
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap()
}

fn auth_logout_request(token: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/internal/auth/logout")
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap()
}

async fn parse_json(response: axum::http::Response<Body>) -> serde_json::Value {
    let body = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
    serde_json::from_slice(&body).unwrap()
}
