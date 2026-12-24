use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use axum::response::Response;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer, SigningKey};
use netqmon_protocol::v1::quality_observation::Detail;
use netqmon_protocol::v1::{
    ActiveProbeWindow, AttributionRevision, Direction, DnsQualityWindow, EnrollRequest,
    EnrollResponse, FlowDelta, FlowScope, InterfaceWindow, QualityAck, QualityBatch,
    QualityConfigAck, QualityConfigSyncRequest, QualityConfigSyncResponse, QualityCoverage,
    QualityHealth, QualityMetrics, QualityObservation, QualitySettings, QualityTarget,
    TcpQualityWindow, TelemetryBatch,
};
use netqmon_protocol::{PROTOCOL_VERSION, encode_telemetry_batch, quality as protocol};
use prost::Message;
use serde_json::{Value, json};
use std::time::{SystemTime, UNIX_EPOCH};
use tower::ServiceExt;
use uuid::Uuid;

use crate::{CollectorState, hash_token, unix_time_ms};

const ENROLLMENT_TOKEN: &str = "quality-http-test-enrollment-token";
const SESSION_TOKEN: &str = "quality-http-test-session-token";
const QUALITY_MIME: &str = "application/x-protobuf";
const STREAM_ID: &str = "0123456789abcdef0123456789abcdef";
const QUALITY_TEST_KEY_ID: &str = "quality-test-key";
const QUALITY_TEST_INSTALLATION_ID: u128 = 0x5155_414c_4954_5900_0000_0000_0000_0001;

fn quality_signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0x5a; 32])
}

fn quality_keyring(key: &SigningKey) -> String {
    format!(
        "{QUALITY_TEST_KEY_ID}:{}",
        hex::encode(key.verifying_key().to_bytes())
    )
}

fn unix_seconds() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

fn quality_entitlement(
    key: &SigningKey,
    installation_id: Uuid,
    issued_at: i64,
    lease_valid_until: i64,
) -> String {
    let claims = json!({
        "schema_version": 1,
        "key_id": QUALITY_TEST_KEY_ID,
        "installation_id": installation_id.to_string(),
        "edition": "pro",
        "license_status": "active",
        "features": ["quality_pro"],
        "issued_at": issued_at,
        "lease_valid_until": lease_valid_until,
    });
    let bytes = serde_json::to_vec(&claims).unwrap();
    let signature = key.sign(&bytes);
    format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(bytes),
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    )
}

fn publish_pro_license(state: &CollectorState) -> (SigningKey, String, Uuid) {
    let key = quality_signing_key();
    let keys = quality_keyring(&key);
    let installation_id = Uuid::from_u128(QUALITY_TEST_INSTALLATION_ID);
    let now = unix_seconds();
    let forged = quality_entitlement(
        &SigningKey::from_bytes(&[0x11; 32]),
        installation_id,
        now - 60,
        now + 3600,
    );
    state.license.publish_quality_identity_for_test(
        Some(forged),
        installation_id,
        "pro",
        "active",
        Some(now + 3600),
        &keys,
    );
    assert!(
        state.license.quality_access().is_none(),
        "synthetic test injection must still verify signatures"
    );
    let token = quality_entitlement(&key, installation_id, now - 60, now + 3600);
    state.license.publish_quality_identity_for_test(
        Some(token),
        installation_id,
        "pro",
        "active",
        Some(now + 3600),
        &keys,
    );
    assert!(state.license.quality_access().is_some());
    (key, keys, installation_id)
}

fn revoke_pro_license(state: &CollectorState, installation_id: Uuid, keys: &str) {
    state.license.publish_quality_identity_for_test(
        None,
        installation_id,
        "community",
        "revoked",
        Some(unix_seconds()),
        keys,
    );
    assert!(state.license.quality_access().is_none());
}

fn pro_settings() -> QualitySettings {
    let mut settings = active_settings(1_000, 2_000);
    settings.deep_enabled = true;
    settings.retransmission_enabled = true;
    settings.congestion_enabled = true;
    settings
}

fn deep_settings() -> QualitySettings {
    let mut settings = protocol::defaults();
    settings.deep_enabled = true;
    settings.retransmission_enabled = true;
    settings
}

fn config_ack(
    desired: &QualitySettings,
    status: &str,
    effective: &QualitySettings,
) -> QualityConfigAck {
    QualityConfigAck {
        hash: protocol::settings_hash(desired),
        status: status.to_owned(),
        reasons: Vec::new(),
        effective: Some(effective.clone()),
    }
}

fn sync_request_with(
    enrollment: &EnrollResponse,
    stream_id: &str,
    capabilities: &[&str],
    locked_fields: &[&str],
    ack: QualityConfigAck,
) -> QualityConfigSyncRequest {
    QualityConfigSyncRequest {
        gateway_id: enrollment.gateway_id.clone(),
        stream_id: stream_id.to_owned(),
        quality_protocol_version: protocol::VERSION,
        capabilities: capabilities
            .iter()
            .map(|value| (*value).to_owned())
            .collect(),
        ack: Some(ack),
        locked_fields: locked_fields
            .iter()
            .map(|value| (*value).to_owned())
            .collect(),
    }
}

async fn send_quality_sync(
    public: &Router,
    enrollment: &EnrollResponse,
    request: &QualityConfigSyncRequest,
) -> QualityConfigSyncResponse {
    let response = public
        .clone()
        .oneshot(sync_request(
            request,
            Some(&enrollment.agent_token),
            Some(QUALITY_MIME),
        ))
        .await
        .unwrap();
    decode_sync(response).await
}

async fn put_config(internal: &Router, settings: &QualitySettings) {
    let response = internal
        .clone()
        .oneshot(put_config_request(json!(settings), Some(SESSION_TOKEN)))
        .await
        .unwrap();
    let (status, body) = parse_json(response).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

async fn current_config(internal: &Router) -> QualitySettings {
    let (status, body) = get_internal(internal, "/internal/quality/config").await;
    assert_eq!(status, StatusCode::OK);
    let data = &body["data"];
    let desired: QualitySettings = serde_json::from_value(data["desired"].clone()).unwrap();
    desired
}

fn tcp_observation(
    observed_at_ms: u64,
    grant_id: &str,
    client_id: &str,
    deep: bool,
    retransmitted: u64,
    segments: u64,
    metrics: Option<QualityMetrics>,
) -> QualityObservation {
    QualityObservation {
        observed_at_ms,
        path: "wan".to_owned(),
        family: "ipv4".to_owned(),
        client_id: client_id.to_owned(),
        quality_flow_id: String::new(),
        grant_id: grant_id.to_owned(),
        metrics,
        detail: Some(Detail::Tcp(TcpQualityWindow {
            direction: "upload".to_owned(),
            deep,
            retransmitted,
            segments,
            ..Default::default()
        })),
    }
}

fn telemetry_request(batch: &TelemetryBatch, token: &str) -> Request<Body> {
    let encoded = encode_telemetry_batch(batch, 1).unwrap();
    let mut builder = Request::builder()
        .method("POST")
        .uri("/v1/ingest/telemetry")
        .header(CONTENT_TYPE, QUALITY_MIME)
        .header(AUTHORIZATION, bearer(token));
    if let Some(encoding) = encoded.encoding.http_value() {
        builder = builder.header(CONTENT_ENCODING, encoding);
    }
    builder.body(Body::from(encoded.body)).unwrap()
}

fn sample_telemetry_batch(gateway_id: &str, sequence: u64, now: u64) -> TelemetryBatch {
    TelemetryBatch {
        gateway_id: gateway_id.to_owned(),
        boot_id: "quality-boot-1".to_owned(),
        sequence,
        sent_at: now,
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
            first_seen_unix_ms: now,
            last_seen_unix_ms: now,
            upload_bytes: 100,
            download_bytes: 50,
            ..Default::default()
        }],
        ..Default::default()
    }
}

fn seeded_state() -> CollectorState {
    CollectorState::new(ENROLLMENT_TOKEN)
}

fn seed_session(state: &CollectorState) {
    let now = unix_time_ms();
    let mut inner = state.lock();
    inner
        .storage
        .create_admin("quality-test-admin", "quality-admin", "unused-hash", now)
        .unwrap();
    inner
        .storage
        .create_session(
            "quality-test-admin",
            &hash_token(SESSION_TOKEN),
            now,
            now.saturating_add(3_600_000),
        )
        .unwrap();
}

fn enrollment_request() -> Request<Body> {
    let request = EnrollRequest {
        enrollment_token: ENROLLMENT_TOKEN.to_owned(),
        agent_version: "0.1.0".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        boot_id: "quality-boot".to_owned(),
        gateway_name: "quality-gateway".to_owned(),
    };
    Request::builder()
        .method("POST")
        .uri("/v1/ingest/enroll")
        .header(CONTENT_TYPE, QUALITY_MIME)
        .body(Body::from(request.encode_to_vec()))
        .unwrap()
}

async fn enrolled() -> (CollectorState, Router, EnrollResponse) {
    let state = seeded_state();
    let public = crate::public_router(state.clone());
    let response = public.clone().oneshot(enrollment_request()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 4096).await.unwrap();
    let enrollment = EnrollResponse::decode(body.as_ref()).unwrap();
    (state, public, enrollment)
}

async fn enrolled_with_session() -> (CollectorState, Router, EnrollResponse, Router) {
    let (state, public, enrollment) = enrolled().await;
    seed_session(&state);
    let internal = crate::internal_router(state.clone());
    (state, public, enrollment, internal)
}

fn production_deadline_public_router(state: CollectorState) -> Router {
    use axum::extract::DefaultBodyLimit;
    use axum::routing::{get, post};
    use std::time::Duration;
    use tower_http::limit::RequestBodyLimitLayer;
    use tower_http::timeout::TimeoutLayer;

    let ingest = Router::new()
        .route(
            "/v1/ingest/quality",
            post(super::ingest).layer(RequestBodyLimitLayer::new(
                netqmon_protocol::quality::WIRE_LIMIT,
            )),
        )
        .route("/v1/ingest/telemetry", post(crate::telemetry))
        .route("/v1/ingest/samples", post(crate::samples));
    let control = Router::new()
        .route(
            "/v1/agent/quality/config/sync",
            post(super::sync).layer(RequestBodyLimitLayer::new(
                netqmon_protocol::quality::CONFIG_LIMIT,
            )),
        )
        .route("/health", get(crate::health))
        .route("/v1/ingest/health", get(crate::health))
        .route("/v1/ingest/enroll", post(crate::enroll))
        .route("/v1/agent/policies/stream", get(crate::agent_policy_stream));
    control
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(5),
        ))
        .merge(ingest)
        .layer(DefaultBodyLimit::disable())
        .layer(RequestBodyLimitLayer::new(crate::MAX_BODY_BYTES))
        .with_state(state)
}

async fn enrolled_with_quality_path(
    path: &std::path::Path,
) -> (CollectorState, Router, EnrollResponse, Router) {
    let mut state = seeded_state();
    state.quality = super::QualityService::open(path);
    let public = production_deadline_public_router(state.clone());
    let response = public.clone().oneshot(enrollment_request()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 4096).await.unwrap();
    let enrollment = EnrollResponse::decode(body.as_ref()).unwrap();
    seed_session(&state);
    let internal = crate::internal_router(state.clone());
    (state, public, enrollment, internal)
}

async fn parse_json(response: Response) -> (StatusCode, Value) {
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    let value = serde_json::from_slice(&bytes).unwrap_or_else(|_| {
        panic!(
            "expected JSON body for {status}, got {:?}",
            String::from_utf8_lossy(&bytes)
        )
    });
    (status, value)
}

async fn assert_failure(response: Response, expected_status: StatusCode, reason: &str) {
    let (status, body) = parse_json(response).await;
    assert_eq!(status, expected_status);
    assert_eq!(body, json!({"error": reason, "code": reason}));
}

fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

fn raw_ingest_request(
    body: Vec<u8>,
    token: Option<&str>,
    content_type: Option<&str>,
    encoding: Option<&str>,
) -> Request<Body> {
    let mut builder = Request::builder().method("POST").uri("/v1/ingest/quality");
    if let Some(content_type) = content_type {
        builder = builder.header(CONTENT_TYPE, content_type);
    }
    if let Some(encoding) = encoding {
        builder = builder.header(CONTENT_ENCODING, encoding);
    }
    if let Some(token) = token {
        builder = builder.header(AUTHORIZATION, bearer(token));
    }
    builder.body(Body::from(body)).unwrap()
}

fn ingest_request(batch: &QualityBatch, token: Option<&str>) -> Request<Body> {
    let encoded = protocol::encode_batch(batch).unwrap();
    raw_ingest_request(
        encoded.body,
        token,
        Some(QUALITY_MIME),
        encoded.encoding.http_value(),
    )
}

fn raw_sync_request(
    body: Vec<u8>,
    token: Option<&str>,
    content_type: Option<&str>,
) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri("/v1/agent/quality/config/sync");
    if let Some(content_type) = content_type {
        builder = builder.header(CONTENT_TYPE, content_type);
    }
    if let Some(token) = token {
        builder = builder.header(AUTHORIZATION, bearer(token));
    }
    builder.body(Body::from(body)).unwrap()
}

fn sync_request(
    request: &QualityConfigSyncRequest,
    token: Option<&str>,
    content_type: Option<&str>,
) -> Request<Body> {
    raw_sync_request(request.encode_to_vec(), token, content_type)
}

async fn decode_sync(response: Response) -> QualityConfigSyncResponse {
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some(QUALITY_MIME)
    );
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    QualityConfigSyncResponse::decode(bytes.as_ref()).unwrap()
}

async fn decode_ack(response: Response) -> QualityAck {
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some(QUALITY_MIME)
    );
    assert_eq!(
        response
            .headers()
            .get("x-netqmon-quality-ack")
            .and_then(|value| value.to_str().ok()),
        Some("1")
    );
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    QualityAck::decode(bytes.as_ref()).unwrap()
}

fn internal_get(uri: &str, token: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder().method("GET").uri(uri);
    if let Some(token) = token {
        builder = builder.header(AUTHORIZATION, bearer(token));
    }
    builder.body(Body::empty()).unwrap()
}

async fn get_internal(internal: &Router, uri: &str) -> (StatusCode, Value) {
    let response = internal
        .clone()
        .oneshot(internal_get(uri, Some(SESSION_TOKEN)))
        .await
        .unwrap();
    parse_json(response).await
}

fn put_config_request(body: Value, token: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder()
        .method("PUT")
        .uri("/internal/quality/config")
        .header(CONTENT_TYPE, "application/json");
    if let Some(token) = token {
        builder = builder.header(AUTHORIZATION, bearer(token));
    }
    builder.body(Body::from(body.to_string())).unwrap()
}

fn valid_metrics() -> QualityMetrics {
    let mut histogram = vec![0_u64; 20];
    histogram[3] = 1;
    histogram[6] = 2;
    QualityMetrics {
        attempts: 4,
        successes: 3,
        timeouts: 1,
        latency_sum_us: 12_000,
        latency_count: 3,
        latency_min_us: 1_000,
        latency_max_us: 8_000,
        histogram_schema: 1,
        histogram,
        jitter_sum_us: 500,
        jitter_count: 2,
        eligible: 5,
        observed: 4,
        excluded: 1,
        dropped: 0,
    }
}

fn active_observation(observed_at_ms: u64) -> QualityObservation {
    QualityObservation {
        observed_at_ms,
        path: "wan".to_owned(),
        family: "ipv4".to_owned(),
        client_id: "client-1".to_owned(),
        quality_flow_id: "flow-1".to_owned(),
        grant_id: String::new(),
        metrics: Some(valid_metrics()),
        detail: Some(Detail::Active(ActiveProbeWindow {
            target_id: "target-1".to_owned(),
            method: "https".to_owned(),
            outcome: "success".to_owned(),
            dns_us: Some(800),
            connect_us: Some(1_200),
            tls_us: Some(2_000),
            ttfb_us: Some(2_500),
            total_us: Some(3_000),
            status_code: Some(200),
            address: "192.0.2.1".to_owned(),
        })),
    }
}

fn basic_batch(gateway_id: &str, sequence: u64, now: u64) -> QualityBatch {
    QualityBatch {
        gateway_id: gateway_id.to_owned(),
        boot_id: "quality-boot-1".to_owned(),
        stream_id: STREAM_ID.to_owned(),
        sequence,
        quality_protocol_version: protocol::VERSION,
        sent_at_unix_ms: now,
        observations: vec![active_observation(now)],
        health: Some(QualityHealth {
            dropped_windows: 0,
            reasons: Vec::new(),
            sampling_level: None,
        }),
    }
}

fn valid_target(id: &str) -> QualityTarget {
    QualityTarget {
        id: id.to_owned(),
        label: "HTTPS probe".to_owned(),
        host: "example.com".to_owned(),
        family: "ipv4".to_owned(),
        method: "https".to_owned(),
        port: 443,
        path: "health".to_owned(),
        interval_seconds: 10,
        timeout_ms: 200,
        enabled: true,
        confirmed: true,
    }
}

fn active_settings(upload_bps: u64, download_bps: u64) -> QualitySettings {
    QualitySettings {
        enabled: true,
        passive_enabled: true,
        active_enabled: true,
        upload_bps,
        download_bps,
        targets: vec![valid_target("target-1")],
        ..Default::default()
    }
}

fn window(now: u64) -> (u64, u64) {
    (now.saturating_sub(3_600_000), now.saturating_add(60_000))
}

fn insert_congestion_event(
    state: &CollectorState,
    gateway: &str,
    id: &str,
    event_state: &str,
    started: i64,
    updated: i64,
) {
    let guard = state.quality.store.lock().unwrap();
    let store = guard.as_ref().unwrap();
    store
        .connection()
        .execute(
            "INSERT INTO congestion_event(gateway,id,path,family,direction,kind,state,started,updated,confidence,evidence)
             VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            rusqlite::params![
                gateway,
                id,
                "wan",
                "ipv4",
                "upload",
                "congestion",
                event_state,
                started,
                updated,
                80,
                "[]"
            ],
        )
        .unwrap();
}

async fn sync_stream(
    public: &Router,
    internal: &Router,
    enrollment: &EnrollResponse,
    stream_id: &str,
) -> QualityConfigSyncResponse {
    let (status, initial) = get_internal(internal, "/internal/quality/config").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(initial["data"]["desired"], json!(protocol::defaults()));
    let request = QualityConfigSyncRequest {
        gateway_id: enrollment.gateway_id.clone(),
        stream_id: stream_id.to_owned(),
        quality_protocol_version: protocol::VERSION,
        capabilities: vec!["icmp".to_owned()],
        ack: Some(QualityConfigAck {
            hash: protocol::settings_hash(&protocol::defaults()),
            status: "applied".to_owned(),
            reasons: Vec::new(),
            effective: Some(protocol::defaults()),
        }),
        locked_fields: Vec::new(),
    };
    let response = public
        .clone()
        .oneshot(sync_request(
            &request,
            Some(&enrollment.agent_token),
            Some(QUALITY_MIME),
        ))
        .await
        .unwrap();
    decode_sync(response).await
}

async fn apply_default_sync(
    public: &Router,
    internal: &Router,
    enrollment: &EnrollResponse,
) -> QualityConfigSyncResponse {
    sync_stream(public, internal, enrollment, STREAM_ID).await
}

#[tokio::test]
async fn agent_identity_and_internal_session_scope_enforce_route_boundaries() {
    let (_state, public, enrollment, internal) = enrolled_with_session().await;
    let now = unix_time_ms();
    let batch = basic_batch(&enrollment.gateway_id, 1, now);
    let mut wrong_gateway_batch = batch.clone();
    wrong_gateway_batch.gateway_id = "other-gateway".to_owned();

    for token in [None, Some("wrong-agent-token"), Some(SESSION_TOKEN)] {
        let response = public
            .clone()
            .oneshot(ingest_request(&batch, token))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    let response = public
        .clone()
        .oneshot(ingest_request(
            &wrong_gateway_batch,
            Some(&enrollment.agent_token),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let sync = QualityConfigSyncRequest {
        gateway_id: enrollment.gateway_id.clone(),
        stream_id: STREAM_ID.to_owned(),
        quality_protocol_version: protocol::VERSION,
        ..Default::default()
    };
    for token in [None, Some("wrong-agent-token"), Some(SESSION_TOKEN)] {
        let response = public
            .clone()
            .oneshot(sync_request(&sync, token, Some(QUALITY_MIME)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    let mut wrong_gateway_sync = sync.clone();
    wrong_gateway_sync.gateway_id = "other-gateway".to_owned();
    let response = public
        .clone()
        .oneshot(sync_request(
            &wrong_gateway_sync,
            Some(&enrollment.agent_token),
            Some(QUALITY_MIME),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let ack = decode_ack(
        public
            .clone()
            .oneshot(ingest_request(&batch, Some(&enrollment.agent_token)))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(ack.gateway_id, enrollment.gateway_id);
    assert_eq!(ack.sequence, 1);

    for token in [None, Some("invalid-session"), Some(&enrollment.agent_token)] {
        let response = internal
            .clone()
            .oneshot(internal_get("/internal/quality/status", token))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    let (status, body) = get_internal(
        &internal,
        &format!(
            "/internal/quality/status?gateway_id={}",
            enrollment.gateway_id
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["gateway_id"], enrollment.gateway_id);

    let response = internal
        .clone()
        .oneshot(internal_get(
            "/internal/quality/overview?gateway_id=other-gateway",
            Some(SESSION_TOKEN),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let response = internal
        .clone()
        .oneshot(internal_get(
            "/internal/quality/overview?gateway_id=other-gateway",
            Some(&enrollment.agent_token),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let response = internal
        .clone()
        .oneshot(put_config_request(json!(protocol::defaults()), None))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let response = internal
        .oneshot(put_config_request(
            json!(protocol::defaults()),
            Some(SESSION_TOKEN),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn config_sync_authenticates_gateway_and_fails_closed_without_signed_entitlement() {
    let (_state, public, enrollment, internal) = enrolled_with_session().await;
    let (status, initial) = get_internal(&internal, "/internal/quality/config").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(initial["schema_version"], 1);
    assert_eq!(initial["data"]["desired"], json!(protocol::defaults()));
    assert!(initial["data"]["effective"].is_null());
    assert_eq!(initial["data"]["ack_status"], "pending");
    assert_eq!(initial["data"]["reasons"], json!([]));

    let mut request = QualityConfigSyncRequest {
        gateway_id: enrollment.gateway_id.clone(),
        stream_id: STREAM_ID.to_owned(),
        quality_protocol_version: protocol::VERSION,
        capabilities: vec![
            "deep".to_owned(),
            "retransmission".to_owned(),
            "congestion".to_owned(),
        ],
        ack: Some(QualityConfigAck {
            hash: protocol::settings_hash(&protocol::defaults()),
            status: "applied".to_owned(),
            reasons: Vec::new(),
            effective: Some(protocol::defaults()),
        }),
        locked_fields: Vec::new(),
    };

    let response = public
        .clone()
        .oneshot(sync_request(&request, Some(&enrollment.agent_token), None))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let response = public
        .clone()
        .oneshot(raw_sync_request(
            vec![0xff, 0xff, 0xff],
            Some(&enrollment.agent_token),
            Some(QUALITY_MIME),
        ))
        .await
        .unwrap();
    assert_failure(response, StatusCode::BAD_REQUEST, "invalid_quality_request").await;

    let mut wrong_version = request.clone();
    wrong_version.quality_protocol_version = protocol::VERSION + 1;
    let response = public
        .clone()
        .oneshot(sync_request(
            &wrong_version,
            Some(&enrollment.agent_token),
            Some(QUALITY_MIME),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let mut invalid_stream = request.clone();
    invalid_stream.stream_id = "not-a-stream".to_owned();
    let response = public
        .clone()
        .oneshot(sync_request(
            &invalid_stream,
            Some(&enrollment.agent_token),
            Some(QUALITY_MIME),
        ))
        .await
        .unwrap();
    assert_failure(response, StatusCode::BAD_REQUEST, "invalid_quality_request").await;

    let mut too_many_capabilities = request.clone();
    too_many_capabilities.capabilities = vec!["icmp".to_owned(); 65];
    let response = public
        .clone()
        .oneshot(sync_request(
            &too_many_capabilities,
            Some(&enrollment.agent_token),
            Some(QUALITY_MIME),
        ))
        .await
        .unwrap();
    assert_failure(response, StatusCode::BAD_REQUEST, "invalid_quality_request").await;

    let mut too_many_locks = request.clone();
    too_many_locks.locked_fields = vec!["targets".to_owned(); 65];
    let response = public
        .clone()
        .oneshot(sync_request(
            &too_many_locks,
            Some(&enrollment.agent_token),
            Some(QUALITY_MIME),
        ))
        .await
        .unwrap();
    assert_failure(response, StatusCode::BAD_REQUEST, "invalid_quality_request").await;

    let mut invalid_ack_status = request.clone();
    invalid_ack_status.ack.as_mut().unwrap().status = "bogus".to_owned();
    let response = public
        .clone()
        .oneshot(sync_request(
            &invalid_ack_status,
            Some(&enrollment.agent_token),
            Some(QUALITY_MIME),
        ))
        .await
        .unwrap();
    assert_failure(response, StatusCode::BAD_REQUEST, "invalid_quality_request").await;

    let mut too_many_reasons = request.clone();
    too_many_reasons.ack.as_mut().unwrap().reasons = vec!["reason".to_owned(); 33];
    let response = public
        .clone()
        .oneshot(sync_request(
            &too_many_reasons,
            Some(&enrollment.agent_token),
            Some(QUALITY_MIME),
        ))
        .await
        .unwrap();
    assert_failure(response, StatusCode::BAD_REQUEST, "invalid_quality_request").await;

    let mut long_reason = request.clone();
    long_reason.ack.as_mut().unwrap().reasons = vec!["x".repeat(129)];
    let response = public
        .clone()
        .oneshot(sync_request(
            &long_reason,
            Some(&enrollment.agent_token),
            Some(QUALITY_MIME),
        ))
        .await
        .unwrap();
    assert_failure(response, StatusCode::BAD_REQUEST, "invalid_quality_request").await;

    let mut invalid_effective = request.clone();
    let mut invalid_settings = protocol::defaults();
    invalid_settings.targets = vec![QualityTarget {
        enabled: true,
        confirmed: false,
        ..valid_target("target-1")
    }];
    invalid_effective.ack.as_mut().unwrap().effective = Some(invalid_settings);
    let response = public
        .clone()
        .oneshot(sync_request(
            &invalid_effective,
            Some(&enrollment.agent_token),
            Some(QUALITY_MIME),
        ))
        .await
        .unwrap();
    assert_failure(response, StatusCode::BAD_REQUEST, "invalid_quality_request").await;

    let mut wrong_gateway = request.clone();
    wrong_gateway.gateway_id = "other-gateway".to_owned();
    let response = public
        .clone()
        .oneshot(sync_request(
            &wrong_gateway,
            Some(&enrollment.agent_token),
            Some(QUALITY_MIME),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let (status, before_ack) = get_internal(&internal, "/internal/quality/config").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(before_ack["data"]["ack_status"], "pending");
    assert!(before_ack["data"]["effective"].is_null());

    let response = public
        .clone()
        .oneshot(sync_request(
            &request,
            Some(&enrollment.agent_token),
            Some(QUALITY_MIME),
        ))
        .await
        .unwrap();
    let synced = decode_sync(response).await;
    assert_eq!(synced.gateway_id, enrollment.gateway_id);
    assert_eq!(synced.stream_id, STREAM_ID);
    assert_eq!(synced.quality_protocol_version, protocol::VERSION);
    assert!(
        synced.grant.is_none(),
        "unsigned capability claims must not mint a grant"
    );
    let snapshot = synced.snapshot.unwrap();
    assert_eq!(
        snapshot.hash,
        protocol::settings_hash(&protocol::defaults())
    );
    assert_eq!(snapshot.desired, Some(protocol::defaults()));

    let (status, applied) = get_internal(&internal, "/internal/quality/config").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(applied["data"]["ack_status"], "applied");
    assert_eq!(applied["data"]["effective"], json!(protocol::defaults()));
    assert_eq!(applied["data"]["reasons"], json!([]));

    let settings = active_settings(1_000, 2_000);
    let response = internal
        .clone()
        .oneshot(put_config_request(json!(settings), Some(SESSION_TOKEN)))
        .await
        .unwrap();
    let (status, updated) = parse_json(response).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(updated["data"]["desired"], json!(settings));
    assert_eq!(updated["data"]["ack_status"], "pending");
    assert_eq!(updated["data"]["effective"], json!(protocol::defaults()));

    request.ack = Some(QualityConfigAck {
        hash: protocol::settings_hash(&settings),
        status: "applied".to_owned(),
        reasons: Vec::new(),
        effective: Some(settings.clone()),
    });
    let response = public
        .clone()
        .oneshot(sync_request(
            &request,
            Some(&enrollment.agent_token),
            Some("application/x-protobuf; version=1"),
        ))
        .await
        .unwrap();
    let synced = decode_sync(response).await;
    assert!(synced.grant.is_none());
    let snapshot = synced.snapshot.unwrap();
    assert_eq!(snapshot.hash, protocol::settings_hash(&settings));
    assert_eq!(snapshot.desired, Some(settings.clone()));

    let (status, applied) = get_internal(&internal, "/internal/quality/config").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(applied["data"]["ack_status"], "applied");
    assert_eq!(applied["data"]["effective"], json!(settings));

    let mut rejected_ack = request.clone();
    rejected_ack.ack.as_mut().unwrap().status = "bogus".to_owned();
    let response = public
        .clone()
        .oneshot(sync_request(
            &rejected_ack,
            Some(&enrollment.agent_token),
            Some(QUALITY_MIME),
        ))
        .await
        .unwrap();
    assert_failure(response, StatusCode::BAD_REQUEST, "invalid_quality_request").await;
    let (status, unchanged) = get_internal(&internal, "/internal/quality/config").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(unchanged["data"]["ack_status"], "applied");
    assert_eq!(unchanged["data"]["effective"], json!(settings));
}

#[tokio::test]
async fn config_put_enforces_cas_and_rejects_invalid_or_forbidden_settings() {
    let (_state, _public, _enrollment, internal) = enrolled_with_session().await;
    let (status, initial) = get_internal(&internal, "/internal/quality/config").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(initial["data"]["desired"], json!(protocol::defaults()));
    assert!(initial["data"]["effective"].is_null());

    let response = internal
        .clone()
        .oneshot(put_config_request(
            json!(protocol::defaults()),
            Some(SESSION_TOKEN),
        ))
        .await
        .unwrap();
    let (status, same) = parse_json(response).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(same["data"]["desired"], json!(protocol::defaults()));

    let settings = active_settings(1_000, 2_000);
    let response = internal
        .clone()
        .oneshot(put_config_request(json!(settings), Some(SESSION_TOKEN)))
        .await
        .unwrap();
    let (status, updated) = parse_json(response).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(updated["data"]["desired"], json!(settings));
    assert_eq!(updated["data"]["ack_status"], "pending");

    let response = internal
        .clone()
        .oneshot(put_config_request(json!(settings), Some(SESSION_TOKEN)))
        .await
        .unwrap();
    let (status, same) = parse_json(response).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(same["data"]["desired"], json!(settings));

    let stale = active_settings(3_000, 4_000);
    let response = internal
        .clone()
        .oneshot(put_config_request(
            {
                let mut value = json!(stale);
                value["previous"] = json!(protocol::defaults());
                value
            },
            Some(SESSION_TOKEN),
        ))
        .await
        .unwrap();
    assert_failure(response, StatusCode::CONFLICT, "settings_changed").await;
    let (status, unchanged) = get_internal(&internal, "/internal/quality/config").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(unchanged["data"]["desired"], json!(settings));

    let response = internal
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/internal/quality/config")
                .header(AUTHORIZATION, bearer(SESSION_TOKEN))
                .body(Body::from("{not json"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_failure(response, StatusCode::BAD_REQUEST, "invalid_quality_request").await;

    let response = internal
        .clone()
        .oneshot(put_config_request(
            json!({"enabled": true, "unknown_field": true}),
            Some(SESSION_TOKEN),
        ))
        .await
        .unwrap();
    assert_failure(response, StatusCode::BAD_REQUEST, "invalid_quality_request").await;

    let mut invalid_target = settings.clone();
    invalid_target.targets[0].enabled = true;
    invalid_target.targets[0].confirmed = false;
    let response = internal
        .clone()
        .oneshot(put_config_request(
            json!(invalid_target),
            Some(SESSION_TOKEN),
        ))
        .await
        .unwrap();
    assert_failure(response, StatusCode::UNPROCESSABLE_ENTITY, "invalid_target").await;

    let mut too_many_targets = settings.clone();
    too_many_targets.targets = (0..9)
        .map(|index| valid_target(&format!("target-{index}")))
        .collect();
    let response = internal
        .clone()
        .oneshot(put_config_request(
            json!(too_many_targets),
            Some(SESSION_TOKEN),
        ))
        .await
        .unwrap();
    assert_failure(response, StatusCode::UNPROCESSABLE_ENTITY, "target_limit").await;

    for forbidden in [
        QualitySettings {
            deep_enabled: true,
            ..settings.clone()
        },
        QualitySettings {
            retransmission_enabled: true,
            ..settings.clone()
        },
        QualitySettings {
            congestion_enabled: true,
            ..settings.clone()
        },
    ] {
        let response = internal
            .clone()
            .oneshot(put_config_request(json!(forbidden), Some(SESSION_TOKEN)))
            .await
            .unwrap();
        assert_failure(response, StatusCode::FORBIDDEN, "quality_pro_required").await;
    }

    let (status, unchanged) = get_internal(&internal, "/internal/quality/config").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(unchanged["data"]["desired"], json!(settings));

    let normalized = json!({
        "enabled": true,
        "passive_enabled": true,
        "active_enabled": true,
        "upload_bps": null,
        "download_bps": null,
        "targets": [{
            "id": "target-2",
            "label": "DNS probe",
            "host": "example.com",
            "family": "ipv4",
            "method": "dns",
            "port": 53,
            "path": null,
            "interval_seconds": 10,
            "timeout_ms": 200,
            "enabled": false,
            "confirmed": false
        }]
    });
    let response = internal
        .clone()
        .oneshot(put_config_request(normalized, Some(SESSION_TOKEN)))
        .await
        .unwrap();
    let (status, updated) = parse_json(response).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(updated["data"]["desired"]["upload_bps"], 0);
    assert_eq!(updated["data"]["desired"]["download_bps"], 0);
    assert_eq!(updated["data"]["desired"]["targets"][0]["path"], "");
    assert_eq!(updated["data"]["desired"]["targets"][0]["id"], "target-2");
}

#[tokio::test]
async fn config_reports_unenrolled_gateway_and_rejects_mutations() {
    let state = seeded_state();
    seed_session(&state);
    let internal = crate::internal_router(state);

    let (status, config) = get_internal(&internal, "/internal/quality/config").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(config["data"]["desired"], json!(protocol::defaults()));
    assert!(config["data"]["effective"].is_null());
    assert_eq!(config["data"]["ack_status"], "offline");
    assert_eq!(config["data"]["reasons"], json!(["not_enrolled"]));

    let response = internal
        .oneshot(put_config_request(
            json!(protocol::defaults()),
            Some(SESSION_TOKEN),
        ))
        .await
        .unwrap();
    assert_failure(response, StatusCode::CONFLICT, "not_enrolled").await;
}

#[tokio::test]
async fn unknown_targets_are_acknowledged_without_recording_or_replaying_samples() {
    let (state, public, enrollment, internal) = enrolled_with_session().await;
    let now = unix_time_ms();
    let old = basic_batch(&enrollment.gateway_id, 1, now);
    let send = |batch: &QualityBatch| {
        public
            .clone()
            .oneshot(ingest_request(batch, Some(&enrollment.agent_token)))
    };
    // An Agent can drain its queue before the first sync after a database reset.
    let ack = decode_ack(send(&old).await.unwrap()).await;
    assert_eq!(ack.license_filtered, 0);
    {
        let guard = state.quality.store.lock().unwrap();
        let db = guard.as_ref().unwrap().connection();
        assert!(
            !db.prepare("SELECT 1 FROM quality_bucket")
                .unwrap()
                .exists([])
                .unwrap()
        );
        assert!(
            db.prepare("SELECT 1 FROM quality_agent_health")
                .unwrap()
                .exists([])
                .unwrap()
        );
    }
    let settings = active_settings(1_000, 2_000);
    put_config(&internal, &settings).await;
    assert_eq!(decode_ack(send(&old).await.unwrap()).await, ack);
    let mut conflict = old.clone();
    conflict.observations.clear();
    assert_failure(
        send(&conflict).await.unwrap(),
        StatusCode::CONFLICT,
        "quality_sequence_conflict",
    )
    .await;

    let request = sync_request_with(
        &enrollment,
        STREAM_ID,
        &[],
        &[],
        config_ack(&settings, "applied", &settings),
    );
    send_quality_sync(&public, &enrollment, &request).await;
    let mut replacement = settings.clone();
    replacement.targets[0].id = "target-2".into();
    put_config(&internal, &replacement).await;
    // The last effective ACK still names the deleted target.
    let mut mixed = basic_batch(&enrollment.gateway_id, 2, now);
    let mut current = active_observation(now);
    let Some(Detail::Active(probe)) = &mut current.detail else {
        unreachable!()
    };
    probe.target_id = "target-2".into();
    mixed.observations.push(current);
    mixed.observations.push(tcp_observation(
        now,
        "",
        "client-1",
        false,
        0,
        0,
        Some(valid_metrics()),
    ));
    let ack = decode_ack(send(&mixed).await.unwrap()).await;
    assert_eq!(ack.license_filtered, 0);
    let (from, to) = window(now);
    let (status, targets) = get_internal(
        &internal,
        &format!("/internal/quality/targets?from_ms={from}&to_ms={to}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let rows = targets["data"]["items"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["id"], "target-2");
    assert_eq!(rows[0]["attempts"], 4);
    let guard = state.quality.store.lock().unwrap();
    let db = guard.as_ref().unwrap().connection();
    assert!(
        db.prepare("SELECT 1 FROM quality_bucket WHERE dimension='client' AND id='client-1'")
            .unwrap()
            .exists([])
            .unwrap()
    );
}

#[tokio::test]
async fn current_local_target_from_effective_settings_is_recorded() {
    let (_state, public, enrollment, internal) = enrolled_with_session().await;
    let settings = active_settings(1_000, 2_000);
    let request = sync_request_with(
        &enrollment,
        STREAM_ID,
        &[],
        &["targets"],
        config_ack(&protocol::defaults(), "local_disabled", &settings),
    );
    send_quality_sync(&public, &enrollment, &request).await;
    let now = unix_time_ms();
    let batch = basic_batch(&enrollment.gateway_id, 1, now);
    decode_ack(
        public
            .oneshot(ingest_request(&batch, Some(&enrollment.agent_token)))
            .await
            .unwrap(),
    )
    .await;
    let (from, to) = window(now);
    let (status, targets) = get_internal(
        &internal,
        &format!("/internal/quality/targets?from_ms={from}&to_ms={to}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(targets["data"]["items"][0]["id"], "target-1");
}

#[tokio::test]
async fn target_measurements_stay_together_across_settings_changes() {
    let (_state, public, enrollment, internal) = enrolled_with_session().await;
    let now = unix_time_ms();
    let (from, to) = window(now);
    for sequence in 1..=2 {
        put_config(&internal, &active_settings(1000 * sequence, 2000)).await;
        let batch = basic_batch(&enrollment.gateway_id, sequence, now);
        let response = public
            .clone()
            .oneshot(ingest_request(&batch, Some(&enrollment.agent_token)))
            .await
            .unwrap();
        assert_eq!(decode_ack(response).await.sequence, sequence);
    }
    let (status, result) = get_internal(
        &internal,
        &format!("/internal/quality/targets?from_ms={from}&to_ms={to}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let rows = result["data"]["items"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["attempts"], 8);
    assert_eq!(rows[0]["source_status"], "single");
    assert_eq!(rows[0]["latency_ms"], 4.0);
}

#[tokio::test]
async fn ingest_replay_and_conflicts_are_idempotent_by_sequence_and_digest() {
    let (_state, public, enrollment, internal) = enrolled_with_session().await;
    put_config(&internal, &active_settings(1_000, 2_000)).await;
    let now = unix_time_ms();
    let (from, to) = window(now);
    let overview_uri = format!("/internal/quality/overview?from_ms={from}&to_ms={to}");

    let batch = basic_batch(&enrollment.gateway_id, 1, now);
    let ack = decode_ack(
        public
            .clone()
            .oneshot(ingest_request(&batch, Some(&enrollment.agent_token)))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(ack.gateway_id, enrollment.gateway_id);
    assert_eq!(ack.stream_id, STREAM_ID);
    assert_eq!(ack.sequence, 1);
    assert_eq!(ack.quality_protocol_version, protocol::VERSION);
    assert_eq!(ack.license_filtered, 0);
    let (status, first_overview) = get_internal(&internal, &overview_uri).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(first_overview["data"]["attempts"], 4);
    assert_eq!(first_overview["data"]["successes"], 3);
    assert_eq!(first_overview["data"]["timeouts"], 1);

    let replay = decode_ack(
        public
            .clone()
            .oneshot(ingest_request(&batch, Some(&enrollment.agent_token)))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(replay, ack);
    let (status, replayed_overview) = get_internal(&internal, &overview_uri).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replayed_overview["data"]["attempts"], 4);

    let mut conflicting = batch.clone();
    conflicting.sent_at_unix_ms = conflicting.sent_at_unix_ms.saturating_add(1);
    let response = public
        .clone()
        .oneshot(ingest_request(&conflicting, Some(&enrollment.agent_token)))
        .await
        .unwrap();
    assert_failure(response, StatusCode::CONFLICT, "quality_sequence_conflict").await;

    let next = basic_batch(&enrollment.gateway_id, 2, now);
    let next_ack = decode_ack(
        public
            .clone()
            .oneshot(ingest_request(&next, Some(&enrollment.agent_token)))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(next_ack.sequence, 2);
    let (status, both_overview) = get_internal(&internal, &overview_uri).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(both_overview["data"]["attempts"], 8);

    let old_replay = decode_ack(
        public
            .clone()
            .oneshot(ingest_request(&batch, Some(&enrollment.agent_token)))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(old_replay, ack);
    let response = public
        .oneshot(ingest_request(&conflicting, Some(&enrollment.agent_token)))
        .await
        .unwrap();
    assert_failure(response, StatusCode::CONFLICT, "quality_sequence_conflict").await;
    let (status, final_overview) = get_internal(&internal, &overview_uri).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(final_overview["data"]["attempts"], 8);
}

#[tokio::test]
async fn ingest_rejects_unsupported_transport_and_malformed_batches() {
    let (_state, public, enrollment) = enrolled().await;
    let now = unix_time_ms();
    let batch = basic_batch(&enrollment.gateway_id, 1, now);
    let encoded = protocol::encode_batch(&batch).unwrap().body;

    let response = public
        .clone()
        .oneshot(raw_ingest_request(
            encoded.clone(),
            Some(&enrollment.agent_token),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let response = public
        .clone()
        .oneshot(raw_ingest_request(
            encoded,
            Some(&enrollment.agent_token),
            Some("application/json"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let body = basic_batch(&enrollment.gateway_id, 1, now).encode_to_vec();
    let response = public
        .clone()
        .oneshot(raw_ingest_request(
            body,
            Some(&enrollment.agent_token),
            Some(QUALITY_MIME),
            Some("gzip"),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let response = public
        .clone()
        .oneshot(raw_ingest_request(
            vec![0xff, 0xff, 0xff],
            Some(&enrollment.agent_token),
            Some(QUALITY_MIME),
            None,
        ))
        .await
        .unwrap();
    assert_failure(response, StatusCode::BAD_REQUEST, "invalid_quality_request").await;

    let (_state, public, enrollment) = enrolled().await;
    let response = public
        .clone()
        .oneshot(raw_ingest_request(
            vec![0; protocol::WIRE_LIMIT + 1],
            Some(&enrollment.agent_token),
            Some(QUALITY_MIME),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let response = public
        .oneshot(raw_ingest_request(
            b"not a zstd frame".to_vec(),
            Some(&enrollment.agent_token),
            Some(QUALITY_MIME),
            Some("zstd"),
        ))
        .await
        .unwrap();
    assert_failure(response, StatusCode::BAD_REQUEST, "invalid_quality_request").await;
}

async fn assert_batch_rejected(
    mutate: impl FnOnce(&mut QualityBatch, u64),
    expected_status: StatusCode,
) {
    let (_state, public, enrollment) = enrolled().await;
    let now = unix_time_ms();
    let mut batch = basic_batch(&enrollment.gateway_id, 1, now);
    mutate(&mut batch, now);
    let response = public
        .oneshot(ingest_request(&batch, Some(&enrollment.agent_token)))
        .await
        .unwrap();
    if expected_status == StatusCode::UNPROCESSABLE_ENTITY {
        assert_eq!(response.status(), expected_status);
    } else {
        assert_failure(response, StatusCode::BAD_REQUEST, "invalid_quality_request").await;
    }
}

#[tokio::test]
async fn ingest_validation_rejects_invalid_protocol_fields_and_observations() {
    assert_batch_rejected(
        |batch, _| batch.quality_protocol_version = protocol::VERSION + 1,
        StatusCode::UNPROCESSABLE_ENTITY,
    )
    .await;
    assert_batch_rejected(
        |batch, _| batch.stream_id = "short".to_owned(),
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_batch_rejected(|batch, _| batch.sequence = 0, StatusCode::BAD_REQUEST).await;
    assert_batch_rejected(|batch, _| batch.boot_id.clear(), StatusCode::BAD_REQUEST).await;
    assert_batch_rejected(
        |batch, _| batch.boot_id = "x".repeat(129),
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_batch_rejected(
        |batch, now| batch.sent_at_unix_ms = now + 400_000,
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_batch_rejected(
        |batch, now| batch.sent_at_unix_ms = now.saturating_sub(86_400_001),
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_batch_rejected(
        |batch, _| batch.observations = vec![QualityObservation::default(); 513],
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_batch_rejected(
        |batch, _| {
            let observation = batch.observations.first_mut().unwrap();
            observation.observed_at_ms = unix_time_ms() + 400_000;
        },
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_batch_rejected(
        |batch, _| batch.observations[0].family = "ipv5".to_owned(),
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_batch_rejected(
        |batch, _| batch.observations[0].path = "bad/path".to_owned(),
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_batch_rejected(
        |batch, _| batch.observations[0].client_id = "c".repeat(129),
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_batch_rejected(
        |batch, _| batch.observations[0].grant_id = "g".repeat(65),
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_batch_rejected(
        |batch, _| batch.observations[0].quality_flow_id = "f".repeat(129),
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_batch_rejected(
        |batch, _| {
            let metrics = batch.observations[0].metrics.as_mut().unwrap();
            metrics.successes = metrics.attempts + 1;
        },
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_batch_rejected(
        |batch, _| {
            let metrics = batch.observations[0].metrics.as_mut().unwrap();
            metrics.histogram.clear();
        },
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_batch_rejected(
        |batch, _| {
            let metrics = batch.observations[0].metrics.as_mut().unwrap();
            metrics.latency_min_us = metrics.latency_max_us + 1;
        },
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_batch_rejected(
        |batch, _| batch.observations[0].metrics = None,
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_batch_rejected(
        |batch, _| {
            let Some(Detail::Active(active)) = batch.observations[0].detail.as_mut() else {
                unreachable!();
            };
            active.address = "not-an-ip".to_owned();
        },
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_batch_rejected(
        |batch, _| {
            let Some(Detail::Active(active)) = batch.observations[0].detail.as_mut() else {
                unreachable!();
            };
            active.total_us = Some(60_000_001);
        },
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_batch_rejected(
        |batch, _| {
            let Some(Detail::Active(active)) = batch.observations[0].detail.as_mut() else {
                unreachable!();
            };
            active.method = "udp".to_owned();
        },
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_batch_rejected(
        |batch, _| {
            let Some(Detail::Active(active)) = batch.observations[0].detail.as_mut() else {
                unreachable!();
            };
            active.outcome = "bogus".to_owned();
        },
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_batch_rejected(
        |batch, _| {
            let Some(Detail::Active(active)) = batch.observations[0].detail.as_mut() else {
                unreachable!();
            };
            active.status_code = Some(99);
        },
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_batch_rejected(
        |batch, _| {
            let Some(Detail::Active(active)) = batch.observations[0].detail.as_mut() else {
                unreachable!();
            };
            active.status_code = Some(600);
        },
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_batch_rejected(
        |batch, _| {
            let Some(Detail::Active(active)) = batch.observations[0].detail.as_mut() else {
                unreachable!();
            };
            active.method = "tcp".to_owned();
        },
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_batch_rejected(
        |batch, _| {
            let Some(Detail::Active(active)) = batch.observations[0].detail.as_mut() else {
                unreachable!();
            };
            active.method = "dns".to_owned();
            active.status_code = Some(4096);
        },
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_batch_rejected(
        |batch, _| {
            batch.observations[0].detail = Some(Detail::Tcp(TcpQualityWindow {
                retransmitted: 2,
                segments: 1,
                ..Default::default()
            }));
        },
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_batch_rejected(
        |batch, _| {
            batch.observations[0].detail = Some(Detail::Dns(DnsQualityWindow {
                scope: "wan".to_owned(),
                rcode: 4096,
            }));
        },
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_batch_rejected(
        |batch, _| {
            batch.observations[0].detail = Some(Detail::Interface(InterfaceWindow {
                ifindex: 0,
                ..Default::default()
            }));
        },
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_batch_rejected(
        |batch, _| {
            batch.observations[0].detail = Some(Detail::Coverage(QualityCoverage {
                rate_drops: u64::MAX,
                pending_drops: 1,
                ..Default::default()
            }));
        },
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_batch_rejected(
        |batch, _| {
            batch.observations[0].detail = Some(Detail::Coverage(QualityCoverage {
                reasons: vec!["bad/reason".to_owned()],
                ..Default::default()
            }));
        },
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_batch_rejected(
        |batch, _| {
            batch.observations[0].detail = Some(Detail::Attribution(AttributionRevision {
                first_seen_ns: 1,
                flow_key: vec![0; 31],
                generation: 0,
            }));
        },
        StatusCode::BAD_REQUEST,
    )
    .await;
}

#[tokio::test]
async fn ingest_filters_pro_depth_and_forged_grants_without_signed_entitlement() {
    let (_state, public, enrollment, internal) = enrolled_with_session().await;
    put_config(&internal, &active_settings(1_000, 2_000)).await;
    let now = unix_time_ms();
    let (from, to) = window(now);
    let mut batch = basic_batch(&enrollment.gateway_id, 1, now);
    batch.observations = vec![
        active_observation(now),
        QualityObservation {
            observed_at_ms: now,
            path: "wan".to_owned(),
            family: "ipv4".to_owned(),
            client_id: "client-1".to_owned(),
            quality_flow_id: String::new(),
            grant_id: String::new(),
            metrics: None,
            detail: Some(Detail::Tcp(TcpQualityWindow {
                retransmitted: 2,
                segments: 10,
                direction: "upload".to_owned(),
                deep: true,
                ..Default::default()
            })),
        },
        QualityObservation {
            observed_at_ms: now,
            path: "wan".to_owned(),
            family: "ipv4".to_owned(),
            client_id: "client-1".to_owned(),
            quality_flow_id: String::new(),
            grant_id: String::new(),
            metrics: None,
            detail: Some(Detail::Tcp(TcpQualityWindow {
                retransmitted: 3,
                segments: 10,
                direction: "download".to_owned(),
                ..Default::default()
            })),
        },
        QualityObservation {
            observed_at_ms: now,
            path: "wan".to_owned(),
            family: "ipv4".to_owned(),
            client_id: "client-1".to_owned(),
            quality_flow_id: String::new(),
            grant_id: "forged-grant".to_owned(),
            metrics: None,
            detail: Some(Detail::Dns(DnsQualityWindow {
                scope: "wan".to_owned(),
                rcode: 0,
            })),
        },
        QualityObservation {
            observed_at_ms: now,
            path: "wan".to_owned(),
            family: "ipv4".to_owned(),
            client_id: "client-1".to_owned(),
            quality_flow_id: "flow-attributed".to_owned(),
            grant_id: "forged-grant".to_owned(),
            metrics: None,
            detail: Some(Detail::Attribution(AttributionRevision {
                first_seen_ns: 1,
                flow_key: vec![7; 32],
                generation: 0,
            })),
        },
    ];
    let ack = decode_ack(
        public
            .oneshot(ingest_request(&batch, Some(&enrollment.agent_token)))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(ack.sequence, 1);
    assert_eq!(ack.license_filtered, 4);

    let (status, overview) = get_internal(
        &internal,
        &format!("/internal/quality/overview?from_ms={from}&to_ms={to}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(overview["data"]["attempts"], 4);
    assert_eq!(overview["data"]["successes"], 3);
    assert!(overview["data"]["retransmission_pct"].is_null());
}

#[tokio::test]
async fn quality_queries_enforce_scope_validation_and_pro_boundaries() {
    let (_state, public, enrollment, internal) = enrolled_with_session().await;
    put_config(&internal, &active_settings(1_000, 2_000)).await;
    let now = unix_time_ms();
    let (from, to) = window(now);
    let mut batch = basic_batch(&enrollment.gateway_id, 1, now);
    batch.observations.push(QualityObservation {
        observed_at_ms: now,
        path: "wan".to_owned(),
        family: "ipv4".to_owned(),
        client_id: "client-1".to_owned(),
        quality_flow_id: "flow-basic".to_owned(),
        grant_id: String::new(),
        metrics: None,
        detail: Some(Detail::Tcp(TcpQualityWindow {
            direction: "upload".to_owned(),
            ..Default::default()
        })),
    });
    let _ack = decode_ack(
        public
            .clone()
            .oneshot(ingest_request(&batch, Some(&enrollment.agent_token)))
            .await
            .unwrap(),
    )
    .await;
    // Removing the target does not erase measurements accepted while it existed.
    put_config(&internal, &protocol::defaults()).await;
    let synced = apply_default_sync(&public, &internal, &enrollment).await;
    assert!(synced.grant.is_none());

    let (status, status_body) = get_internal(&internal, "/internal/quality/status").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(status_body["data"]["gateway_id"], enrollment.gateway_id);
    assert_eq!(status_body["data"]["pro"], false);
    assert_eq!(status_body["data"]["status"], "healthy");
    assert!(status_body["data"]["last_seen_ms"].as_u64().is_some());
    assert_eq!(status_body["data"]["storage_bytes"], 0);
    assert_eq!(status_body["data"]["physical_bytes"], 0);
    assert_eq!(status_body["data"]["wal_bytes"], 0);
    assert!(status_body["data"]["retained_days"].as_f64().is_some());
    assert!(status_body["data"]["sampling_level"].is_null());
    assert!(status_body["data"]["attribution_pending"].is_null());
    assert!(status_body["data"]["rule_lag_ms"].is_null());
    assert_eq!(status_body["data"]["reason_codes"], json!([]));

    let query = format!("from_ms={from}&to_ms={to}");
    let (status, overview) =
        get_internal(&internal, &format!("/internal/quality/overview?{query}")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(overview["data"]["attempts"], 4);
    assert_eq!(overview["data"]["successes"], 3);
    assert_eq!(overview["data"]["timeouts"], 1);
    assert!((overview["data"]["latency_ms"].as_f64().unwrap() - 4.0).abs() < 1e-9);
    assert!((overview["data"]["jitter_ms"].as_f64().unwrap() - 0.25).abs() < 1e-9);
    assert!((overview["data"]["availability_pct"].as_f64().unwrap() - 75.0).abs() < 1e-9);
    assert!((overview["data"]["coverage_pct"].as_f64().unwrap() - 80.0).abs() < 1e-9);
    assert!(overview["data"]["loss_pct"].is_null());

    let (status, series) =
        get_internal(&internal, &format!("/internal/quality/series?{query}")).await;
    assert_eq!(status, StatusCode::OK);
    let points = series["data"]["points"].as_array().unwrap();
    assert!(!points.is_empty());
    assert_eq!(points[0]["attempts"], 4);

    let (status, targets) =
        get_internal(&internal, &format!("/internal/quality/targets?{query}")).await;
    assert_eq!(status, StatusCode::OK);
    let items = targets["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], "target-1");
    assert_eq!(items[0]["method"], "https");
    assert_eq!(items[0]["family"], "ipv4");
    assert_eq!(items[0]["path"], "wan");

    let (status, grouped) = get_internal(
        &internal,
        &format!("/internal/quality/targets?{query}&group_by=latest"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(grouped["data"]["items"][0]["method"], "https");

    let (status, clients) = get_internal(
        &internal,
        &format!("/internal/quality/clients/client-1?{query}&group_by=id"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let items = clients["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], "client-1");

    let (status, interfaces) =
        get_internal(&internal, &format!("/internal/quality/interfaces?{query}")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(interfaces["data"]["items"].as_array().unwrap().is_empty());
    let (status, _) = get_internal(
        &internal,
        &format!("/internal/quality/interfaces?{query}&group_by=source&path=wan"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let response = internal
        .clone()
        .oneshot(internal_get(
            &format!(
                "/internal/quality/targets?{query}&gateway_id={}",
                enrollment.gateway_id
            ),
            Some(SESSION_TOKEN),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    for uri in [
        "/internal/quality/applications".to_owned(),
        "/internal/quality/events".to_owned(),
        format!("/internal/quality/overview?{query}&application_id=app-1"),
        format!("/internal/quality/applications/app-1?{query}"),
        format!("/internal/quality/clients?{query}&application_id=app-1"),
    ] {
        let response = internal
            .clone()
            .oneshot(internal_get(&uri, Some(SESSION_TOKEN)))
            .await
            .unwrap();
        assert_failure(response, StatusCode::FORBIDDEN, "quality_pro_required").await;
    }

    let invalid_uris = [
        format!("/internal/quality/overview?{query}&unknown=1"),
        format!("/internal/quality/overview?from_ms=bad&to_ms={to}"),
        format!("/internal/quality/overview?from_ms={to}&to_ms={to}"),
        format!(
            "/internal/quality/overview?from_ms={}&to_ms={}",
            now.saturating_sub(90 * 86_400_000 + 1_000),
            now.saturating_add(60_000)
        ),
        format!(
            "/internal/quality/overview?from_ms={from}&to_ms={}",
            now.saturating_add(400_000)
        ),
        format!("/internal/quality/clients?{query}&limit=0"),
        format!("/internal/quality/clients?{query}&limit=101"),
        format!("/internal/quality/clients?{query}&page=0"),
        format!("/internal/quality/clients?{query}&group_by=method"),
        format!("/internal/quality/targets?{query}&group_by=id"),
        format!("/internal/quality/targets?{query}&measurements=active"),
        format!("/internal/quality/overview?{query}&measurements=unknown"),
        format!("/internal/quality/series?{query}&points=721"),
        format!(
            "/internal/quality/overview?{query}&method={}",
            "m".repeat(257)
        ),
    ];
    for uri in invalid_uris {
        let response = internal
            .clone()
            .oneshot(internal_get(&uri, Some(SESSION_TOKEN)))
            .await
            .unwrap();
        assert_failure(response, StatusCode::BAD_REQUEST, "invalid_quality_request").await;
    }

    for uri in [
        "/internal/quality/not-a-resource",
        "/internal/quality/not-a-resource/id",
    ] {
        let response = internal
            .clone()
            .oneshot(internal_get(uri, Some(SESSION_TOKEN)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
}

#[tokio::test]
async fn sampling_level_accepts_zero_through_six_records_absence_and_rejects_seven() {
    let (_state, public, enrollment, internal) = enrolled_with_session().await;
    apply_default_sync(&public, &internal, &enrollment).await;
    let now = unix_time_ms();
    let mut sequence = 0_u64;
    for level in 0..=6_u32 {
        sequence += 1;
        let mut batch = basic_batch(&enrollment.gateway_id, sequence, now);
        batch.health = Some(QualityHealth {
            dropped_windows: 0,
            reasons: Vec::new(),
            sampling_level: Some(level),
        });
        let ack = decode_ack(
            public
                .clone()
                .oneshot(ingest_request(&batch, Some(&enrollment.agent_token)))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(ack.sequence, sequence);
        let (status, body) = get_internal(&internal, "/internal/quality/status").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"]["sampling_level"], level, "level {level}");
        assert_eq!(body["data"]["status"], "healthy");
    }

    sequence += 1;
    let mut legacy = basic_batch(&enrollment.gateway_id, sequence, now);
    legacy.health = Some(QualityHealth {
        dropped_windows: 0,
        reasons: Vec::new(),
        sampling_level: None,
    });
    let ack = decode_ack(
        public
            .clone()
            .oneshot(ingest_request(&legacy, Some(&enrollment.agent_token)))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(ack.sequence, sequence);
    let (status, body) = get_internal(&internal, "/internal/quality/status").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["data"]["sampling_level"].is_null());

    let mut rejected = basic_batch(&enrollment.gateway_id, sequence + 1, now);
    rejected.health = Some(QualityHealth {
        dropped_windows: 0,
        reasons: Vec::new(),
        sampling_level: Some(7),
    });
    let response = public
        .oneshot(ingest_request(&rejected, Some(&enrollment.agent_token)))
        .await
        .unwrap();
    assert_failure(response, StatusCode::BAD_REQUEST, "invalid_quality_request").await;
    let (status, body) = get_internal(&internal, "/internal/quality/status").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["data"]["sampling_level"].is_null());
}

#[tokio::test]
async fn status_reports_storage_wal_retention_attribution_and_rule_lag() {
    let dir = tempfile::tempdir().unwrap();
    let (state, public, enrollment, internal) =
        enrolled_with_quality_path(&dir.path().join("quality.sqlite3")).await;
    let _license = publish_pro_license(&state);
    apply_default_sync(&public, &internal, &enrollment).await;
    let now = unix_time_ms();
    let mut batch = basic_batch(&enrollment.gateway_id, 1, now);
    batch.health = Some(QualityHealth {
        dropped_windows: 0,
        reasons: Vec::new(),
        sampling_level: Some(2),
    });
    decode_ack(
        public
            .clone()
            .oneshot(ingest_request(&batch, Some(&enrollment.agent_token)))
            .await
            .unwrap(),
    )
    .await;

    let old_at = now.saturating_sub(2 * 86_400_000);
    let now_sec = i64::try_from(now / 1000).unwrap();
    let aligned = now_sec / 10 * 10;
    let pending_bucket = aligned - 30;
    {
        let guard = state.quality.store.lock().unwrap();
        let db = guard.as_ref().unwrap().connection();
        db.execute(
            "INSERT INTO quality_bucket(gateway_id,dimension,deep,width_ms,at_ms,id,method,family,path,stats,latest_observed_at,ingested_at)
             VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            rusqlite::params![
                enrollment.gateway_id,
                "target",
                0_i64,
                10_000_i64,
                old_at as i64,
                "old-target",
                "https",
                "ipv4",
                "wan",
                "{}",
                old_at as i64,
                old_at as i64
            ],
        )
        .unwrap();
        for (gateway, flow, application, size) in [
            (
                enrollment.gateway_id.as_str(),
                "flow-pending-1",
                "unattributed",
                100_i64,
            ),
            (
                enrollment.gateway_id.as_str(),
                "flow-pending-2",
                "app-1",
                100_i64,
            ),
            ("other-gateway", "flow-pending-3", "unattributed", 100_i64),
        ] {
            db.execute(
                "INSERT INTO quality_attribution_pending(gateway_id,stream_id,quality_flow_id,sequence,ordinal,observed_at,evidence_order,client_id,application_id,contribution,size_bytes)
                 VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                rusqlite::params![
                    gateway,
                    STREAM_ID,
                    flow,
                    vec![0_u8; 8],
                    0_i64,
                    now as i64,
                    vec![0_u8; 8],
                    "",
                    application,
                    "{}",
                    size
                ],
            )
            .unwrap();
        }
        for (gateway, sequence, ordinal, bucket, pending) in [
            (
                enrollment.gateway_id.as_str(),
                "1",
                0_i64,
                pending_bucket,
                1_i64,
            ),
            (
                enrollment.gateway_id.as_str(),
                "2",
                1_i64,
                aligned - 60,
                0_i64,
            ),
            ("other-gateway", "3", 2_i64, aligned - 50, 1_i64),
        ] {
            db.execute(
                "INSERT INTO congestion_input(gateway,stream,seq,ordinal,bucket,path,family,pending)
                 VALUES(?,?,?,?,?,?,?,?)",
                rusqlite::params![
                    gateway, STREAM_ID, sequence, ordinal, bucket, "wan", "ipv4", pending
                ],
            )
            .unwrap();
        }
    }

    let before_ms = unix_time_ms();
    let before_sec = i64::try_from(before_ms / 1000).unwrap();
    let (status, body) = get_internal(&internal, "/internal/quality/status").await;
    let after_ms = unix_time_ms();
    let after_sec = i64::try_from(after_ms / 1000).unwrap();
    assert_eq!(status, StatusCode::OK);
    let data = &body["data"];
    assert_eq!(data["pro"], true);
    assert_eq!(data["status"], "healthy");
    assert_eq!(data["sampling_level"], 2);
    assert_eq!(data["attribution_pending"], 1);
    let lag = data["rule_lag_ms"].as_u64().unwrap();
    let min_lag = u64::try_from(before_sec.saturating_sub(pending_bucket + 10)).unwrap() * 1000;
    let max_lag = u64::try_from(after_sec.saturating_sub(pending_bucket + 10)).unwrap() * 1000;
    assert!(
        min_lag <= lag && lag <= max_lag,
        "rule_lag_ms={lag} expected {min_lag}..={max_lag}"
    );
    let retained = data["retained_days"].as_f64().unwrap();
    let min_days = (before_ms.saturating_sub(old_at) as f64) / 86_400_000.0;
    let max_days = (after_ms.saturating_sub(old_at) as f64) / 86_400_000.0;
    assert!(
        min_days <= retained && retained <= max_days,
        "retained_days={retained} expected {min_days}..={max_days}"
    );
    let (physical, wal) = {
        let guard = state.quality.store.lock().unwrap();
        let store = guard.as_ref().unwrap();
        (store.physical_bytes().unwrap(), store.wal_bytes().unwrap())
    };
    assert!(physical > 0);
    assert!(wal > 0);
    assert_eq!(data["physical_bytes"], physical);
    assert_eq!(data["storage_bytes"], physical);
    assert_eq!(data["wal_bytes"], wal);
}

#[tokio::test]
async fn congestion_and_event_detail_enforce_pro_scope_cursor_retention_and_gateway_isolation() {
    let (state, public, enrollment, internal) = enrolled_with_session().await;
    put_config(&internal, &active_settings(1_000, 2_000)).await;
    let now = unix_time_ms();
    let now_sec = i64::try_from(now / 1000).unwrap();
    insert_congestion_event(
        &state,
        &enrollment.gateway_id,
        "event-recent",
        "closed",
        now_sec - 7_200,
        now_sec - 1_800,
    );
    insert_congestion_event(
        &state,
        &enrollment.gateway_id,
        "event-old",
        "closed",
        now_sec - 3 * 86_400,
        now_sec - 2 * 86_400,
    );
    insert_congestion_event(
        &state,
        "other-gateway",
        "event-other",
        "open",
        now_sec - 3_600,
        now_sec - 60,
    );
    let (from, to) = window(now);
    let query = format!("from_ms={from}&to_ms={to}");

    for uri in [
        format!("/internal/quality/congestion?{query}"),
        format!("/internal/quality/events?{query}"),
        "/internal/quality/events/event-recent".to_owned(),
    ] {
        let response = internal
            .clone()
            .oneshot(internal_get(&uri, Some(SESSION_TOKEN)))
            .await
            .unwrap();
        assert_failure(response, StatusCode::FORBIDDEN, "quality_pro_required").await;
    }

    let _license = publish_pro_license(&state);
    let batch = basic_batch(&enrollment.gateway_id, 1, now);
    decode_ack(
        public
            .oneshot(ingest_request(&batch, Some(&enrollment.agent_token)))
            .await
            .unwrap(),
    )
    .await;

    let (status, series) =
        get_internal(&internal, &format!("/internal/quality/series?{query}")).await;
    assert_eq!(status, StatusCode::OK);
    let (status, congestion) =
        get_internal(&internal, &format!("/internal/quality/congestion?{query}")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(congestion["data"], series["data"]);
    assert!(
        congestion["data"]["points"]
            .as_array()
            .is_some_and(|points| !points.is_empty())
    );

    for cursor in [
        "bad",
        "abc:event-recent",
        "-1:event-recent",
        "123:",
        "123:bad%2Fid",
    ] {
        let uri = format!("/internal/quality/events?cursor={cursor}");
        let response = internal
            .clone()
            .oneshot(internal_get(&uri, Some(SESSION_TOKEN)))
            .await
            .unwrap();
        assert_failure(response, StatusCode::BAD_REQUEST, "invalid_quality_request").await;
    }

    let (status, list) =
        get_internal(&internal, &format!("/internal/quality/events?{query}")).await;
    assert_eq!(status, StatusCode::OK);
    let items = list["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], "event-recent");

    let (status, recent) = get_internal(&internal, "/internal/quality/events/event-recent").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(recent["data"]["id"], "event-recent");
    assert_eq!(recent["data"]["state"], "closed");
    assert!(recent["data"].get("items").is_none());

    let (status, old) = get_internal(&internal, "/internal/quality/events/event-old").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(old["data"]["id"], "event-old");
    assert_eq!(old["data"]["started_at_ms"], (now_sec - 3 * 86_400) * 1000);
    assert_eq!(old["data"]["ended_at_ms"], (now_sec - 2 * 86_400) * 1000);

    for missing in ["event-missing", "event-other"] {
        let response = internal
            .clone()
            .oneshot(internal_get(
                &format!("/internal/quality/events/{missing}"),
                Some(SESSION_TOKEN),
            ))
            .await
            .unwrap();
        assert_failure(response, StatusCode::NOT_FOUND, "quality_event_not_found").await;
    }
}

#[tokio::test]
async fn status_reports_queue_health_once_per_committed_batch_without_retry_duplicates() {
    let (_state, public, enrollment, internal) = enrolled_with_session().await;
    apply_default_sync(&public, &internal, &enrollment).await;

    let (status, initial) = get_internal(&internal, "/internal/quality/status").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(initial["data"]["status"], "healthy");
    assert_eq!(initial["data"]["reason_codes"], json!([]));
    assert!(initial["data"]["dropped_windows"].is_null());
    assert!(initial["data"]["last_report_ms"].is_null());

    let mut batch = basic_batch(&enrollment.gateway_id, 1, unix_time_ms());
    batch.health = Some(QualityHealth {
        dropped_windows: 3,
        reasons: vec![
            "event_drop".to_owned(),
            "event_drop".to_owned(),
            "bad reason!".to_owned(),
        ],
        sampling_level: None,
    });
    let before = unix_time_ms();
    let ack = decode_ack(
        public
            .clone()
            .oneshot(ingest_request(&batch, Some(&enrollment.agent_token)))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(ack.sequence, 1);
    let after = unix_time_ms();

    let (status, reported) = get_internal(&internal, "/internal/quality/status").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(reported["data"]["status"], "partial");
    assert_eq!(reported["data"]["dropped_windows"], 3);
    assert_eq!(
        reported["data"]["reason_codes"],
        json!(["queue_drop", "event_drop"])
    );
    let reported_at = reported["data"]["last_report_ms"].as_u64().unwrap();
    assert!(
        (before..=after).contains(&reported_at),
        "last_report_ms={reported_at} before={before} after={after}"
    );

    std::thread::sleep(std::time::Duration::from_millis(5));
    let replay = decode_ack(
        public
            .clone()
            .oneshot(ingest_request(&batch, Some(&enrollment.agent_token)))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(replay, ack);
    let (status, replayed) = get_internal(&internal, "/internal/quality/status").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replayed["data"]["status"], "partial");
    assert_eq!(replayed["data"]["dropped_windows"], 3);
    assert_eq!(
        replayed["data"]["reason_codes"],
        json!(["queue_drop", "event_drop"])
    );
    assert_eq!(
        replayed["data"]["last_report_ms"],
        reported["data"]["last_report_ms"]
    );

    let mut conflicting = batch.clone();
    conflicting.sent_at_unix_ms = conflicting.sent_at_unix_ms.saturating_add(1);
    conflicting.health = Some(QualityHealth {
        dropped_windows: 9,
        reasons: vec!["late_drop".to_owned()],
        sampling_level: None,
    });
    let response = public
        .clone()
        .oneshot(ingest_request(&conflicting, Some(&enrollment.agent_token)))
        .await
        .unwrap();
    assert_failure(response, StatusCode::CONFLICT, "quality_sequence_conflict").await;
    let (status, unchanged) = get_internal(&internal, "/internal/quality/status").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(unchanged["data"]["status"], "partial");
    assert_eq!(unchanged["data"]["dropped_windows"], 3);
    assert_eq!(
        unchanged["data"]["reason_codes"],
        json!(["queue_drop", "event_drop"])
    );
    assert_eq!(
        unchanged["data"]["last_report_ms"],
        reported["data"]["last_report_ms"]
    );

    std::thread::sleep(std::time::Duration::from_millis(5));
    let mut next = basic_batch(&enrollment.gateway_id, 2, unix_time_ms());
    next.health = Some(QualityHealth {
        dropped_windows: 5,
        reasons: Vec::new(),
        sampling_level: None,
    });
    let next_ack = decode_ack(
        public
            .clone()
            .oneshot(ingest_request(&next, Some(&enrollment.agent_token)))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(next_ack.sequence, 2);
    let (status, updated) = get_internal(&internal, "/internal/quality/status").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(updated["data"]["status"], "partial");
    assert_eq!(updated["data"]["dropped_windows"], 5);
    assert_eq!(updated["data"]["reason_codes"], json!(["queue_drop"]));
    let updated_at = updated["data"]["last_report_ms"].as_u64().unwrap();
    assert!(updated_at > reported_at);

    let mut cleared = basic_batch(&enrollment.gateway_id, 3, unix_time_ms());
    cleared.health = Some(QualityHealth {
        dropped_windows: 0,
        reasons: Vec::new(),
        sampling_level: None,
    });
    let cleared_ack = decode_ack(
        public
            .clone()
            .oneshot(ingest_request(&cleared, Some(&enrollment.agent_token)))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(cleared_ack.sequence, 3);
    let (status, healthy) = get_internal(&internal, "/internal/quality/status").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(healthy["data"]["status"], "healthy");
    assert_eq!(healthy["data"]["dropped_windows"], 0);
    assert_eq!(healthy["data"]["reason_codes"], json!([]));
}

#[tokio::test]
async fn queue_health_is_isolated_by_stream_and_not_inherited_after_reestablishment() {
    let (_state, public, enrollment, internal) = enrolled_with_session().await;
    const OTHER_STREAM: &str = "fedcba9876543210fedcba9876543210";

    sync_stream(&public, &internal, &enrollment, STREAM_ID).await;
    let mut first = basic_batch(&enrollment.gateway_id, 1, unix_time_ms());
    first.health = Some(QualityHealth {
        dropped_windows: 4,
        reasons: vec!["event_drop".to_owned()],
        sampling_level: None,
    });
    decode_ack(
        public
            .clone()
            .oneshot(ingest_request(&first, Some(&enrollment.agent_token)))
            .await
            .unwrap(),
    )
    .await;
    let (status, original) = get_internal(&internal, "/internal/quality/status").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(original["data"]["status"], "partial");
    assert_eq!(original["data"]["dropped_windows"], 4);
    assert_eq!(
        original["data"]["reason_codes"],
        json!(["queue_drop", "event_drop"])
    );
    let original_report = original["data"]["last_report_ms"].clone();
    assert!(original_report.as_u64().is_some());

    std::thread::sleep(std::time::Duration::from_millis(5));
    let mut other = basic_batch(&enrollment.gateway_id, 1, unix_time_ms());
    other.stream_id = OTHER_STREAM.to_owned();
    other.health = Some(QualityHealth {
        dropped_windows: 0,
        reasons: Vec::new(),
        sampling_level: None,
    });
    let other_ack = decode_ack(
        public
            .clone()
            .oneshot(ingest_request(&other, Some(&enrollment.agent_token)))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(other_ack.stream_id, OTHER_STREAM);
    let (status, unchanged) = get_internal(&internal, "/internal/quality/status").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(unchanged["data"]["status"], "partial");
    assert_eq!(unchanged["data"]["dropped_windows"], 4);
    assert_eq!(
        unchanged["data"]["reason_codes"],
        json!(["queue_drop", "event_drop"])
    );
    assert_eq!(unchanged["data"]["last_report_ms"], original_report);
    assert_eq!(
        unchanged["data"]["last_seen_ms"],
        original["data"]["last_seen_ms"]
    );

    sync_stream(&public, &internal, &enrollment, OTHER_STREAM).await;
    let (status, switched) = get_internal(&internal, "/internal/quality/status").await;
    assert_eq!(status, StatusCode::OK);
    assert!(switched["data"]["dropped_windows"].is_null());
    assert!(switched["data"]["last_report_ms"].is_null());
    assert_eq!(switched["data"]["reason_codes"], json!([]));

    std::thread::sleep(std::time::Duration::from_millis(5));
    let mut fresh = basic_batch(&enrollment.gateway_id, 2, unix_time_ms());
    fresh.stream_id = OTHER_STREAM.to_owned();
    fresh.health = Some(QualityHealth {
        dropped_windows: 0,
        reasons: Vec::new(),
        sampling_level: None,
    });
    decode_ack(
        public
            .clone()
            .oneshot(ingest_request(&fresh, Some(&enrollment.agent_token)))
            .await
            .unwrap(),
    )
    .await;
    let (status, current) = get_internal(&internal, "/internal/quality/status").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(current["data"]["status"], "healthy");
    assert_eq!(current["data"]["dropped_windows"], 0);
    assert_eq!(current["data"]["reason_codes"], json!([]));
    let current_report = current["data"]["last_report_ms"].clone();
    assert!(current_report.as_u64().is_some());
    assert_ne!(current_report, original_report);

    std::thread::sleep(std::time::Duration::from_millis(5));
    let mut delayed = basic_batch(&enrollment.gateway_id, 2, unix_time_ms());
    delayed.health = Some(QualityHealth {
        dropped_windows: 7,
        reasons: vec!["event_drop".to_owned()],
        sampling_level: None,
    });
    let delayed_ack = decode_ack(
        public
            .clone()
            .oneshot(ingest_request(&delayed, Some(&enrollment.agent_token)))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(delayed_ack.stream_id, STREAM_ID);
    assert_eq!(delayed_ack.sequence, 2);
    let (status, isolated) = get_internal(&internal, "/internal/quality/status").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(isolated["data"]["status"], "healthy");
    assert_eq!(isolated["data"]["dropped_windows"], 0);
    assert_eq!(isolated["data"]["reason_codes"], json!([]));
    assert_eq!(isolated["data"]["last_report_ms"], current_report);
}

#[tokio::test]
async fn pro_grant_honors_local_locks_and_local_disabled_effective_config() {
    let (state, public, enrollment, internal) = enrolled_with_session().await;
    let _license = publish_pro_license(&state);
    let desired = pro_settings();
    put_config(&internal, &desired).await;
    let snapshot = current_config(&internal).await;
    assert_eq!(snapshot, desired);

    let request = sync_request_with(
        &enrollment,
        STREAM_ID,
        &[
            "deep",
            "retransmission",
            "local_enabled",
            "local_deep",
            "local_retransmission",
            "local_congestion",
        ],
        &[
            "enabled",
            "deep_enabled",
            "retransmission_enabled",
            "congestion_enabled",
        ],
        config_ack(&desired, "local_disabled", &desired),
    );
    let synced = send_quality_sync(&public, &enrollment, &request).await;
    let grant = synced
        .grant
        .expect("locked local features must still receive a Pro grant under local_disabled");
    assert_eq!(grant.generation, state.license.quality_access().unwrap().1);
    assert_eq!(
        grant.allowed_features,
        vec!["deep", "retransmission", "congestion"]
    );
    assert!(grant.ttl_ms > 0 && grant.ttl_ms <= 300_000);
    assert!(protocol::valid_id(&grant.grant_id));

    let (status, config) = get_internal(&internal, "/internal/quality/config").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(config["data"]["ack_status"], "local_disabled");
    assert_eq!(config["data"]["effective"], json!(desired));
    let effective = {
        let guard = state.quality.store.lock().unwrap();
        let store = guard.as_ref().unwrap();
        crate::quality::config::effective_config(store.connection(), &enrollment.gateway_id)
            .unwrap()
    };
    assert_eq!(
        effective, desired,
        "effective config must retain the local_disabled ACK settings"
    );

    let unlocked = sync_request_with(
        &enrollment,
        "fedcba9876543210fedcba9876543210",
        &[
            "deep",
            "retransmission",
            "local_deep",
            "local_retransmission",
            "local_congestion",
        ],
        &[],
        config_ack(&desired, "local_disabled", &desired),
    );
    let synced = send_quality_sync(&public, &enrollment, &unlocked).await;
    assert!(
        synced.grant.is_none(),
        "local_disabled without local locks must not grant remote Pro features"
    );
}

#[tokio::test]
async fn pro_grant_gates_deep_and_retransmission_on_capabilities_and_local_intent() {
    let (state, public, enrollment, internal) = enrolled_with_session().await;
    let _license = publish_pro_license(&state);
    let desired = deep_settings();
    put_config(&internal, &desired).await;
    let snapshot = current_config(&internal).await;
    assert_eq!(snapshot, desired);

    let cases = vec![
        (
            &["local_deep", "local_retransmission"][..],
            &["deep_enabled", "retransmission_enabled"][..],
            vec![],
        ),
        (
            &["deep", "local_deep", "local_retransmission"][..],
            &["deep_enabled", "retransmission_enabled"][..],
            vec!["deep"],
        ),
        (
            &["deep", "retransmission"][..],
            &["deep_enabled", "retransmission_enabled"][..],
            vec![],
        ),
        (
            &[
                "deep",
                "retransmission",
                "local_deep",
                "local_retransmission",
            ][..],
            &["deep_enabled", "retransmission_enabled"][..],
            vec!["deep", "retransmission"],
        ),
        (&["deep"][..], &[][..], vec!["deep"]),
        (&["retransmission"][..], &[][..], vec![]),
    ];
    for (index, (capabilities, locked, expected)) in cases.into_iter().enumerate() {
        let stream_id = format!("{:032x}", index + 1);
        let request = sync_request_with(
            &enrollment,
            &stream_id,
            capabilities,
            locked,
            config_ack(&desired, "partial", &desired),
        );
        let synced = send_quality_sync(&public, &enrollment, &request).await;
        let actual = synced
            .grant
            .map(|grant| grant.allowed_features)
            .unwrap_or_default();
        let expected: Vec<String> = expected.into_iter().map(str::to_owned).collect();
        assert_eq!(
            actual, expected,
            "case {index}: capabilities={capabilities:?} locked={locked:?}"
        );
    }
}

#[tokio::test]
async fn pro_grant_generation_is_monotonic_across_collector_restart_and_discards_old_grant() {
    let dir = tempfile::tempdir().unwrap();
    let control_path = dir.path().join("netqmon.db");
    let quality_path = dir.path().join("quality.sqlite3");

    let mut state = CollectorState::open(ENROLLMENT_TOKEN, &control_path).unwrap();
    state.quality = super::QualityService::open(&quality_path);
    let public = production_deadline_public_router(state.clone());
    let response = public.clone().oneshot(enrollment_request()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 4096).await.unwrap();
    let enrollment = EnrollResponse::decode(body.as_ref()).unwrap();
    seed_session(&state);
    let internal = crate::internal_router(state.clone());
    let _license = publish_pro_license(&state);
    let desired = deep_settings();
    put_config(&internal, &desired).await;
    let snapshot = current_config(&internal).await;
    let request = sync_request_with(
        &enrollment,
        STREAM_ID,
        &["deep"],
        &[],
        config_ack(&snapshot, "applied", &desired),
    );
    let first = send_quality_sync(&public, &enrollment, &request).await;
    let old_grant = first.grant.expect("initial Pro deep grant expected");
    assert!(old_grant.generation > 0);
    assert_eq!(old_grant.allowed_features, vec!["deep"]);

    let now = unix_time_ms();
    let mut batch = basic_batch(&enrollment.gateway_id, 1, now);
    batch.observations = vec![tcp_observation(
        now,
        &old_grant.grant_id,
        "client-1",
        true,
        0,
        0,
        Some(valid_metrics()),
    )];
    let before_restart = decode_ack(
        public
            .clone()
            .oneshot(ingest_request(&batch, Some(&enrollment.agent_token)))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(before_restart.sequence, 1);
    assert_eq!(before_restart.license_filtered, 0);

    drop(internal);
    drop(public);
    drop(state);

    let mut restarted = CollectorState::open(ENROLLMENT_TOKEN, &control_path).unwrap();
    restarted.quality = super::QualityService::open(&quality_path);
    let _license = publish_pro_license(&restarted);
    let public = production_deadline_public_router(restarted.clone());
    let internal = crate::internal_router(restarted.clone());
    let persisted = current_config(&internal).await;
    assert_eq!(persisted, desired);

    let synced = send_quality_sync(&public, &enrollment, &request).await;
    let new_grant = synced.grant.expect("restart must mint a new Pro grant");
    assert_ne!(new_grant.grant_id, old_grant.grant_id);
    assert!(
        new_grant.generation > old_grant.generation,
        "wire generation must increase across restart: old={} new={}",
        old_grant.generation,
        new_grant.generation
    );
    assert_eq!(new_grant.allowed_features, vec!["deep"]);

    let now = unix_time_ms();
    let mut old_batch = basic_batch(&enrollment.gateway_id, 2, now);
    old_batch.observations = vec![tcp_observation(
        now,
        &old_grant.grant_id,
        "client-1",
        true,
        0,
        0,
        Some(valid_metrics()),
    )];
    let old_ack = decode_ack(
        public
            .clone()
            .oneshot(ingest_request(&old_batch, Some(&enrollment.agent_token)))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(old_ack.sequence, 2);
    assert_eq!(
        old_ack.license_filtered, 1,
        "old process-local grants must be discarded on restart"
    );

    let now = unix_time_ms();
    let mut new_batch = basic_batch(&enrollment.gateway_id, 3, now);
    new_batch.observations = vec![tcp_observation(
        now,
        &new_grant.grant_id,
        "client-1",
        true,
        0,
        0,
        Some(valid_metrics()),
    )];
    let new_ack = decode_ack(
        public
            .clone()
            .oneshot(ingest_request(&new_batch, Some(&enrollment.agent_token)))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(new_ack.sequence, 3);
    assert_eq!(new_ack.license_filtered, 0);
}

#[tokio::test]
async fn pro_grant_reuses_unchanged_grant_and_toggle_never_resurrects_old_grant() {
    let (state, public, enrollment, internal) = enrolled_with_session().await;
    let _license = publish_pro_license(&state);
    let desired = deep_settings();
    put_config(&internal, &desired).await;
    let snapshot = current_config(&internal).await;

    let request_a = sync_request_with(
        &enrollment,
        STREAM_ID,
        &["deep"],
        &[],
        config_ack(&snapshot, "applied", &desired),
    );
    let first = send_quality_sync(&public, &enrollment, &request_a)
        .await
        .grant
        .expect("first Pro deep grant expected");
    assert_eq!(first.allowed_features, vec!["deep"]);

    let reused = send_quality_sync(&public, &enrollment, &request_a)
        .await
        .grant
        .expect("unchanged sync must reuse the current grant");
    assert_eq!(reused.grant_id, first.grant_id);
    assert_eq!(reused.generation, first.generation);
    assert_eq!(reused.allowed_features, first.allowed_features);
    assert!(reused.ttl_ms > 0 && reused.ttl_ms <= first.ttl_ms);

    let request_b = sync_request_with(
        &enrollment,
        STREAM_ID,
        &["deep", "retransmission"],
        &[],
        config_ack(&snapshot, "applied", &desired),
    );
    let second = send_quality_sync(&public, &enrollment, &request_b)
        .await
        .grant
        .expect("capability change must mint a new grant");
    assert_eq!(second.allowed_features, vec!["deep", "retransmission"]);
    assert_ne!(second.grant_id, first.grant_id);
    assert!(second.generation > first.generation);

    let third = send_quality_sync(&public, &enrollment, &request_a)
        .await
        .grant
        .expect("toggling capability back must mint a new grant");
    assert_eq!(third.allowed_features, vec!["deep"]);
    assert_ne!(
        third.grant_id, first.grant_id,
        "returning to capability A must not resurrect the old A grant"
    );
    assert_ne!(third.grant_id, second.grant_id);
    assert!(
        third.generation > second.generation,
        "returning to capability A must advance past the newest generation"
    );

    let reused_third = send_quality_sync(&public, &enrollment, &request_a)
        .await
        .grant
        .expect("unchanged sync after toggle must reuse the newest grant");
    assert_eq!(reused_third.grant_id, third.grant_id);
    assert_eq!(reused_third.generation, third.generation);
}

#[tokio::test]
async fn pro_grant_is_withheld_when_generation_write_fails() {
    let (state, public, enrollment, internal) = enrolled_with_session().await;
    let _license = publish_pro_license(&state);
    let desired = deep_settings();
    put_config(&internal, &desired).await;
    let snapshot = current_config(&internal).await;
    {
        let guard = state.quality.store.lock().unwrap();
        let store = guard.as_ref().unwrap();
        store
            .connection()
            .execute_batch(
                "CREATE TRIGGER fail_grant_generation_insert
                 BEFORE INSERT ON quality_grant_generation
                 BEGIN SELECT RAISE(ABORT, 'synthetic generation write failure'); END;",
            )
            .unwrap();
    }
    let request = sync_request_with(
        &enrollment,
        STREAM_ID,
        &["deep"],
        &[],
        config_ack(&snapshot, "applied", &desired),
    );
    let synced = send_quality_sync(&public, &enrollment, &request).await;
    let response_snapshot = synced
        .snapshot
        .expect("config snapshot must still be returned");
    assert_eq!(response_snapshot.desired.as_ref(), Some(&snapshot));
    assert!(
        synced.grant.is_none(),
        "a failed generation write must not issue a grant"
    );
    assert!(
        state.quality.grants.lock().unwrap().is_empty(),
        "a failed generation write must not add a ledger grant"
    );
    let (status, config) = get_internal(&internal, "/internal/quality/config").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(config["data"]["ack_status"], "applied");
    assert_eq!(config["data"]["effective"], json!(desired));

    {
        let guard = state.quality.store.lock().unwrap();
        let store = guard.as_ref().unwrap();
        store
            .connection()
            .execute_batch("DROP TRIGGER fail_grant_generation_insert;")
            .unwrap();
    }
    let recovered = send_quality_sync(&public, &enrollment, &request)
        .await
        .grant
        .expect("sync must issue a grant once generation writes succeed");
    assert!(recovered.generation > 0);
    assert_eq!(recovered.allowed_features, vec!["deep"]);
}

#[tokio::test]
async fn pro_grant_mixed_batch_reports_license_filtered_and_commits_authorized_deep() {
    let (state, public, enrollment, internal) = enrolled_with_session().await;
    let _license = publish_pro_license(&state);
    let mut desired = deep_settings();
    desired.targets.push(valid_target("target-1"));
    put_config(&internal, &desired).await;
    let snapshot = current_config(&internal).await;
    let request = sync_request_with(
        &enrollment,
        STREAM_ID,
        &["deep"],
        &[],
        config_ack(&snapshot, "applied", &desired),
    );
    let synced = send_quality_sync(&public, &enrollment, &request).await;
    let grant = synced.grant.expect("Pro deep grant expected");
    assert_eq!(grant.allowed_features, vec!["deep"]);

    let now = unix_time_ms();
    let mut batch = basic_batch(&enrollment.gateway_id, 1, now);
    batch.observations = vec![
        QualityObservation {
            ..active_observation(now)
        },
        tcp_observation(
            now,
            &grant.grant_id,
            "client-1",
            true,
            0,
            0,
            Some(valid_metrics()),
        ),
        tcp_observation(
            now,
            &grant.grant_id,
            "client-1",
            true,
            2,
            10,
            Some(valid_metrics()),
        ),
        tcp_observation(
            now,
            "forged-grant",
            "client-1",
            true,
            0,
            0,
            Some(valid_metrics()),
        ),
        QualityObservation {
            observed_at_ms: now,
            path: "wan".to_owned(),
            family: "ipv4".to_owned(),
            client_id: "client-dns".to_owned(),
            quality_flow_id: String::new(),
            grant_id: grant.grant_id.clone(),
            metrics: None,
            detail: Some(Detail::Dns(DnsQualityWindow {
                scope: "wan".to_owned(),
                rcode: 0,
            })),
        },
    ];
    let ack = decode_ack(
        public
            .clone()
            .oneshot(ingest_request(&batch, Some(&enrollment.agent_token)))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(ack.sequence, 1);
    assert_eq!(ack.license_filtered, 2);

    let (from, to) = window(now);
    let query = format!("from_ms={from}&to_ms={to}");
    let (status, clients) = get_internal(
        &internal,
        &format!("/internal/quality/clients/client-1?{query}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let items = clients["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["attempts"], 4);
    assert_eq!(items[0]["successes"], 3);
    assert!(
        items[0]["retransmission_pct"].is_null(),
        "the retransmission observation lacking its grant feature must stay filtered"
    );
    let (status, dns) = get_internal(
        &internal,
        &format!("/internal/quality/clients/client-dns?{query}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        dns["data"]["items"].as_array().unwrap().len(),
        1,
        "a DNS observation carrying the valid grant remains authorized"
    );
}

#[tokio::test]
async fn revoking_pro_denies_history_and_same_batch_replay_does_not_resurrect() {
    let (state, public, enrollment, internal) = enrolled_with_session().await;
    let (_key, keys, installation_id) = publish_pro_license(&state);
    let mut desired = deep_settings();
    desired.targets.push(valid_target("target-1"));
    put_config(&internal, &desired).await;
    let snapshot = current_config(&internal).await;
    let request = sync_request_with(
        &enrollment,
        STREAM_ID,
        &["deep", "retransmission"],
        &[],
        config_ack(&snapshot, "applied", &desired),
    );
    let synced = send_quality_sync(&public, &enrollment, &request).await;
    let grant = synced
        .grant
        .expect("Pro deep/retransmission grant expected");
    assert_eq!(grant.allowed_features, vec!["deep", "retransmission"]);

    let now = unix_time_ms();
    let mut batch = basic_batch(&enrollment.gateway_id, 1, now);
    batch.observations = vec![
        QualityObservation {
            ..active_observation(now)
        },
        tcp_observation(
            now,
            &grant.grant_id,
            "client-1",
            true,
            1,
            10,
            Some(valid_metrics()),
        ),
        tcp_observation(
            now,
            "forged-grant",
            "client-1",
            true,
            1,
            10,
            Some(valid_metrics()),
        ),
    ];
    let original_ack = decode_ack(
        public
            .clone()
            .oneshot(ingest_request(&batch, Some(&enrollment.agent_token)))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(original_ack.sequence, 1);
    assert_eq!(original_ack.license_filtered, 1);

    let (from, to) = window(now);
    let query = format!("from_ms={from}&to_ms={to}");
    let pro_uris = [
        format!("/internal/quality/applications?{query}"),
        format!("/internal/quality/events?{query}"),
        format!("/internal/quality/overview?{query}&application_id=app-1"),
        format!("/internal/quality/applications/app-1?{query}"),
        format!("/internal/quality/clients?{query}&application_id=app-1"),
    ];
    let (status, status_body) = get_internal(&internal, "/internal/quality/status").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(status_body["data"]["pro"], true);
    for uri in &pro_uris {
        let (status, err) = get_internal(&internal, uri).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {err}");
    }
    let (status, clients) = get_internal(
        &internal,
        &format!("/internal/quality/clients/client-1?{query}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let items = clients["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["attempts"], 4);
    assert!((items[0]["retransmission_pct"].as_f64().unwrap() - 10.0).abs() < 1e-9);

    revoke_pro_license(&state, installation_id, &keys);
    let (status, status_body) = get_internal(&internal, "/internal/quality/status").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(status_body["data"]["pro"], false);
    for uri in &pro_uris {
        let response = internal
            .clone()
            .oneshot(internal_get(uri, Some(SESSION_TOKEN)))
            .await
            .unwrap();
        assert_failure(response, StatusCode::FORBIDDEN, "quality_pro_required").await;
    }
    let (status, basic_clients) = get_internal(
        &internal,
        &format!("/internal/quality/clients/client-1?{query}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        basic_clients["data"]["items"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let replay = decode_ack(
        public
            .clone()
            .oneshot(ingest_request(&batch, Some(&enrollment.agent_token)))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(replay, original_ack);
    let (status, basic) =
        get_internal(&internal, &format!("/internal/quality/overview?{query}")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(basic["data"]["attempts"], 4);
    assert!(basic["data"]["retransmission_pct"].is_null());
    for uri in &pro_uris {
        let response = internal
            .clone()
            .oneshot(internal_get(uri, Some(SESSION_TOKEN)))
            .await
            .unwrap();
        assert_failure(response, StatusCode::FORBIDDEN, "quality_pro_required").await;
    }

    let next_now = unix_time_ms();
    let mut next = basic_batch(&enrollment.gateway_id, 2, next_now);
    next.observations = vec![
        QualityObservation {
            ..active_observation(next_now)
        },
        tcp_observation(
            next_now,
            &grant.grant_id,
            "client-1",
            true,
            1,
            10,
            Some(valid_metrics()),
        ),
    ];
    let next_ack = decode_ack(
        public
            .clone()
            .oneshot(ingest_request(&next, Some(&enrollment.agent_token)))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(next_ack.sequence, 2);
    assert_eq!(
        next_ack.license_filtered, 1,
        "outstanding grants must not authorize data after revocation"
    );

    let _restored = publish_pro_license(&state);
    let (status, restored) = get_internal(&internal, &pro_uris[0]).await;
    assert_eq!(status, StatusCode::OK, "{restored}");
    let replay = decode_ack(
        public
            .clone()
            .oneshot(ingest_request(&batch, Some(&enrollment.agent_token)))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(replay, original_ack);
    let (status, clients) = get_internal(
        &internal,
        &format!("/internal/quality/clients/client-1?{query}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let items = clients["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["attempts"], 4);
    assert!((items[0]["retransmission_pct"].as_f64().unwrap() - 10.0).abs() < 1e-9);
    let (status, basic) =
        get_internal(&internal, &format!("/internal/quality/overview?{query}")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        basic["data"]["attempts"], 8,
        "only the active observation from the post-revocation batch is stored"
    );
}

#[tokio::test]
async fn invalid_quality_config_does_not_affect_traffic_or_basic_quality_ingest() {
    let (state, public, enrollment, internal) = enrolled_with_session().await;
    let mut invalid = active_settings(1_000, 2_000);
    invalid.targets[0].confirmed = false;
    let response = internal
        .clone()
        .oneshot(put_config_request(json!(invalid), Some(SESSION_TOKEN)))
        .await
        .unwrap();
    assert_failure(response, StatusCode::UNPROCESSABLE_ENTITY, "invalid_target").await;

    let invalid_sync = QualityConfigSyncRequest {
        gateway_id: enrollment.gateway_id.clone(),
        stream_id: STREAM_ID.to_owned(),
        quality_protocol_version: protocol::VERSION,
        capabilities: vec!["icmp".to_owned(); 65],
        ..Default::default()
    };
    let response = public
        .clone()
        .oneshot(sync_request(
            &invalid_sync,
            Some(&enrollment.agent_token),
            Some(QUALITY_MIME),
        ))
        .await
        .unwrap();
    assert_failure(response, StatusCode::BAD_REQUEST, "invalid_quality_request").await;

    let (status, config) = get_internal(&internal, "/internal/quality/config").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(config["data"]["desired"], json!(protocol::defaults()));

    let synced = apply_default_sync(&public, &internal, &enrollment).await;
    assert!(synced.grant.is_none());
    let now = unix_time_ms();
    let batch = basic_batch(&enrollment.gateway_id, 1, now);
    let ack = decode_ack(
        public
            .clone()
            .oneshot(ingest_request(&batch, Some(&enrollment.agent_token)))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(ack.sequence, 1);
    assert_eq!(ack.license_filtered, 0);

    let telemetry = sample_telemetry_batch(&enrollment.gateway_id, 1, now);
    let response = public
        .clone()
        .oneshot(telemetry_request(&telemetry, &enrollment.agent_token))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert_eq!(state.stats().accepted_batches, 1);
}

#[tokio::test]
async fn pro_grant_allows_buffered_window_skew_and_renewal_without_false_filtering() {
    let (state, public, enrollment, internal) = enrolled_with_session().await;
    let (_key, keys, installation_id) = publish_pro_license(&state);
    let desired = deep_settings();
    put_config(&internal, &desired).await;
    let snapshot = current_config(&internal).await;
    let request = sync_request_with(
        &enrollment,
        STREAM_ID,
        &["deep", "retransmission"],
        &[],
        config_ack(&snapshot, "applied", &desired),
    );
    let grant1 = send_quality_sync(&public, &enrollment, &request)
        .await
        .grant
        .expect("initial Pro grant expected");

    // 1. A passive window whose observed_at_ms is 15s before grant issuance (window buffering / clock skew)
    //    must be accepted, while an observation 10 minutes before issuance is still rejected.
    let now = unix_time_ms();
    let mut batch1 = basic_batch(&enrollment.gateway_id, 1, now);
    batch1.observations = vec![
        tcp_observation(
            now.saturating_sub(15_000),
            &grant1.grant_id,
            "client-skew",
            true,
            1,
            10,
            Some(valid_metrics()),
        ),
        tcp_observation(
            now.saturating_sub(600_000),
            &grant1.grant_id,
            "client-stale",
            true,
            1,
            10,
            Some(valid_metrics()),
        ),
    ];
    let ack1 = decode_ack(
        public
            .clone()
            .oneshot(ingest_request(&batch1, Some(&enrollment.agent_token)))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        ack1.license_filtered, 1,
        "15s skew must pass while 10m stale observation must stay filtered"
    );

    // 2. Simulate grant1 approaching expiry (30s left) so config sync issues a renewed grant2.
    {
        let mut ledger = state.quality.grants.lock().unwrap();
        let g = ledger.back_mut().expect("grant1 in ledger");
        g.valid_from = now.saturating_sub(240_000);
        g.until = now + 30_000;
    }
    let grant2 = send_quality_sync(&public, &enrollment, &request)
        .await
        .grant
        .expect("renewed Pro grant expected");
    assert_ne!(grant2.grant_id, grant1.grant_id);

    // A buffered observation from 2 minutes earlier (inside grant1's window) stamped with grant2
    // must be accepted seamlessly across renewal.
    let mut batch2 = basic_batch(&enrollment.gateway_id, 2, now);
    batch2.observations = vec![tcp_observation(
        now.saturating_sub(120_000),
        &grant2.grant_id,
        "client-renewed",
        true,
        2,
        20,
        Some(valid_metrics()),
    )];
    let ack2 = decode_ack(
        public
            .clone()
            .oneshot(ingest_request(&batch2, Some(&enrollment.agent_token)))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        ack2.license_filtered, 0,
        "renewed grant must accept buffered observations from the preceding active grant window"
    );

    // 3. Revoking Pro must still immediately reject grants even within the skew/renewal window.
    revoke_pro_license(&state, installation_id, &keys);
    let mut batch3 = basic_batch(&enrollment.gateway_id, 3, now);
    batch3.observations = vec![tcp_observation(
        now,
        &grant2.grant_id,
        "client-revoked",
        true,
        1,
        10,
        Some(valid_metrics()),
    )];
    let ack3 = decode_ack(
        public
            .clone()
            .oneshot(ingest_request(&batch3, Some(&enrollment.agent_token)))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(ack3.license_filtered, 1);
}
