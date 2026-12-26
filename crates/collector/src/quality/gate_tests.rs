use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, RETRY_AFTER};
use axum::http::{Request, StatusCode};
use axum::response::Response;
use netqmon_protocol::v1::quality_observation::Detail;
use netqmon_protocol::v1::{
    ActiveProbeWindow, Direction, EnrollRequest, EnrollResponse, FlowDelta, FlowScope, QualityAck,
    QualityBatch, QualityConfigAck, QualityConfigSyncRequest, QualityConfigSyncResponse,
    QualityHealth, QualityMetrics, QualityObservation, QualityTarget, TelemetryBatch,
};
use netqmon_protocol::{PROTOCOL_VERSION, encode_telemetry_batch, quality as protocol};
use prost::Message;
use serde_json::{Value, json};
use std::fs::{self, OpenOptions};
use std::path::Path;
use std::time::{Duration, Instant};
use tower::ServiceExt;

use crate::{CollectorState, hash_token, unix_time_ms};

const ENROLLMENT_TOKEN: &str = "quality-gate-test-enrollment-token";
const SESSION_TOKEN: &str = "quality-gate-test-session-token";
const QUALITY_MIME: &str = "application/x-protobuf";
const STREAM_ID: &str = "11223344556677889900aabbccddeeff";
const MIB: u64 = 1024 * 1024;

fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

fn seed_session(state: &CollectorState) {
    let now = unix_time_ms();
    let mut inner = state.lock();
    inner
        .storage
        .create_admin("gate-test-admin", "gate-admin", "unused-hash", now)
        .unwrap();
    inner
        .storage
        .create_session(
            "gate-test-admin",
            &hash_token(SESSION_TOKEN),
            now,
            now.saturating_add(3_600_000),
        )
        .unwrap();
}

async fn enrolled_with_quality_path(
    quality_path: &Path,
) -> (CollectorState, Router, EnrollResponse, Router) {
    let mut state = CollectorState::new(ENROLLMENT_TOKEN);
    state.quality = super::QualityService::open(quality_path);
    seed_session(&state);
    let public = crate::public_router(state.clone());
    let enroll_req = EnrollRequest {
        enrollment_token: ENROLLMENT_TOKEN.to_owned(),
        agent_version: "1.2.2-test".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        boot_id: "gate-boot-1".to_owned(),
        gateway_name: "gate-gateway".to_owned(),
    };
    let resp = public
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/ingest/enroll")
                .header(CONTENT_TYPE, QUALITY_MIME)
                .body(Body::from(enroll_req.encode_to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = to_bytes(resp.into_body(), 4096).await.unwrap();
    let enrollment = EnrollResponse::decode(body.as_ref()).unwrap();
    let internal = crate::internal_router(state.clone());
    (state, public, enrollment, internal)
}

fn quality_ingest_req(token: &str, batch: &QualityBatch) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/v1/ingest/quality")
        .header(CONTENT_TYPE, QUALITY_MIME)
        .header(AUTHORIZATION, bearer(token))
        .body(Body::from(batch.encode_to_vec()))
        .unwrap()
}

fn config_sync_req(token: &str, req: &QualityConfigSyncRequest) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/v1/agent/quality/config/sync")
        .header(CONTENT_TYPE, QUALITY_MIME)
        .header(AUTHORIZATION, bearer(token))
        .body(Body::from(req.encode_to_vec()))
        .unwrap()
}

fn telemetry_req(token: &str, gateway_id: &str, sequence: u64, now: u64) -> Request<Body> {
    let batch = TelemetryBatch {
        gateway_id: gateway_id.to_owned(),
        boot_id: "gate-boot-1".to_owned(),
        sequence,
        sent_at: now,
        agent_version: "1.2.2-test".to_owned(),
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
            upload_bytes: 256,
            download_bytes: 512,
            ..Default::default()
        }],
        ..Default::default()
    };
    let encoded = encode_telemetry_batch(&batch, 1).unwrap();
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

async fn get_internal(internal: &Router, uri: &str) -> (StatusCode, Value) {
    let resp = internal
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(uri)
                .header(AUTHORIZATION, bearer(SESSION_TOKEN))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let body = to_bytes(resp.into_body(), 65_536).await.unwrap();
    let value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    (status, value)
}

async fn put_config(internal: &Router, body: Value) -> (StatusCode, Value) {
    let resp = internal
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/internal/quality/config")
                .header(CONTENT_TYPE, "application/json")
                .header(AUTHORIZATION, bearer(SESSION_TOKEN))
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 65_536).await.unwrap();
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

async fn decode_ack(resp: Response) -> QualityAck {
    let body = to_bytes(resp.into_body(), 4096).await.unwrap();
    QualityAck::decode(body.as_ref()).unwrap()
}

fn valid_metrics(attempts: u64) -> QualityMetrics {
    let mut histogram = vec![0_u64; 20];
    histogram[3] = attempts;
    QualityMetrics {
        attempts,
        successes: attempts,
        eligible: attempts,
        observed: attempts,
        latency_count: attempts,
        latency_sum_us: attempts * 1_000,
        latency_min_us: 1_000,
        latency_max_us: 1_000,
        histogram_schema: 1,
        histogram,
        ..Default::default()
    }
}

fn active_batch(
    gateway_id: &str,
    sequence: u64,
    observed_at_ms: u64,
    attempts: u64,
) -> QualityBatch {
    QualityBatch {
        gateway_id: gateway_id.to_owned(),
        boot_id: "gate-boot-1".to_owned(),
        stream_id: STREAM_ID.to_owned(),
        sequence,
        quality_protocol_version: protocol::VERSION,
        sent_at_unix_ms: observed_at_ms,
        observations: vec![QualityObservation {
            observed_at_ms,
            path: "wan".to_owned(),
            family: "ipv4".to_owned(),
            metrics: Some(valid_metrics(attempts)),
            detail: Some(Detail::Active(ActiveProbeWindow {
                target_id: "gate-target-1".to_owned(),
                method: "icmp".to_owned(),
                outcome: "success".to_owned(),
                ..Default::default()
            })),
            ..Default::default()
        }],
        health: Some(QualityHealth {
            dropped_windows: 0,
            reasons: Vec::new(),
            sampling_level: None,
        }),
    }
}

fn health_only_batch(gateway_id: &str, sequence: u64) -> QualityBatch {
    QualityBatch {
        gateway_id: gateway_id.to_owned(),
        boot_id: "gate-boot-1".to_owned(),
        stream_id: STREAM_ID.to_owned(),
        sequence,
        quality_protocol_version: protocol::VERSION,
        sent_at_unix_ms: unix_time_ms(),
        observations: Vec::new(),
        health: Some(QualityHealth {
            dropped_windows: 1,
            reasons: vec!["pressure".to_owned()],
            sampling_level: Some(1),
        }),
    }
}

fn confirmed_target(id: &str, enabled: bool, confirmed: bool) -> QualityTarget {
    QualityTarget {
        id: id.to_owned(),
        label: id.to_owned(),
        host: "1.1.1.1".to_owned(),
        family: "ipv4".to_owned(),
        path: "wan".to_owned(),
        method: "icmp".to_owned(),
        port: 0,
        interval_seconds: 10,
        timeout_ms: 1000,
        enabled,
        confirmed,
    }
}

async fn enable_target(internal: &Router, target: QualityTarget) {
    let mut settings = protocol::defaults();
    settings.active_enabled = true;
    settings.targets = vec![target];
    let (status, _) = put_config(internal, json!(settings)).await;
    assert_eq!(status, StatusCode::OK);
}

fn temp_quality_path(name: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    let path = root.join(name);
    (dir, path)
}

#[tokio::test]
async fn corrupted_quality_db_degrades_quality_only_without_affecting_telemetry() {
    let (_dir, corrupt_path) = temp_quality_path("quality.sqlite3");
    let mut garbage = vec![0xEEu8; 8192];
    garbage[..20].copy_from_slice(b"CORRUPT QUALITY DB!!");
    fs::write(&corrupt_path, &garbage).unwrap();

    let (_state, public, enrollment, internal) = enrolled_with_quality_path(&corrupt_path).await;
    let now = unix_time_ms();

    // Quality status reports unavailable with storage_unavailable reason.
    let (status, body) = get_internal(&internal, "/internal/quality/status").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["status"], "unavailable");
    assert_eq!(body["data"]["reason_codes"], json!(["storage_unavailable"]));

    // Quality ingest fails closed with 503 quality_unavailable.
    let resp = public
        .clone()
        .oneshot(quality_ingest_req(
            &enrollment.agent_token,
            &active_batch(&enrollment.gateway_id, 1, now, 1),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Collector health and traffic telemetry remain completely unaffected.
    let health_resp = public
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health_resp.status(), StatusCode::OK);

    let telemetry_resp = public
        .clone()
        .oneshot(telemetry_req(
            &enrollment.agent_token,
            &enrollment.gateway_id,
            1,
            now,
        ))
        .await
        .unwrap();
    assert_eq!(telemetry_resp.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn ingest_rate_limit_enforces_429_without_advancing_state_and_recovers() {
    let (_dir, quality_path) = temp_quality_path("quality.sqlite3");
    let (state, public, enrollment, internal) = enrolled_with_quality_path(&quality_path).await;
    enable_target(&internal, confirmed_target("gate-target-1", true, true)).await;

    let now = unix_time_ms();
    // Reset rate window so all 10 admitted requests land cleanly in the same 1s window.
    {
        let mut rate = state.quality.rate.lock().unwrap();
        *rate = (Instant::now(), 0);
    }

    for seq in 1..=10u64 {
        let resp = public
            .clone()
            .oneshot(quality_ingest_req(
                &enrollment.agent_token,
                &active_batch(&enrollment.gateway_id, seq, now, 1),
            ))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "request {seq} within 10 req/s budget must succeed"
        );
    }

    // 11th request in the same second must be rejected with 429 Too Many Requests.
    let rate_limited = public
        .clone()
        .oneshot(quality_ingest_req(
            &enrollment.agent_token,
            &active_batch(&enrollment.gateway_id, 11, now, 5),
        ))
        .await
        .unwrap();
    assert_eq!(rate_limited.status(), StatusCode::TOO_MANY_REQUESTS);

    // Verify seq 11 did not advance highwater or add attempts.
    let (status, overview) = get_internal(&internal, "/internal/quality/overview").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(overview["data"]["attempts"], 10);

    // Advance the rate limiter window past 1s and retry seq 11.
    {
        let mut rate = state.quality.rate.lock().unwrap();
        rate.0 = Instant::now() - Duration::from_secs(2);
    }
    let recovered = public
        .clone()
        .oneshot(quality_ingest_req(
            &enrollment.agent_token,
            &active_batch(&enrollment.gateway_id, 11, now, 5),
        ))
        .await
        .unwrap();
    assert_eq!(recovered.status(), StatusCode::OK);
    let ack = decode_ack(recovered).await;
    assert_eq!(ack.sequence, 11);

    let (status, overview_after) = get_internal(&internal, "/internal/quality/overview").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(overview_after["data"]["attempts"], 15);
}

#[tokio::test]
async fn storage_pressure_returns_503_with_retry_after_while_preserving_control_and_telemetry() {
    let (_dir, quality_path) = temp_quality_path("quality.sqlite3");
    let (_state, public, enrollment, internal) = enrolled_with_quality_path(&quality_path).await;
    enable_target(&internal, confirmed_target("gate-target-1", true, true)).await;

    let now = unix_time_ms();
    let seed = public
        .clone()
        .oneshot(quality_ingest_req(
            &enrollment.agent_token,
            &active_batch(&enrollment.gateway_id, 1, now, 2),
        ))
        .await
        .unwrap();
    assert_eq!(seed.status(), StatusCode::OK);

    // Push physical size to 248 MiB (metric guard, within 252 MiB control reserve).
    OpenOptions::new()
        .write(true)
        .open(&quality_path)
        .unwrap()
        .set_len(248 * MIB)
        .unwrap();

    // Metric batch -> 503 storage_pressure with Retry-After: 30.
    let metric_resp = public
        .clone()
        .oneshot(quality_ingest_req(
            &enrollment.agent_token,
            &active_batch(&enrollment.gateway_id, 2, now, 4),
        ))
        .await
        .unwrap();
    assert_eq!(metric_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        metric_resp
            .headers()
            .get(RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("30")
    );
    let err_json: Value =
        serde_json::from_slice(&to_bytes(metric_resp.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(err_json["code"], "storage_pressure");

    // Health-only batch still succeeds in the 248..252 MiB control reserve.
    let health_resp = public
        .clone()
        .oneshot(quality_ingest_req(
            &enrollment.agent_token,
            &health_only_batch(&enrollment.gateway_id, 2),
        ))
        .await
        .unwrap();
    assert_eq!(health_resp.status(), StatusCode::OK);
    assert_eq!(decode_ack(health_resp).await.sequence, 2);

    // Config sync still succeeds in the control reserve.
    let sync_req = QualityConfigSyncRequest {
        gateway_id: enrollment.gateway_id.clone(),
        stream_id: STREAM_ID.to_owned(),
        quality_protocol_version: protocol::VERSION,
        capabilities: vec!["passive".to_owned(), "active".to_owned()],
        locked_fields: Vec::new(),
        ack: None,
    };
    let sync_resp = public
        .clone()
        .oneshot(config_sync_req(&enrollment.agent_token, &sync_req))
        .await
        .unwrap();
    assert_eq!(sync_resp.status(), StatusCode::OK);

    // Quality status reports degraded + storage_pressure.
    let (status, status_body) = get_internal(&internal, "/internal/quality/status").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(status_body["data"]["status"], "degraded");
    let reasons = status_body["data"]["reason_codes"].as_array().unwrap();
    assert!(
        reasons.iter().any(|r| r == "storage_pressure"),
        "expected storage_pressure in {reasons:?}"
    );

    // Traffic telemetry ingest remains completely unaffected.
    let telemetry_resp = public
        .clone()
        .oneshot(telemetry_req(
            &enrollment.agent_token,
            &enrollment.gateway_id,
            1,
            now,
        ))
        .await
        .unwrap();
    assert_eq!(telemetry_resp.status(), StatusCode::NO_CONTENT);

    // Push physical size to 252 MiB: control reserve is also exhausted.
    OpenOptions::new()
        .write(true)
        .open(&quality_path)
        .unwrap()
        .set_len(252 * MIB)
        .unwrap();

    let control_exhausted = public
        .clone()
        .oneshot(quality_ingest_req(
            &enrollment.agent_token,
            &health_only_batch(&enrollment.gateway_id, 3),
        ))
        .await
        .unwrap();
    assert_eq!(control_exhausted.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        control_exhausted
            .headers()
            .get(RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("30")
    );

    let sync_exhausted = public
        .clone()
        .oneshot(config_sync_req(&enrollment.agent_token, &sync_req))
        .await
        .unwrap();
    assert_eq!(sync_exhausted.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        sync_exhausted
            .headers()
            .get(RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("30")
    );
}

#[tokio::test]
async fn sequence_gap_out_of_order_conflict_and_restart_recovery_matrix() {
    let (_dir, quality_path) = temp_quality_path("quality.sqlite3");
    let (state, public, enrollment, internal) = enrolled_with_quality_path(&quality_path).await;
    enable_target(&internal, confirmed_target("gate-target-1", true, true)).await;

    let now = unix_time_ms();
    // Seq 1 commits cleanly.
    let r1 = public
        .clone()
        .oneshot(quality_ingest_req(
            &enrollment.agent_token,
            &active_batch(&enrollment.gateway_id, 1, now, 2),
        ))
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    assert_eq!(decode_ack(r1).await.sequence, 1);

    // Gap above highwater (seq 5) is accepted under current highwater contract.
    let b5 = active_batch(&enrollment.gateway_id, 5, now, 3);
    let r5 = public
        .clone()
        .oneshot(quality_ingest_req(&enrollment.agent_token, &b5))
        .await
        .unwrap();
    assert_eq!(r5.status(), StatusCode::OK);
    assert_eq!(decode_ack(r5).await.sequence, 5);

    // Late out-of-order seq 3 (< highwater, no receipt) is acknowledged idempotently without
    // double-counting or mutating totals.
    let r3 = public
        .clone()
        .oneshot(quality_ingest_req(
            &enrollment.agent_token,
            &active_batch(&enrollment.gateway_id, 3, now, 99),
        ))
        .await
        .unwrap();
    assert_eq!(r3.status(), StatusCode::OK);
    assert_eq!(decode_ack(r3).await.sequence, 3);

    // Same-digest replay of seq 5 is idempotent.
    let r5_replay = public
        .clone()
        .oneshot(quality_ingest_req(&enrollment.agent_token, &b5))
        .await
        .unwrap();
    assert_eq!(r5_replay.status(), StatusCode::OK);

    // Conflicting digest at seq 5 returns 409 Conflict.
    let b5_conflict = active_batch(&enrollment.gateway_id, 5, now, 77);
    let r5_conflict = public
        .clone()
        .oneshot(quality_ingest_req(&enrollment.agent_token, &b5_conflict))
        .await
        .unwrap();
    assert_eq!(r5_conflict.status(), StatusCode::CONFLICT);

    let (status, overview_before) = get_internal(&internal, "/internal/quality/overview").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(overview_before["data"]["attempts"], 5);

    // Simulate Collector restart reopening the exact same quality.sqlite3 file.
    let saved_auth = state.gateway_auth.read().unwrap().clone();
    drop(public);
    drop(internal);
    drop(state);

    let mut restarted = CollectorState::new(ENROLLMENT_TOKEN);
    *restarted.gateway_auth.write().unwrap() = saved_auth;
    restarted.quality = super::QualityService::open(&quality_path);
    seed_session(&restarted);
    let restarted_public = crate::public_router(restarted.clone());
    let restarted_internal = crate::internal_router(restarted.clone());

    // After restart: seq 5 same-digest replay still returns 200 without double-counting.
    let after_replay = restarted_public
        .clone()
        .oneshot(quality_ingest_req(&enrollment.agent_token, &b5))
        .await
        .unwrap();
    assert_eq!(after_replay.status(), StatusCode::OK);

    // After restart: seq 5 conflicting digest still returns 409 Conflict.
    let after_conflict = restarted_public
        .clone()
        .oneshot(quality_ingest_req(&enrollment.agent_token, &b5_conflict))
        .await
        .unwrap();
    assert_eq!(after_conflict.status(), StatusCode::CONFLICT);

    // After restart: seq 6 commits and increments totals cleanly.
    let r6 = restarted_public
        .clone()
        .oneshot(quality_ingest_req(
            &enrollment.agent_token,
            &active_batch(&enrollment.gateway_id, 6, now, 4),
        ))
        .await
        .unwrap();
    assert_eq!(r6.status(), StatusCode::OK);
    assert_eq!(decode_ack(r6).await.sequence, 6);

    let (status, overview_after) =
        get_internal(&restarted_internal, "/internal/quality/overview").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(overview_after["data"]["attempts"], 9);
}

#[tokio::test]
async fn local_lock_reconciliation_and_preset_confirmation_boundaries() {
    let (_dir, quality_path) = temp_quality_path("quality.sqlite3");
    let (_state, public, enrollment, internal) = enrolled_with_quality_path(&quality_path).await;

    // 1. Unconfirmed preset target with enabled=true must be rejected (422 invalid_target).
    let mut unconfirmed_enabled = protocol::defaults();
    unconfirmed_enabled.active_enabled = true;
    unconfirmed_enabled.targets = vec![confirmed_target("preset-draft", true, false)];
    let (status, err) = put_config(&internal, json!(unconfirmed_enabled)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(err["code"], "invalid_target");

    // 2. Unconfirmed preset saved as draft (enabled=false, confirmed=false) is accepted.
    let mut draft_settings = protocol::defaults();
    draft_settings.active_enabled = true;
    draft_settings.targets = vec![confirmed_target("preset-draft", false, false)];
    let (status, saved_draft) = put_config(&internal, json!(draft_settings)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        saved_draft["data"]["desired"]["targets"][0]["confirmed"],
        false
    );
    assert_eq!(
        saved_draft["data"]["desired"]["targets"][0]["enabled"],
        false
    );

    // 3. Confirmed target is accepted and becomes desired config.
    let mut confirmed_settings = protocol::defaults();
    confirmed_settings.active_enabled = true;
    confirmed_settings.targets = vec![confirmed_target("preset-confirmed", true, true)];
    let (status, _) = put_config(&internal, json!(confirmed_settings)).await;
    assert_eq!(status, StatusCode::OK);

    // 4. Agent syncs with local lock conflict: desired enables active probes, but local agent
    // locks active_enabled=false and reports ack.status="partial" with reasons=["local_lock"].
    let desired_hash = protocol::settings_hash(&confirmed_settings);
    let mut effective_local = confirmed_settings.clone();
    effective_local.active_enabled = false;
    effective_local.targets.clear();

    let sync_req = QualityConfigSyncRequest {
        gateway_id: enrollment.gateway_id.clone(),
        stream_id: STREAM_ID.to_owned(),
        quality_protocol_version: protocol::VERSION,
        capabilities: vec!["passive".to_owned(), "active".to_owned()],
        locked_fields: vec!["active_enabled".to_owned()],
        ack: Some(QualityConfigAck {
            hash: desired_hash.clone(),
            status: "partial".to_owned(),
            effective: Some(effective_local.clone()),
            reasons: vec!["local_lock:active_enabled".to_owned()],
        }),
    };
    let sync_resp = public
        .clone()
        .oneshot(config_sync_req(&enrollment.agent_token, &sync_req))
        .await
        .unwrap();
    assert_eq!(sync_resp.status(), StatusCode::OK);
    let sync_proto = QualityConfigSyncResponse::decode(
        to_bytes(sync_resp.into_body(), 16_384)
            .await
            .unwrap()
            .as_ref(),
    )
    .unwrap();
    assert_eq!(sync_proto.snapshot.unwrap().hash, desired_hash);

    // Collector config API reflects both desired and locally reconciled effective state.
    let (status, cfg) = get_internal(&internal, "/internal/quality/config").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cfg["data"]["ack_status"], "partial");
    assert_eq!(cfg["data"]["desired"]["active_enabled"], true);
    assert_eq!(cfg["data"]["effective"]["active_enabled"], false);
    assert_eq!(cfg["data"]["reasons"], json!(["local_lock:active_enabled"]));

    // 5. Agent reports local_disabled (remote_config_enabled=false): Collector preserves it.
    let mut local_disabled_effective = protocol::defaults();
    local_disabled_effective.enabled = false;
    let sync_disabled = QualityConfigSyncRequest {
        gateway_id: enrollment.gateway_id.clone(),
        stream_id: STREAM_ID.to_owned(),
        quality_protocol_version: protocol::VERSION,
        capabilities: vec!["passive".to_owned()],
        locked_fields: vec!["enabled".to_owned()],
        ack: Some(QualityConfigAck {
            hash: desired_hash,
            status: "local_disabled".to_owned(),
            effective: Some(local_disabled_effective),
            reasons: vec!["remote_config_disabled".to_owned()],
        }),
    };
    let resp = public
        .clone()
        .oneshot(config_sync_req(&enrollment.agent_token, &sync_disabled))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let (status, cfg_disabled) = get_internal(&internal, "/internal/quality/config").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cfg_disabled["data"]["ack_status"], "local_disabled");
    assert_eq!(cfg_disabled["data"]["effective"]["enabled"], false);
    let (status, status_disabled) = get_internal(&internal, "/internal/quality/status").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(status_disabled["data"]["status"], "disabled");
}
