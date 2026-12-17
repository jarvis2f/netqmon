//! Live behavior parity between the Local journal tap and the committed
//! `ClickHouse` ingest path.
//!
//! Both backends receive the same synthetic wire batch. The Local run captures
//! contributions inside the traffic writer; the `ClickHouse` run reconstructs
//! them only after its mock HTTP commit returns `Accepted`. The bounded worker
//! is driven manually so the test is deterministic and never waits on a timer.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode};
use netqmon_geo::{DEFAULT_GEO_DIRECTORY, DisabledGeoProvider};
use netqmon_protocol::PROTOCOL_VERSION;
use netqmon_protocol::v1::{
    DeviceObservation, Direction, FlowDelta, FlowLifecycle, FlowScope, TelemetryBatch,
};
use netqmon_storage::engine::{DeviceId, GatewayId};
use netqmon_storage::{ClickHouseConfig, ClickHouseStorage, Storage, from_hex, to_hex};
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::behavior::cache::BehaviorCache;
use crate::behavior::scheduler::Scheduler;
use crate::behavior::{BehaviorConfig, CancellationToken, Handoff};
use crate::device_identification::DeviceIdentifier;
use crate::icons::IconCacheConfig;
use crate::policy::PolicyService;
use crate::{CollectorState, internal_router};

const GATEWAY: &str = "gw-alpha";
const FROM: i64 = 864_000_000;
const TO: i64 = FROM + 10 * MINUTE;
const MINUTE: i64 = 60_000;

const MAC_A: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0A];
const MAC_B: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0B];
const MAC_C: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0C];
const MAC_D: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0D];
const CLIENT_IP: [u8; 4] = [192, 0, 2, 10];

fn device_id(mac: &[u8]) -> i64 {
    i64::try_from(netqmon_storage::clickhouse::behavior_device_id(mac)).unwrap()
}

#[allow(clippy::too_many_arguments)]
fn flow(
    mac: &[u8],
    client_port: u16,
    remote: [u8; 4],
    minute: i64,
    direction: Direction,
    upload: u64,
    download: u64,
    scope: FlowScope,
) -> FlowDelta {
    let at = (FROM + minute * MINUTE + 1).unsigned_abs();
    FlowDelta {
        ip_version: 4,
        protocol: 6,
        client_ip: CLIENT_IP.to_vec(),
        client_port: u32::from(client_port),
        remote_ip: remote.to_vec(),
        remote_port: 443,
        client_mac: mac.to_vec(),
        direction: direction.into(),
        scope: scope.into(),
        lifecycle: FlowLifecycle::Active.into(),
        first_seen_unix_ms: at,
        last_seen_unix_ms: at,
        upload_bytes: upload,
        download_bytes: download,
        packets: 1,
        ..Default::default()
    }
}

/// 550 distinct peers spread over 11 minutes so every closed 10-minute window
/// still sees at least 500 of them.
fn fixture_flows() -> Vec<FlowDelta> {
    let mut flows = (0_u16..550)
        .map(|index| {
            let remote = match index {
                0..=253 => [192, 0, 2, u8::try_from(index + 1).unwrap()],
                254..=507 => [198, 51, 100, u8::try_from(index - 253).unwrap()],
                _ => [203, 0, 113, u8::try_from(index - 507).unwrap()],
            };
            flow(
                &MAC_A,
                5000,
                remote,
                i64::from(index % 11),
                Direction::Upload,
                200_000,
                0,
                FlowScope::Internet,
            )
        })
        .collect::<Vec<_>>();
    for minute in 0..=10 {
        flows.push(flow(
            &MAC_B,
            6000,
            [1, 1, 1, 1],
            minute,
            Direction::Upload,
            10_000_000,
            0,
            FlowScope::Internet,
        ));
        flows.push(flow(
            &MAC_C,
            7000,
            [1, 1, 1, 2],
            minute,
            Direction::Download,
            0,
            10_000_000,
            FlowScope::Internet,
        ));
        flows.push(flow(
            &MAC_D,
            8000,
            [1, 1, 1, 3],
            minute,
            Direction::Upload,
            100_000_000,
            0,
            FlowScope::Internal,
        ));
        // Empty MAC: the collector must keep this flow unidentified.
        flows.push(flow(
            &[],
            9000,
            [1, 1, 1, 4],
            minute,
            Direction::Upload,
            100_000_000,
            0,
            FlowScope::Internet,
        ));
    }
    flows
}

fn observations() -> Vec<DeviceObservation> {
    [MAC_A, MAC_B, MAC_C, MAC_D]
        .into_iter()
        .enumerate()
        .map(|(index, mac)| DeviceObservation {
            mac: mac.to_vec(),
            ip: CLIENT_IP.to_vec(),
            hostname: format!("client-{index}"),
            last_seen_unix_ms: TO.unsigned_abs(),
            dhcp: None,
        })
        .collect()
}

fn batch(
    sequence: u64,
    flows: Vec<FlowDelta>,
    observations: Vec<DeviceObservation>,
) -> TelemetryBatch {
    let sent_at = flows
        .iter()
        .map(|flow| flow.last_seen_unix_ms)
        .max()
        .unwrap_or(TO.unsigned_abs());
    TelemetryBatch {
        gateway_id: GATEWAY.to_owned(),
        boot_id: "parity-boot".to_owned(),
        sequence,
        sent_at,
        agent_version: "test".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        device_observations: observations,
        flows,
        ..Default::default()
    }
}

struct MockClickHouse {
    config: ClickHouseConfig,
    queries: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl Drop for MockClickHouse {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn mock_clickhouse() -> MockClickHouse {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    let queries = Arc::new(AtomicUsize::new(0));
    let query_counter = Arc::clone(&queries);
    let devices = vec![
        (device_id(&MAC_A), to_hex(&MAC_A), "client-0"),
        (device_id(&MAC_B), to_hex(&MAC_B), "client-1"),
        (device_id(&MAC_C), to_hex(&MAC_C), "client-2"),
        (device_id(&MAC_D), to_hex(&MAC_D), "client-3"),
    ];
    let handle = thread::spawn(move || {
        while !stop_flag.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    query_counter.fetch_add(1, Ordering::SeqCst);
                    let _ = serve(stream, &devices);
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(std::time::Duration::from_millis(1));
                }
                Err(_) => break,
            }
        }
    });
    MockClickHouse {
        config: ClickHouseConfig {
            url: format!("http://{address}"),
            database: "default".to_owned(),
            user: None,
            password: None,
            timeout_ms: 2_000,
        },
        queries,
        stop,
        handle: Some(handle),
    }
}

fn parse_id_list(sql: &str, marker: &str) -> Vec<i64> {
    let Some(start) = sql.find(marker) else {
        return Vec::new();
    };
    let rest = &sql[start + marker.len()..];
    let Some(end) = rest.find(')') else {
        return Vec::new();
    };
    rest[..end]
        .split(',')
        .filter_map(|value| value.trim().parse().ok())
        .collect()
}

fn parse_mac_tokens(sql: &str) -> Vec<String> {
    let mut macs = Vec::new();
    let mut rest = sql;
    while let Some(start) = rest.find('\'') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('\'') else {
            break;
        };
        let token = &after[..end];
        if token.len() == 12 && token.chars().all(|c| c.is_ascii_hexdigit()) {
            macs.push(token.to_owned());
        }
        rest = &after[end + 1..];
    }
    macs
}

fn serve(mut stream: TcpStream, devices: &[(i64, String, &str)]) -> std::io::Result<()> {
    stream.set_nonblocking(false)?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut content_length = 0;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line)?;
        if line == "\r\n" || line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            content_length = value.trim().parse::<usize>().unwrap_or_default();
        }
    }
    let mut body = vec![0; content_length];
    reader.read_exact(&mut body)?;
    let sql = String::from_utf8_lossy(&body);
    let payload = respond(&sql, devices).to_string();
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        payload.len(),
        payload
    )?;
    Ok(())
}

fn respond(sql: &str, devices: &[(i64, String, &str)]) -> Value {
    let sql = sql.split_whitespace().collect::<Vec<_>>().join(" ");
    let sql = sql.as_str();
    if sql.contains("SELECT id, agent_token_hash, last_seen FROM gateways") {
        return json!({"data": [{
            "id": GATEWAY,
            "agent_token_hash": to_hex(&[1_u8; 32]),
            "last_seen": 0,
        }]});
    }
    if sql.contains("SELECT site_id, name, arch, created_at FROM gateways") {
        return json!({"data": [{
            "site_id": "default",
            "name": "gateway",
            "arch": "",
            "created_at": 0,
        }]});
    }
    if sql.contains("SELECT mac, id FROM devices FINAL")
        || sql.contains("SELECT mac FROM devices FINAL")
    {
        let rows = parse_mac_tokens(sql)
            .into_iter()
            .filter_map(|mac| {
                let bytes = from_hex(&mac).ok()?;
                Some(json!({"mac": mac, "id": device_id(&bytes)}))
            })
            .collect::<Vec<_>>();
        return json!({"data": rows});
    }
    if sql.contains("SELECT id, gateway_id, mac, hostname, display_name FROM devices FINAL") {
        let ids = parse_id_list(sql, "WHERE id IN (");
        return json!({"data": devices.iter().filter(|(id, _, _)| ids.contains(id)).map(|(id, mac, name)| json!({
            "id": id,
            "gateway_id": GATEWAY,
            "mac": mac,
            "hostname": name,
            "display_name": Value::Null,
        })).collect::<Vec<_>>()});
    }
    if sql.contains("SELECT gateway_id, mac FROM devices FINAL") {
        let ids = parse_id_list(sql, "WHERE id IN (");
        return json!({"data": devices.iter().filter(|(id, _, _)| ids.contains(id)).map(|(id, mac, _)| json!({
            "id": id,
            "gateway_id": GATEWAY,
            "mac": mac,
        })).collect::<Vec<_>>()});
    }
    if sql.contains("SELECT device_id, ip FROM device_addresses FINAL") {
        let ids = parse_id_list(sql, "WHERE device_id IN (");
        return json!({"data": devices.iter().filter(|(id, _, _)| ids.contains(id)).map(|(id, _, _)| json!({
            "device_id": id,
            "ip": to_hex(&CLIENT_IP),
        })).collect::<Vec<_>>()});
    }
    json!({"data": []})
}

fn local_state() -> CollectorState {
    let state = CollectorState::new("parity-token");
    state
        .lock()
        .storage
        .save_gateway(GATEWAY, "gateway", "test", &[1; 32], TO.unsigned_abs())
        .unwrap();
    state
}

fn clickhouse_state(config: ClickHouseConfig) -> CollectorState {
    let clickhouse = ClickHouseStorage::open(config).expect("mock ClickHouse should open");
    CollectorState::with_geo_provider(
        "parity-token",
        Storage::clickhouse(clickhouse),
        crate::classifier::ClassifierHandle::test_default(),
        Arc::new(DisabledGeoProvider),
        PathBuf::from(DEFAULT_GEO_DIRECTORY),
        DeviceIdentifier::load(Path::new("/missing/netqmon-test-mac-prefixes.json")),
        IconCacheConfig::default(),
        Arc::new(PolicyService::open_in_memory().unwrap()),
        false,
    )
    .unwrap()
}

struct Pipeline {
    state: CollectorState,
    cache: BehaviorCache,
    scheduler: Scheduler,
    receiver: tokio::sync::mpsc::Receiver<crate::behavior::Batch>,
}

fn pipeline(mut state: CollectorState) -> Pipeline {
    let config = BehaviorConfig {
        enabled: true,
        ..BehaviorConfig::default()
    };
    let (handoff, receiver) = Handoff::channel(&config);
    let scheduler = Scheduler::new(
        config.clone(),
        FROM,
        handoff.loss.clone(),
        CancellationToken::new(),
    );
    let cache = BehaviorCache::new(&config);
    state.behavior_cache = cache.handle();
    state.lock().behavior = Some(handoff);
    Pipeline {
        state,
        cache,
        scheduler,
        receiver,
    }
}

async fn ingest(pipeline: &mut Pipeline, batch: TelemetryBatch) {
    let sent_at = batch.sent_at;
    assert_eq!(
        pipeline
            .state
            .lock()
            .persist_classified_batch(&batch, &[], &[], sent_at)
            .unwrap(),
        netqmon_storage::PersistDisposition::Accepted
    );
    let handoff = pipeline
        .receiver
        .try_recv()
        .expect("a committed batch must reach the behavior feed");
    pipeline
        .scheduler
        .ingest(handoff, i64::try_from(sent_at).unwrap())
        .await;
}

async fn send(app: &Router, uri: &str) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn canonical(mut data: Value) -> Value {
    if let Some(items) = data["items"].as_array_mut() {
        for item in items.iter_mut() {
            if let Some(group) = item["group"].as_object_mut() {
                group.remove("gateway_id");
                group.remove("device_id");
            }
            if let Some(client) = item.get_mut("client").and_then(Value::as_object_mut) {
                client.remove("id");
            }
        }
        items.sort_by_key(|item| {
            (
                item["behavior_id"].as_str().unwrap_or_default().to_owned(),
                item["stable_group_id"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
                item["group"]["client_port"].as_u64().unwrap_or(0),
                item["client"]["mac"]
                    .as_str()
                    .or_else(|| item["group"]["client_ip"].as_str())
                    .unwrap_or_default()
                    .to_owned(),
            )
        });
    }
    data
}

fn local_client_id(state: &CollectorState, mac: &[u8]) -> i64 {
    state
        .query()
        .storage
        .sqlite_connection()
        .unwrap()
        .query_row(
            "SELECT id FROM devices WHERE gateway_id = ?1 AND mac = ?2",
            rusqlite::params![GATEWAY, mac],
            |row| row.get(0),
        )
        .unwrap()
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn committed_clickhouse_batch_matches_local_behavior_api_exactly() {
    let mock = mock_clickhouse();
    let mut local_pipeline = pipeline(local_state());
    let mut clickhouse_pipeline = pipeline(clickhouse_state(mock.config.clone()));

    let first = batch(1, fixture_flows(), observations());
    ingest(&mut local_pipeline, first.clone()).await;
    ingest(&mut clickhouse_pipeline, first).await;

    local_pipeline
        .scheduler
        .tick(TO, 1, &local_pipeline.cache)
        .await;
    clickhouse_pipeline
        .scheduler
        .tick(TO, 1, &clickhouse_pipeline.cache)
        .await;

    // A late additive revision to an already published minute. Both feeds must
    // fold it into the previous window without double counting.
    let mut late = batch(
        2,
        vec![flow(
            &MAC_A,
            5000,
            [192, 0, 2, 4],
            3,
            Direction::Upload,
            3_000_000,
            0,
            FlowScope::Internet,
        )],
        Vec::new(),
    );
    // A retransmitted revision arrives now but carries an older event time.
    late.sent_at = (TO + MINUTE).unsigned_abs();
    ingest(&mut local_pipeline, late.clone()).await;
    ingest(&mut clickhouse_pipeline, late).await;

    local_pipeline
        .scheduler
        .tick(TO + MINUTE, 1, &local_pipeline.cache)
        .await;
    clickhouse_pipeline
        .scheduler
        .tick(TO + MINUTE, 1, &clickhouse_pipeline.cache)
        .await;

    assert_eq!(
        local_pipeline.scheduler.metrics.candidates_evaluated_last,
        clickhouse_pipeline
            .scheduler
            .metrics
            .candidates_evaluated_last
    );
    assert_eq!(
        local_pipeline.scheduler.metrics.cached_entries,
        clickhouse_pipeline.scheduler.metrics.cached_entries
    );
    assert_eq!(
        local_pipeline.scheduler.metrics.late_refolds,
        clickhouse_pipeline.scheduler.metrics.late_refolds
    );
    assert_eq!(
        local_pipeline.scheduler.metrics.ticks_completed,
        clickhouse_pipeline.scheduler.metrics.ticks_completed
    );

    let local_app = internal_router(local_pipeline.state.clone());
    let clickhouse_app = internal_router(clickhouse_pipeline.state.clone());

    for (mac, behavior) in [
        (&MAC_A, "multi_peer_upload"),
        (&MAC_A, "sustained_upload"),
        (&MAC_B, "sustained_upload"),
        (&MAC_C, "sustained_download"),
    ] {
        let local_id = local_client_id(&local_pipeline.state, mac);
        let clickhouse_id = device_id(mac);
        let (local_status, local_body) = send(
            &local_app,
            &format!("/internal/clients/{local_id}/behaviors"),
        )
        .await;
        let (clickhouse_status, clickhouse_body) = send(
            &clickhouse_app,
            &format!("/internal/clients/{clickhouse_id}/behaviors"),
        )
        .await;
        assert_eq!(local_status, StatusCode::OK);
        assert_eq!(clickhouse_status, StatusCode::OK);
        assert_eq!(local_body["schema_version"], 1);
        assert_eq!(clickhouse_body["schema_version"], 1);
        assert_eq!(local_body["data"]["availability_state"], "ready");
        assert_eq!(clickhouse_body["data"]["availability_state"], "ready");
        assert_eq!(local_body["data"]["coverage"]["completeness"], "complete");
        assert_eq!(
            clickhouse_body["data"]["coverage"]["completeness"],
            "complete"
        );
        assert!(
            local_body["data"]["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["behavior_id"] == behavior),
            "Local fixture must expose {behavior}"
        );
        assert_eq!(
            canonical(local_body["data"].clone()),
            canonical(clickhouse_body["data"].clone()),
            "Local and ClickHouse behavior payloads must match for {behavior}"
        );
    }

    // Resolved identity differences are not hidden: both payloads must expose
    // the same number of distinct behavior items, including both groups for A.
    let local_id = local_client_id(&local_pipeline.state, &MAC_A);
    let (_, local_a) = send(
        &local_app,
        &format!("/internal/clients/{local_id}/behaviors"),
    )
    .await;
    let (_, clickhouse_a) = send(
        &clickhouse_app,
        &format!("/internal/clients/{}/behaviors", device_id(&MAC_A)),
    )
    .await;
    assert_eq!(local_a["data"]["items"].as_array().unwrap().len(), 2);
    assert_eq!(clickhouse_a["data"]["items"].as_array().unwrap().len(), 2);

    let local_unknown = send(&local_app, "/internal/clients/987654/behaviors").await;
    let clickhouse_unknown = send(&clickhouse_app, "/internal/clients/987654/behaviors").await;
    assert_eq!(local_unknown.0, StatusCode::NOT_FOUND);
    assert_eq!(clickhouse_unknown.0, StatusCode::NOT_FOUND);
    assert_eq!(clickhouse_unknown.1["error"]["code"], "not_found");
    let clickhouse_bad_query = send(
        &clickhouse_app,
        &format!("/internal/clients/{}/behaviors?from=0", device_id(&MAC_A)),
    )
    .await;
    assert_eq!(clickhouse_bad_query.0, StatusCode::BAD_REQUEST);
    assert_eq!(clickhouse_bad_query.1["error"]["code"], "invalid_query");

    let (_, local_summary) = send(&local_app, "/internal/insights/behaviors").await;
    let (_, clickhouse_summary) = send(&clickhouse_app, "/internal/insights/behaviors").await;
    assert_eq!(local_summary["data"]["availability_state"], "ready");
    assert_eq!(local_summary["data"]["active_count"], 4);
    assert_eq!(
        canonical(local_summary["data"].clone()),
        canonical(clickhouse_summary["data"].clone())
    );

    // Disabled ClickHouse means zero backend queries and zero worker activity.
    let queries_before = mock.queries.load(Ordering::SeqCst);
    let mut disabled = clickhouse_pipeline.state.clone();
    disabled.behavior_cache = crate::behavior::BehaviorCacheHandle::default();
    let disabled_app = internal_router(disabled);
    let (status, body) = send(
        &disabled_app,
        &format!("/internal/clients/{}/behaviors", device_id(&MAC_A)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["availability_state"], "disabled");
    let (_, summary) = send(&disabled_app, "/internal/insights/behaviors").await;
    assert_eq!(summary["data"]["availability_state"], "disabled");
    assert_eq!(
        mock.queries.load(Ordering::SeqCst),
        queries_before,
        "disabled ClickHouse behavior endpoints must issue zero queries"
    );
}

/// The cache must never merge the same device identity across gateways, even
/// though the `ClickHouse` device id is derived from the MAC alone.
#[tokio::test]
async fn clickhouse_feed_keeps_same_device_across_two_gateways_isolated() {
    let config = BehaviorConfig {
        enabled: true,
        ..BehaviorConfig::default()
    };
    let cache = BehaviorCache::new(&config);
    let mut scheduler = Scheduler::new(config, FROM, Arc::default(), CancellationToken::new());
    let alice = GatewayId(netqmon_storage::clickhouse::behavior_gateway_id("gw-alpha"));
    let beta = GatewayId(netqmon_storage::clickhouse::behavior_gateway_id("gw-beta"));
    for (index, (gateway, name)) in [(alice, "gw-alpha"), (beta, "gw-beta")]
        .into_iter()
        .enumerate()
    {
        let flows = (0..=10)
            .map(|minute| {
                flow(
                    &MAC_A,
                    5000,
                    [1, 1, 1, u8::try_from(index).unwrap()],
                    minute,
                    Direction::Upload,
                    10_000_000,
                    0,
                    FlowScope::Internet,
                )
            })
            .collect::<Vec<_>>();
        let changes = netqmon_storage::engine::clickhouse_behavior_changes(
            gateway,
            &flows,
            &[],
            TO.unsigned_abs(),
            TO.unsigned_abs(),
            32,
            |mac| mac == MAC_A,
        );
        let batch = crate::behavior::Batch {
            gateway: Arc::from(name),
            events: changes.events,
        };
        scheduler.ingest(batch, TO).await;
    }
    scheduler.tick(TO, 1, &cache).await;
    scheduler.tick(TO + MINUTE, 1, &cache).await;
    let snapshot = cache
        .handle()
        .snapshot_for_client(None, DeviceId(u64::try_from(device_id(&MAC_A)).unwrap()));
    assert_eq!(snapshot.items.len(), 2);
    let gateways = snapshot
        .items
        .iter()
        .map(|item| match item.group {
            netqmon_storage::behavior::BehaviorGroupKey::Device(group) => group.gateway_id,
            netqmon_storage::behavior::BehaviorGroupKey::Port(group) => group.gateway_id,
        })
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(gateways, std::collections::BTreeSet::from([alice, beta]));
}
