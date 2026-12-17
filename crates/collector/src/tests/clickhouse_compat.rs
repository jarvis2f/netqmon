use super::*;
use netqmon_protocol::v1::DeviceObservation;
use netqmon_storage::ClickHouseClient;

#[derive(Debug)]
struct DistinctAsnGeo;

impl GeoProvider for DistinctAsnGeo {
    fn lookup(
        &self,
        ip: std::net::IpAddr,
    ) -> Result<Option<netqmon_geo::GeoRecord>, netqmon_geo::GeoError> {
        let std::net::IpAddr::V4(ip) = ip else {
            return Ok(None);
        };
        Ok(Some(netqmon_geo::GeoRecord {
            country_code: Some("US".to_owned()),
            country_name: Some("United States".to_owned()),
            asn: Some(u32::from(ip)),
            organization: Some("Test network".to_owned()),
            ..Default::default()
        }))
    }

    fn is_enabled(&self) -> bool {
        true
    }
}

struct TemporaryDatabase {
    admin: ClickHouseClient,
    name: String,
}

impl Drop for TemporaryDatabase {
    fn drop(&mut self) {
        if let Err(error) = self
            .admin
            .execute(&format!("DROP DATABASE {} SYNC", self.name))
        {
            eprintln!("failed to delete temporary ClickHouse database: {error}");
        }
    }
}

#[tokio::test]
#[ignore = "manual high-cardinality ClickHouse Geo benchmark"]
async fn clickhouse_geo_cardinality_benchmark() {
    let rows: u64 = std::env::var("NETQMON_BENCH_ROWS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100_000);
    let mut config = ClickHouseConfig {
        url: std::env::var("NETQMON_TEST_CLICKHOUSE_URL").expect("disposable ClickHouse URL"),
        database: std::env::var("NETQMON_TEST_CLICKHOUSE_DATABASE").expect("admin database"),
        user: std::env::var("NETQMON_TEST_CLICKHOUSE_USER").ok(),
        password: std::env::var("NETQMON_TEST_CLICKHOUSE_PASSWORD").ok(),
        timeout_ms: 120_000,
    };
    let admin = ClickHouseClient::new(config.clone());
    let name = format!(
        "netqmon_geo_bench_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    admin.execute(&format!("CREATE DATABASE {name}")).unwrap();
    let _database = TemporaryDatabase {
        admin,
        name: name.clone(),
    };
    config.database = name;
    let clickhouse = ClickHouseStorage::open(config).unwrap();
    clickhouse.client().execute(&format!("INSERT INTO traffic_scope_minute SELECT 1000,'gateway-1',1,1,1,'app','cat','example',leftPad(hex(toUInt32(number)),8,'0'),6,'tcp',toInt64(number % 1000),1,1,1 FROM numbers(1,{rows})")).unwrap();
    let state = CollectorState::with_geo_provider(
        ENROLLMENT_TOKEN,
        Storage::clickhouse(clickhouse),
        repository_rule_engine(),
        Arc::new(DistinctAsnGeo),
        PathBuf::from(DEFAULT_GEO_DIRECTORY),
        DeviceIdentifier::load(Path::new("/missing/netqmon-test-mac-prefixes.json")),
        IconCacheConfig::default(),
        Arc::new(PolicyService::open_in_memory().unwrap()),
        false,
    )
    .unwrap();
    let router = internal_router(state);
    let mut times = Vec::new();
    for _ in 0..5 {
        let start = std::time::Instant::now();
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/internal/geo")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let value = parse_json(response).await;
        assert_eq!(value["data"]["top_asns"].as_array().unwrap().len(), 5);
        times.push(start.elapsed().as_micros());
    }
    times.sort_unstable();
    let memory = std::fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .filter(|line| line.starts_with("VmRSS:") || line.starts_with("VmHWM:"))
        .map(str::to_owned)
        .collect::<Vec<_>>();
    eprintln!(
        "clickhouse_geo_rows={rows} p50_us={} max_us={} process_memory={memory:?}",
        times[2], times[4]
    );
}

#[tokio::test]
#[ignore = "requires a disposable ClickHouse server"]
async fn clickhouse_grouped_pages_match_v1_http_baseline() {
    let mut config = ClickHouseConfig {
        url: std::env::var("NETQMON_TEST_CLICKHOUSE_URL").expect("disposable ClickHouse URL"),
        database: std::env::var("NETQMON_TEST_CLICKHOUSE_DATABASE").expect("admin database"),
        user: std::env::var("NETQMON_TEST_CLICKHOUSE_USER").ok(),
        password: std::env::var("NETQMON_TEST_CLICKHOUSE_PASSWORD").ok(),
        ..ClickHouseConfig::default()
    };
    let admin = ClickHouseClient::new(config.clone());
    let name = format!(
        "netqmon_api_test_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    admin.execute(&format!("CREATE DATABASE {name}")).unwrap();
    let _database = TemporaryDatabase {
        admin,
        name: name.clone(),
    };
    config.database = name;
    let clickhouse = ClickHouseStorage::open(config).unwrap();
    let client = clickhouse.client();
    client.execute("INSERT INTO flow_sessions(id,gateway_id,device_id,ip_version,protocol,client_ip,client_port,remote_ip,remote_port,direction,application_id,category_id,protocol_id,organization_id,upload_bytes,download_bytes,packets,started_at,last_seen_at,checkpointed_at) VALUES
        ('a','gateway-1',1,4,6,'c0000201',1,'c6336401',443,1,'app-a','cat-x','tcp','org-a',100,20,2,1000,1000,1000),
        ('b','gateway-1',2,4,6,'c0000202',2,'c6336402',443,1,'app-a','cat-y','tcp','org-a',200,30,3,1000,2000,2000),
        ('c','gateway-1',1,4,6,'c0000201',3,'c6336403',443,1,'unknown','unknown','tcp','unknown',10,5,1,1000,1000,1000)").unwrap();
    client.execute("INSERT INTO devices(id,gateway_id,mac,identity_confidence,identity_evidence_json,first_seen,last_seen) VALUES
        (1,'gateway-1','020000000001','unknown','[]',1000,1000),
        (2,'gateway-1','020000000002','unknown','[]',1000,1000)").unwrap();
    client.execute("INSERT INTO traffic_device_minute(timestamp,gateway_id,device_id,upload_bytes,download_bytes,packets,flow_count) VALUES
        (1000,'gateway-1',1,100,20,2,1),(2000,'gateway-1',1,200,30,3,1),
        (2000,'gateway-1',2,200,30,3,1)").unwrap();
    client
        .execute(
            "INSERT INTO device_traffic_activity(gateway_id,device_id,last_traffic_seen) VALUES
        ('gateway-1',1,1000),('gateway-1',2,2000)",
        )
        .unwrap();
    client.execute("INSERT INTO traffic_application_minute(timestamp,gateway_id,application_id,category_id,upload_bytes,download_bytes,packets,flow_count) VALUES
        (1000,'gateway-1','app-a','cat-x',100,20,2,1),(2000,'gateway-1','app-a','cat-x',50,10,1,1),
        (2000,'gateway-1','app-a','cat-y',200,30,3,1),(1000,'gateway-1','protocol:tcp','unknown',10,5,1,1)").unwrap();
    client.execute("INSERT INTO traffic_domain_minute(timestamp,gateway_id,domain,upload_bytes,download_bytes,packets,flow_count) VALUES (1000,'gateway-1','a.example',100,20,2,1),(2000,'gateway-1','a.example',50,10,1,1),(1000,'gateway-1','b.example',10,5,1,1)").unwrap();
    client.execute("INSERT INTO traffic_scope_minute SELECT 1000,'gateway-1',1,1,1,'app','cat','example',leftPad(hex(toUInt32(number)),8,'0'),6,'tcp',toInt64(number % 1000),1,1,1 FROM numbers(1,5000)").unwrap();
    client.execute("INSERT INTO traffic_scope_minute VALUES (2000,'gateway-1',1,1,1,'app','cat','example','00001389',6,'tcp',9223372036854775807,9223372036854775807,1,1)").unwrap();
    client.execute("INSERT INTO traffic_scope_minute VALUES (3000,'gateway-1',1,1,1,'app','cat','example','00001389',6,'tcp',1,0,1,1)").unwrap();
    client.execute("INSERT INTO traffic_scope_minute VALUES (1000,'gateway-1',1,1,1,'app-a','cat-x','x.example','c6336401',6,'tcp',100,20,2,1)").unwrap();

    let clickhouse = CollectorState::with_geo_provider(
        ENROLLMENT_TOKEN,
        Storage::clickhouse(clickhouse),
        repository_rule_engine(),
        Arc::new(DistinctAsnGeo),
        PathBuf::from(DEFAULT_GEO_DIRECTORY),
        DeviceIdentifier::load(Path::new("/missing/netqmon-test-mac-prefixes.json")),
        IconCacheConfig::default(),
        Arc::new(PolicyService::open_in_memory().unwrap()),
        false,
    )
    .unwrap();
    let router = internal_router(clickhouse);
    // Captured from the original test's V1 fixture at bd2a951.
    // See crates/collector/src/query_api/store/tests/README.md for the generation command.
    for line in include_str!("clickhouse_v1_http_baseline.jsonl").lines() {
        let (uri, status, expected): (String, u16, serde_json::Value) =
            serde_json::from_str(line).unwrap();
        let response = router
            .clone()
            .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), status, "{uri}");
        assert_eq!(parse_json(response).await, expected, "{uri}");
    }
}

fn live_clickhouse_config() -> Option<ClickHouseConfig> {
    let url = std::env::var("NETQMON_TEST_CLICKHOUSE_URL")
        .or_else(|_| std::env::var("NETQMON_CLICKHOUSE_URL"))
        .ok()?;
    let database = std::env::var("NETQMON_TEST_CLICKHOUSE_DATABASE")
        .or_else(|_| std::env::var("NETQMON_CLICKHOUSE_DATABASE"))
        .unwrap_or_else(|_| "default".to_owned());
    Some(ClickHouseConfig {
        url,
        database,
        user: std::env::var("NETQMON_TEST_CLICKHOUSE_USER").ok(),
        password: std::env::var("NETQMON_TEST_CLICKHOUSE_PASSWORD").ok(),
        timeout_ms: 120_000,
    })
}

fn live_behavior_at(minute: i64) -> u64 {
    (864_000_000_i64 + minute * 60_000 + 1).unsigned_abs()
}

#[allow(clippy::too_many_arguments)]
fn live_behavior_flow(
    mac: &[u8],
    client_port: u16,
    remote: [u8; 4],
    minute: i64,
    direction: Direction,
    upload: u64,
    download: u64,
    scope: FlowScope,
) -> FlowDelta {
    let at = live_behavior_at(minute);
    FlowDelta {
        ip_version: 4,
        protocol: 6,
        client_ip: vec![192, 0, 2, 10],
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

fn live_behavior_batch(
    sequence: u64,
    flows: Vec<FlowDelta>,
    observations: Vec<DeviceObservation>,
) -> TelemetryBatch {
    let sent_at = flows
        .iter()
        .map(|flow| flow.last_seen_unix_ms)
        .max()
        .unwrap_or(live_behavior_at(10));
    TelemetryBatch {
        gateway_id: "gw-live".to_owned(),
        boot_id: "live-behavior-boot".to_owned(),
        sequence,
        sent_at,
        agent_version: "test".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        device_observations: observations,
        flows,
        ..Default::default()
    }
}

fn live_behavior_fixture() -> (TelemetryBatch, [u8; 6], [u8; 6], [u8; 6]) {
    const MAC_A: [u8; 6] = [0x02, 0, 0, 0, 0, 0x31];
    const MAC_B: [u8; 6] = [0x02, 0, 0, 0, 0, 0x32];
    const MAC_C: [u8; 6] = [0x02, 0, 0, 0, 0, 0x33];
    let mut flows = (0_u16..550)
        .map(|index| {
            let remote = match index {
                0..=253 => [192, 0, 2, u8::try_from(index + 1).unwrap()],
                254..=507 => [198, 51, 100, u8::try_from(index - 253).unwrap()],
                _ => [203, 0, 113, u8::try_from(index - 507).unwrap()],
            };
            live_behavior_flow(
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
        flows.push(live_behavior_flow(
            &MAC_B,
            6000,
            [1, 1, 1, 1],
            minute,
            Direction::Upload,
            10_000_000,
            0,
            FlowScope::Internet,
        ));
        flows.push(live_behavior_flow(
            &MAC_C,
            7000,
            [1, 1, 1, 2],
            minute,
            Direction::Download,
            0,
            10_000_000,
            FlowScope::Internet,
        ));
        flows.push(live_behavior_flow(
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
    let observations = [MAC_A, MAC_B, MAC_C]
        .into_iter()
        .enumerate()
        .map(|(index, mac)| DeviceObservation {
            mac: mac.to_vec(),
            ip: vec![192, 0, 2, 10],
            hostname: format!("live-client-{index}"),
            last_seen_unix_ms: live_behavior_at(10),
            dhcp: None,
        })
        .collect();
    (
        live_behavior_batch(1, flows, observations),
        MAC_A,
        MAC_B,
        MAC_C,
    )
}

#[tokio::test]
#[ignore = "requires a disposable ClickHouse server"]
#[allow(clippy::too_many_lines)]
async fn clickhouse_live_behavior_parity() {
    use crate::behavior::cache::BehaviorCache;
    use crate::behavior::scheduler::Scheduler;
    use crate::behavior::{BehaviorConfig, CancellationToken, Handoff};

    let Some(mut config) = live_clickhouse_config() else {
        eprintln!("skipping live ClickHouse behavior parity: no server configured");
        return;
    };
    let admin = ClickHouseClient::new(config.clone());
    let name = format!(
        "netqmon_behavior_test_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    admin.execute(&format!("CREATE DATABASE {name}")).unwrap();
    let _database = TemporaryDatabase {
        admin,
        name: name.clone(),
    };
    config.database = name;
    let clickhouse = ClickHouseStorage::open(config).unwrap();
    let mut state = CollectorState::with_geo_provider(
        ENROLLMENT_TOKEN,
        Storage::clickhouse(clickhouse),
        repository_rule_engine(),
        Arc::new(DisabledGeoProvider),
        PathBuf::from(DEFAULT_GEO_DIRECTORY),
        DeviceIdentifier::load(Path::new("/missing/netqmon-test-mac-prefixes.json")),
        IconCacheConfig::default(),
        Arc::new(PolicyService::open_in_memory().unwrap()),
        false,
    )
    .unwrap();
    state
        .lock()
        .storage
        .save_gateway("gw-live", "live", "test", &[1; 32], live_behavior_at(10))
        .unwrap();

    let behavior_config = BehaviorConfig {
        enabled: true,
        ..BehaviorConfig::default()
    };
    let (handoff, mut receiver) = Handoff::channel(&behavior_config);
    let mut scheduler = Scheduler::new(
        behavior_config.clone(),
        864_000_000,
        Arc::default(),
        CancellationToken::new(),
    );
    let cache = BehaviorCache::new(&behavior_config);
    state.behavior_cache = cache.handle();
    state.lock().behavior = Some(handoff);

    let (batch, mac_a, mac_b, mac_c) = live_behavior_fixture();
    let sent_at = batch.sent_at;
    assert_eq!(
        state
            .lock()
            .persist_classified_batch(&batch, &[], &[], sent_at)
            .unwrap(),
        netqmon_storage::PersistDisposition::Accepted
    );
    let events = receiver.try_recv().expect("live commit must feed behavior");
    scheduler
        .ingest(events, i64::try_from(sent_at).unwrap())
        .await;
    let to = 864_000_000 + 10 * 60_000;
    scheduler.tick(to, 1, &cache).await;
    scheduler.tick(to + 60_000, 1, &cache).await;
    assert_eq!(scheduler.metrics.ticks_completed, 2);

    let app = internal_router(state);
    let device_id =
        |mac: &[u8]| i64::try_from(netqmon_storage::clickhouse::behavior_device_id(mac)).unwrap();
    for (mac, expected) in [
        (&mac_a, vec!["multi_peer_upload", "sustained_upload"]),
        (&mac_b, vec!["sustained_upload"]),
        (&mac_c, vec!["sustained_download"]),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/internal/clients/{}/behaviors", device_id(mac)))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = parse_json(response).await;
        assert_eq!(body["data"]["availability_state"], "ready");
        assert_eq!(body["data"]["coverage"]["completeness"], "complete");
        let mut ids = body["data"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["behavior_id"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>();
        ids.sort();
        let mut expected = expected.into_iter().map(str::to_owned).collect::<Vec<_>>();
        expected.sort();
        assert_eq!(ids, expected, "unexpected live behavior items");
    }
}
