use super::*;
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
