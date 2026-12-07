use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use netqmon_protocol::v1::{DeviceObservation, FlowDelta, FlowLifecycle, TelemetryBatch};
use netqmon_storage::{
    ClickHouseClient, ClickHouseConfig, ClickHouseStorage, DeviceIdentityUpdate, FlowAttribution,
    RetentionPolicy, Storage,
};

static NEXT_DATABASE: AtomicU64 = AtomicU64::new(0);

struct TestDatabase {
    admin: ClickHouseClient,
    config: ClickHouseConfig,
}

impl TestDatabase {
    fn open(&self) -> ClickHouseStorage {
        ClickHouseStorage::open(self.config.clone()).unwrap()
    }
}

impl Drop for TestDatabase {
    fn drop(&mut self) {
        if let Err(error) = self
            .admin
            .execute(&format!("DROP DATABASE {} SYNC", self.config.database))
        {
            eprintln!(
                "failed to remove ClickHouse test database {}: {error}",
                self.config.database
            );
        }
    }
}

fn disposable_clickhouse() -> TestDatabase {
    let mut config = ClickHouseConfig {
        url: std::env::var("NETQMON_TEST_CLICKHOUSE_URL").expect("disposable server URL"),
        database: std::env::var("NETQMON_TEST_CLICKHOUSE_DATABASE")
            .expect("disposable database name"),
        user: std::env::var("NETQMON_TEST_CLICKHOUSE_USER").ok(),
        password: std::env::var("NETQMON_TEST_CLICKHOUSE_PASSWORD").ok(),
        ..Default::default()
    };
    let admin = ClickHouseClient::new(config.clone());
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    config.database = format!(
        "netqmon_test_{}_{timestamp}_{}",
        std::process::id(),
        NEXT_DATABASE.fetch_add(1, Ordering::Relaxed)
    );
    admin
        .execute(&format!("CREATE DATABASE {}", config.database))
        .unwrap();
    TestDatabase { admin, config }
}

fn device_type_fixture(gateway_id: String, now: u64) -> (TelemetryBatch, DeviceIdentityUpdate) {
    let mac = vec![2, 0, 0, 0, 0, 99];
    let batch = TelemetryBatch {
        gateway_id,
        boot_id: "device-type-test".into(),
        sequence: 1,
        sent_at: now,
        device_observations: vec![DeviceObservation {
            mac: mac.clone(),
            ip: vec![192, 0, 2, 99],
            hostname: "device-type-test".into(),
            last_seen_unix_ms: now,
            dhcp: None,
        }],
        flows: vec![FlowDelta {
            client_mac: mac.clone(),
            client_ip: vec![192, 0, 2, 99],
            client_port: 50000,
            remote_ip: vec![198, 51, 100, 1],
            remote_port: 443,
            protocol: 6,
            ip_version: 4,
            first_seen_unix_ms: now,
            last_seen_unix_ms: now,
            upload_bytes: 100,
            lifecycle: FlowLifecycle::Ended as i32,
            ..Default::default()
        }],
        ..Default::default()
    };
    let identity = DeviceIdentityUpdate {
        mac,
        vendor: None,
        device_type: Some("laptop".into()),
        os_family: None,
        model: None,
        confidence: Some("high".into()),
        vendor_confidence: 0.0,
        device_type_confidence: 0.9,
        os_confidence: 0.0,
        model_confidence: 0.0,
        private_mac: false,
        evidence_json: "[]".into(),
        evidence: vec![],
    };
    (batch, identity)
}

#[test]
#[ignore = "requires a disposable ClickHouse database"]
fn partial_write_retry_keeps_counters_and_one_acceptance() {
    let database = disposable_clickhouse();
    let now = 1_700_000_000_000;
    let gateway_id = format!("partial-write-{}", std::process::id());
    let (batch, identity) = device_type_fixture(gateway_id.clone(), now);
    let attribution = FlowAttribution {
        application_id: "partial-write-test".into(),
        ..Default::default()
    };
    let mut storage = Storage::clickhouse(database.open());
    storage
        .save_gateway(&gateway_id, "test", "test", &[42; 32], now)
        .unwrap();
    let table = format!("{}.traffic_device_minute", database.config.database);
    let broken = format!("{}.traffic_device_minute_broken", database.config.database);
    database
        .admin
        .execute(&format!("RENAME TABLE {table} TO {broken}"))
        .unwrap();
    let persist = |storage: &mut Storage| {
        storage.persist_classified_batch(
            &batch,
            std::slice::from_ref(&attribution),
            std::slice::from_ref(&identity),
            now,
        )
    };
    let assert_state = |storage: &Storage, accepted: &str| {
        let client = storage.clickhouse_storage().unwrap().client();
        let result = client.query_json(
            "SELECT toString(sum(upload_bytes)) AS upload, toString(sum(download_bytes)) AS download,
                    (SELECT toString(count()) FROM ingest_batches) AS accepted
             FROM traffic_total_minute FORMAT JSON"
        ).unwrap();
        let row = &result["data"][0];
        assert_eq!(row["upload"], "100");
        assert_eq!(row["download"], "0");
        assert_eq!(row["accepted"], accepted);
    };
    assert!(persist(&mut storage).is_err());
    assert_state(&storage, "0");
    database
        .admin
        .execute(&format!("RENAME TABLE {broken} TO {table}"))
        .unwrap();
    assert_eq!(
        persist(&mut storage).unwrap(),
        netqmon_storage::PersistDisposition::Accepted
    );
    assert_eq!(
        persist(&mut storage).unwrap(),
        netqmon_storage::PersistDisposition::Duplicate
    );
    assert_state(&storage, "1");
}

#[test]
#[ignore = "requires a disposable ClickHouse database"]
fn manual_device_type_survives_clickhouse_ingestion_and_restores_auto() {
    let database = disposable_clickhouse();
    let mut storage = Storage::clickhouse(database.open());
    let now = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    let gateway_id = format!("device-type-{}-{now}", std::process::id());
    storage
        .save_gateway(&gateway_id, "test", "test", &[42; 32], now)
        .unwrap();
    let (mut batch, mut identity) = device_type_fixture(gateway_id, now);
    let attribution = FlowAttribution {
        application_id: "device-type-test".into(),
        ..Default::default()
    };
    storage
        .persist_classified_batch(
            &batch,
            std::slice::from_ref(&attribution),
            std::slice::from_ref(&identity),
            now,
        )
        .unwrap();
    let clients = storage
        .clickhouse_storage()
        .unwrap()
        .query_clients(200, 0)
        .unwrap()
        .0;
    let client = clients
        .iter()
        .find(|row| row["hostname"] == "device-type-test")
        .unwrap();
    let id = client["id"].as_i64().unwrap();
    storage
        .update_client(id, Some(Some("Office")), Some(Some("printer")))
        .unwrap();

    for sequence in 2..=3 {
        if sequence == 3 {
            drop(storage);
            storage = Storage::clickhouse(database.open());
        }
        batch.sequence = sequence;
        batch.sent_at = now + sequence;
        batch.device_observations[0].last_seen_unix_ms = now + sequence;
        identity.device_type = Some("desktop".into());
        storage
            .persist_classified_batch(
                &batch,
                std::slice::from_ref(&attribution),
                std::slice::from_ref(&identity),
                now + sequence,
            )
            .unwrap();
        let backend = storage.clickhouse_storage().unwrap();
        let detail = backend.query_client_detail(id).unwrap().unwrap();
        assert_eq!(detail["client"]["identity"]["device_type"], "printer");
        assert_eq!(
            detail["client"]["identity"]["device_type_override"],
            "printer"
        );
        assert_eq!(detail["client"]["name"], "Office");
        let clients = backend.query_clients(200, 0).unwrap().0;
        let client = clients.iter().find(|row| row["id"] == id).unwrap();
        assert_eq!(client["identity"]["device_type"], "printer");
        let related = backend
            .query_application_related(
                "device-type-test",
                None,
                "clients",
                now,
                now + 1000,
                200,
                0,
                true,
            )
            .unwrap();
        assert_eq!(related[0]["identity"]["device_type"], "printer");
    }
    storage.update_client(id, None, Some(None)).unwrap();
    let detail = storage
        .clickhouse_storage()
        .unwrap()
        .query_client_detail(id)
        .unwrap()
        .unwrap();
    assert_eq!(detail["client"]["identity"]["device_type"], "desktop");
    assert!(detail["client"]["identity"]["device_type_override"].is_null());
}

#[test]
#[ignore = "requires a disposable ClickHouse database"]
fn late_dpi_updates_only_matching_sessions_without_changing_counters() {
    let database = disposable_clickhouse();
    let backend = database.open();
    let one_flow_id = format!(
        "one:4:6:{:x?}:50000:{:x?}:443:2",
        [192, 0, 2, 2],
        [198, 51, 100, 1]
    );
    let two_flow_id = format!(
        "two:4:6:{:x?}:50000:{:x?}:443:0",
        [192, 0, 2, 2],
        [198, 51, 100, 1]
    );
    backend
        .client()
        .execute(&format!(
            "INSERT INTO flow_sessions
        (id,gateway_id,ip_version,protocol,client_ip,client_port,remote_ip,remote_port,direction,
         application_id,category_id,traffic_role,protocol_id,upload_bytes,download_bytes,
         packets,started_at,last_seen_at,ended_at,checkpointed_at,classification_evidence_json)
        VALUES ('{one_flow_id}','one',4,6,'c0000202',50000,'c6336401',443,2,
          'tracker','p2p','tracker_service','unknown',123,456,8,1000,2000,2000,2000,'[]'),
        ('{two_flow_id}','two',4,6,'c0000202',50000,'c6336401',443,0,
          'tracker','p2p','tracker_service','unknown',123,456,8,1000,2000,2000,2000,'[]')",
        ))
        .unwrap();
    let mut storage = Storage::clickhouse(backend);
    let flow = FlowDelta {
        ip_version: 4,
        protocol: 6,
        client_ip: vec![192, 0, 2, 2],
        client_port: 50000,
        remote_ip: vec![198, 51, 100, 1],
        remote_port: 443,
        first_seen_unix_ms: 1000,
        last_seen_unix_ms: 1500,
        ..Default::default()
    };
    let attribution = FlowAttribution {
        protocol_id: "tls".into(),
        protocol_confidence: 1.0,
        evidence_json: r#"[{"type":"dpi","source":"ndpi","value":"tls"}]"#.into(),
        ..Default::default()
    };
    storage.reclassify_flow("one", &flow, &attribution).unwrap();
    let rows = storage.clickhouse_storage().unwrap().client().query_json(
        &format!("SELECT gateway_id,protocol_id,application_id,category_id,traffic_role,upload_bytes,download_bytes,packets
         FROM flow_sessions FINAL WHERE id IN ('{one_flow_id}', '{two_flow_id}') ORDER BY gateway_id")).unwrap();
    let rows = rows["data"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["protocol_id"], "tls");
    assert_eq!(rows[1]["protocol_id"], "unknown");
    assert_eq!(rows[0]["application_id"], "tracker");
    assert_eq!(rows[0]["category_id"], "p2p");
    assert_eq!(rows[0]["traffic_role"], "tracker_service");
    assert_eq!(rows[0]["upload_bytes"], "123");
    assert_eq!(rows[0]["download_bytes"], "456");
    assert_eq!(rows[0]["packets"], "8");
}

#[test]
#[ignore = "requires a disposable ClickHouse database"]
fn protocol_applications_are_listed_separately_from_clickhouse() {
    let database = disposable_clickhouse();
    let backend = database.open();
    let storage = Storage::clickhouse(backend);
    let now = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    let gateway_id = format!("protocol-app-{}-{now}", std::process::id());
    let (before_applications, _) = storage
        .clickhouse_storage()
        .unwrap()
        .query_applications_for_window(100, 0, None)
        .unwrap();
    let previous_tls = before_applications
        .iter()
        .find(|app| app["application_id"] == "protocol:tls");
    let previous_upload_bytes = previous_tls
        .and_then(|app| app["upload_bytes"].as_i64())
        .unwrap_or_default();
    let previous_download_bytes = previous_tls
        .and_then(|app| app["download_bytes"].as_i64())
        .unwrap_or_default();
    let previous_flow_count = previous_tls
        .and_then(|app| app["flow_count"].as_i64())
        .unwrap_or_default();

    let timestamp = i64::try_from(now).unwrap() / 60_000 * 60_000;
    let flow_id = format!("{gateway_id}:4:6:c0000202:50000:c6336401:443:0");
    let client = storage.clickhouse_storage().unwrap().client();
    client
        .execute(&format!(
            "INSERT INTO flow_sessions
             (id,gateway_id,ip_version,protocol,client_ip,client_port,remote_ip,remote_port,direction,
              application_id,category_id,traffic_role,protocol_id,upload_bytes,download_bytes,
              packets,started_at,last_seen_at,ended_at,checkpointed_at,classification_evidence_json)
             VALUES ('{flow_id}','{gateway_id}',4,6,'c0000202',50000,'c6336401',443,0,
               'unknown','unknown','unknown','tls',123,456,8,{now},{now},NULL,{now},'[]')"
        ))
        .unwrap();
    client
        .insert_json_each_row(
            "traffic_application_minute",
            &[serde_json::json!({
                "timestamp": timestamp,
                "gateway_id": gateway_id,
                "application_id": "protocol:tls",
                "category_id": "unknown",
                "upload_bytes": 123,
                "download_bytes": 456,
                "packets": 8,
                "flow_count": 1,
            })],
        )
        .unwrap();

    let (applications, total) = storage
        .clickhouse_storage()
        .unwrap()
        .query_applications_for_window(100, 0, None)
        .unwrap();
    let app = applications
        .iter()
        .find(|app| app["application_id"] == "protocol:tls")
        .expect("TLS-only traffic should be returned as a separate application item");
    assert!(total >= 1);
    assert_eq!(app["category_id"], "unknown");
    assert_eq!(
        app["upload_bytes"].as_i64(),
        Some(previous_upload_bytes + 123)
    );
    assert_eq!(
        app["download_bytes"].as_i64(),
        Some(previous_download_bytes + 456)
    );
    assert_eq!(app["flow_count"].as_i64(), Some(previous_flow_count + 1));
}

#[test]
#[ignore = "requires a disposable ClickHouse database"]
fn self_host_client_identity_is_single_application_per_ip() {
    let database = disposable_clickhouse();
    let backend = database.open();
    let mut storage = Storage::clickhouse(backend);
    let now = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    let gateway_id = format!("self-host-{}-{now}", std::process::id());
    let server_ip = vec![192, 0, 2, 31];
    let mac = vec![2, 0, 0, 0, 0, 31];
    assert!(
        storage
            .save_gateway(&gateway_id, "self-host-test", "test", &[42; 32], now)
            .unwrap()
    );
    let mut batch = TelemetryBatch {
        gateway_id,
        boot_id: "self-host-test".into(),
        sequence: 1,
        sent_at: now,
        device_observations: vec![DeviceObservation {
            mac,
            ip: server_ip.clone(),
            hostname: "server".into(),
            last_seen_unix_ms: now,
            dhcp: None,
        }],
        flows: vec![FlowDelta {
            remote_ip: server_ip,
            remote_port: 8096,
            protocol: 6,
            last_seen_unix_ms: now,
            ..Default::default()
        }],
        ..Default::default()
    };
    let attribution = |application_id: &str| FlowAttribution {
        application_id: application_id.into(),
        application_confidence: 0.99,
        confidence: 0.99,
        evidence_json: r#"[{"type":"self_host_application","source":"rule","weight":0.99}]"#.into(),
        ..Default::default()
    };
    storage
        .persist_classified_batch(&batch, &[attribution("jellyfin")], &[], now)
        .unwrap();
    let clients = storage
        .clickhouse_storage()
        .unwrap()
        .query_clients(200, 0)
        .unwrap()
        .0;
    let client = clients
        .iter()
        .find(|client| client["hostname"] == "server")
        .unwrap();
    assert_eq!(
        client["self_host_application"]["application_id"],
        "jellyfin"
    );

    batch.sequence = 2;
    batch.sent_at += 1;
    batch.flows[0].remote_port = 8123;
    batch.flows[0].last_seen_unix_ms += 1;
    storage
        .persist_classified_batch(&batch, &[attribution("home_assistant")], &[], now + 1)
        .unwrap();
    let clients = storage
        .clickhouse_storage()
        .unwrap()
        .query_clients(200, 0)
        .unwrap()
        .0;
    let client = clients
        .iter()
        .find(|client| client["hostname"] == "server")
        .unwrap();
    assert!(client["self_host_application"].is_null());
}

#[test]
#[ignore = "requires a disposable ClickHouse database"]
fn retention_removes_expired_incremental_rollup_metadata() {
    let database = disposable_clickhouse();
    let backend = database.open();
    let mut storage = Storage::clickhouse(backend);
    let now = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    let gateway_id = format!("rollup-retention-{}-{now}", std::process::id());
    let day_ms = 24 * 60 * 60 * 1_000_i64;
    let markers = [
        ("minute", i64::try_from(now).unwrap() - 10 * day_ms),
        ("minute", i64::try_from(now).unwrap() - day_ms),
        ("hour", i64::try_from(now).unwrap() - 40 * day_ms),
        ("hour", i64::try_from(now).unwrap() - 10 * day_ms),
    ];
    let dirty_rows = markers
        .iter()
        .map(|(period, timestamp)| {
            serde_json::json!({
                "gateway_id": gateway_id,
                "dimension": "total",
                "period": period,
                "timestamp": timestamp,
                "version": 1,
            })
        })
        .collect::<Vec<_>>();
    let progress_rows = markers
        .iter()
        .map(|(period, timestamp)| {
            serde_json::json!({
                "gateway_id": gateway_id,
                "dimension": "total",
                "period": period,
                "timestamp": timestamp,
                "processed_version": 1,
            })
        })
        .collect::<Vec<_>>();
    let client = storage.clickhouse_storage().unwrap().client();
    client
        .insert_json_each_row("traffic_rollup_dirty", &dirty_rows)
        .unwrap();
    client
        .insert_json_each_row("traffic_rollup_progress", &progress_rows)
        .unwrap();

    storage
        .run_retention(
            now,
            RetentionPolicy {
                flow_sessions_days: 0,
                dns_days: 0,
                minute_days: 7,
                hour_days: 30,
                day_days: 0,
            },
        )
        .unwrap();

    let minute_cutoff = i64::try_from(now).unwrap() - 7 * day_ms;
    let hour_cutoff = i64::try_from(now).unwrap() - 30 * day_ms;
    for table in ["traffic_rollup_dirty", "traffic_rollup_progress"] {
        let result = storage
            .clickhouse_storage()
            .unwrap()
            .client()
            .query_json(&format!(
                "SELECT countIf(period = 'minute' AND timestamp < {minute_cutoff}) AS expired_minutes,
                        countIf(period = 'hour' AND timestamp < {hour_cutoff}) AS expired_hours,
                        count() AS retained
                 FROM {table} WHERE gateway_id = '{gateway_id}' FORMAT JSON"
            ))
            .unwrap();
        let row = &result["data"][0];
        let count = |field: &str| {
            row[field]
                .as_u64()
                .or_else(|| row[field].as_str().and_then(|value| value.parse().ok()))
                .unwrap_or_default()
        };
        assert_eq!(count("expired_minutes"), 0, "{table}");
        assert_eq!(count("expired_hours"), 0, "{table}");
        assert_eq!(count("retained"), 2, "{table}");
    }
}
