use std::collections::HashMap;
use std::ffi::OsString;
use std::path::Path;

use netqmon_protocol::PROTOCOL_VERSION;
use netqmon_protocol::v1::{
    Direction, EnrollRequest, FlowDelta, FlowLifecycle, FlowScope, TelemetryBatch,
};
use tempfile::tempdir;

use super::*;

const START_MS: u64 = 1_700_000_000_000;
const DAY_MS: u64 = 86_400_000;

fn config_from_pairs(pairs: &[(&str, &str)]) -> Result<CollectorConfig, ConfigError> {
    let mut map: HashMap<String, OsString> = HashMap::from([
        (
            "NETQMON_COLLECTOR_ENROLLMENT_TOKEN".to_owned(),
            OsString::from(ENROLLMENT_TOKEN),
        ),
        (
            "NETQMON_SESSION_SECRET".to_owned(),
            OsString::from(UI_TEST_SESSION_SECRET),
        ),
    ]);
    for (key, value) in pairs {
        map.insert((*key).to_owned(), OsString::from(value));
    }
    CollectorConfig::from_env_with(|key| map.get(key).cloned())
}

fn initialize_for_test(config: &CollectorConfig) -> Result<CollectorState, Box<dyn Error>> {
    let storage = open_configured_storage(config)?;
    let policy_service = Arc::new(
        PolicyService::open_in_memory().expect("in-memory test policy database must open"),
    );
    initialize_collector_state(
        config,
        storage,
        ClassifierHandle::test_default(),
        Arc::new(DisabledGeoProvider),
        DeviceIdentifier::load(Path::new("/missing/netqmon-test-mac-prefixes.json")),
        policy_service,
        false,
    )
}

fn telemetry_batch(gateway: &str, sequence: u64, time_ms: u64) -> TelemetryBatch {
    let mut batch = sample_batch(gateway, sequence);
    batch.sent_at = time_ms;
    batch.flows[0] = FlowDelta {
        ip_version: 4,
        protocol: 6,
        direction: Direction::Upload.into(),
        scope: FlowScope::Internet.into(),
        lifecycle: FlowLifecycle::Ended.into(),
        client_ip: vec![192, 0, 2, 50],
        client_port: 50000,
        remote_ip: vec![198, 51, 100, 1],
        remote_port: 443,
        first_seen_unix_ms: time_ms,
        last_seen_unix_ms: time_ms,
        upload_bytes: 256,
        packets: 2,
        ..FlowDelta::default()
    };
    batch
}

fn sqlite_table_names(connection: &rusqlite::Connection) -> Vec<String> {
    let mut stmt = connection
        .prepare("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name")
        .unwrap();
    stmt.query_map([], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap()
}

#[test]
fn default_backend_is_local() {
    let default_config = config_from_pairs(&[]).unwrap();
    assert_eq!(default_config.storage_backend, StorageBackendMode::Local);

    let empty_override = config_from_pairs(&[(STORAGE_BACKEND_ENV, "   ")]).unwrap();
    assert_eq!(empty_override.storage_backend, StorageBackendMode::Local);

    let explicit_local = config_from_pairs(&[(STORAGE_BACKEND_ENV, "LOCAL")]).unwrap();
    assert_eq!(explicit_local.storage_backend, StorageBackendMode::Local);

    for obsolete_backend in ["sqlite", "v2", "legacy"] {
        assert!(config_from_pairs(&[(STORAGE_BACKEND_ENV, obsolete_backend)]).is_err());
    }

    let clickhouse = config_from_pairs(&[(STORAGE_BACKEND_ENV, "ClickHouse")]).unwrap();
    assert_eq!(clickhouse.storage_backend, StorageBackendMode::ClickHouse);

    assert!(config_from_pairs(&[(STORAGE_BACKEND_ENV, "unknown-backend")]).is_err());

    let dir = tempdir().unwrap();
    let db_path = dir.path().join("default-start.db");
    let db_arg = db_path.to_str().unwrap();
    let runtime_config = config_from_pairs(&[("NETQMON_COLLECTOR_DATABASE_PATH", db_arg)]).unwrap();

    let state = initialize_for_test(&runtime_config).unwrap();
    assert!(state.traffic_queries.is_some());
    assert!(state.lock().traffic_store.is_some());
    let tables = sqlite_table_names(state.lock().storage.connection());
    assert!(
        tables
            .iter()
            .any(|name| name == "control_plane_schema_migrations")
    );
    assert!(!tables.iter().any(|name| name == "flow_sessions"));
}

#[test]
fn first_start_creates_separate_traffic_data_dir() {
    let dir = tempdir().unwrap();
    let local_root = dir.path().join("local-root");
    let control_db = local_root.join("netqmon.db");
    let default_traffic_dir = local_root.join("netqmon.db.traffic");
    let local_config = config_from_pairs(&[(
        "NETQMON_COLLECTOR_DATABASE_PATH",
        control_db.to_str().unwrap(),
    )])
    .unwrap();
    assert_eq!(local_config.storage_backend, StorageBackendMode::Local);
    assert_eq!(
        local_config.resolved_traffic_data_dir(),
        default_traffic_dir
    );

    let state = initialize_for_test(&local_config).unwrap();
    assert!(control_db.is_file());
    assert!(default_traffic_dir.is_dir());

    let tables = sqlite_table_names(state.lock().storage.connection());
    assert!(
        tables
            .iter()
            .any(|name| name == "control_plane_schema_migrations")
    );
    assert!(tables.iter().any(|name| name == "gateways"));
    assert!(
        !tables
            .iter()
            .any(|name| name == "flow_sessions" || name.starts_with("traffic_")),
        "control-plane DB must not contain traffic tables: {tables:?}"
    );

    for expected in [
        ".traffic-writer.lock",
        "ingest-seal.json",
        "ingest-checkpoint.json",
        "ingest-batches.log",
        "journal-0.log",
        "traffic-archive",
    ] {
        assert!(
            default_traffic_dir.join(expected).exists(),
            "missing initialized traffic entry: {expected}"
        );
    }

    let enrolled = state
        .enroll(&EnrollRequest {
            enrollment_token: ENROLLMENT_TOKEN.into(),
            boot_id: "boot-local".into(),
            agent_version: "1.2.0".into(),
            gateway_name: "local-router".into(),
            protocol_version: PROTOCOL_VERSION,
        })
        .unwrap();
    assert_eq!(
        state
            .accept_batch(&telemetry_batch(&enrolled.gateway_id, 1, START_MS))
            .unwrap(),
        BatchDisposition::Accepted
    );
    assert!(
        state
            .run_maintenance_at(true, START_MS + 35 * DAY_MS)
            .unwrap()
    );

    let archive_entries: Vec<String> =
        std::fs::read_dir(default_traffic_dir.join("traffic-archive"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
    assert!(
        archive_entries
            .iter()
            .any(|name| name.starts_with("manifest-") && name.ends_with(".json")),
        "expected manifest-*.json in traffic-archive: {archive_entries:?}"
    );
    assert!(
        archive_entries
            .iter()
            .any(|name| name.ends_with(".parquet")),
        "expected part-*.parquet in traffic-archive: {archive_entries:?}"
    );

    // Also verify explicit NETQMON_TRAFFIC_DATA_DIR creates a separate nested data dir.
    let explicit_root = dir.path().join("local-explicit");
    let explicit_db = explicit_root.join("control.db");
    let explicit_traffic_dir = explicit_root.join("nested").join("traffic");
    let explicit_config = config_from_pairs(&[
        (
            "NETQMON_COLLECTOR_DATABASE_PATH",
            explicit_db.to_str().unwrap(),
        ),
        (TRAFFIC_DATA_DIR_ENV, explicit_traffic_dir.to_str().unwrap()),
    ])
    .unwrap();
    let explicit_state = initialize_for_test(&explicit_config).unwrap();
    assert!(explicit_traffic_dir.join("ingest-seal.json").is_file());
    assert!(explicit_traffic_dir.join("traffic-archive").is_dir());
    drop(explicit_state);
}

#[test]
fn config_doc_matches_actual_switch() {
    let en_doc = include_str!("../../../../docs/controller-configuration.md");
    let zh_doc = include_str!("../../../../docs/controller-configuration.zh-CN.md");

    for (label, doc) in [
        ("docs/controller-configuration.md", en_doc),
        ("docs/controller-configuration.zh-CN.md", zh_doc),
    ] {
        for token in [
            STORAGE_BACKEND_ENV,
            DEFAULT_STORAGE_BACKEND,
            STORAGE_BACKEND_CLICKHOUSE,
            TRAFFIC_DATA_DIR_ENV,
            ".traffic",
            "traffic-archive",
            "journal-",
            "manifest-",
        ] {
            assert!(
                doc.contains(token),
                "{label} is missing documented token {token:?}"
            );
        }
    }
}
