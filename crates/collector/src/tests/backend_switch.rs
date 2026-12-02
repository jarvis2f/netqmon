use std::collections::HashMap;
use std::ffi::OsString;
use std::path::Path;

#[cfg(feature = "storage-v2")]
use netqmon_protocol::PROTOCOL_VERSION;
#[cfg(feature = "storage-v2")]
use netqmon_protocol::v1::{
    Direction, EnrollRequest, FlowDelta, FlowLifecycle, FlowScope, TelemetryBatch,
};
#[cfg(feature = "storage-v2")]
use sha2::{Digest, Sha256};
use tempfile::tempdir;

use super::*;

#[cfg(feature = "storage-v2")]
const START_MS: u64 = 1_700_000_000_000;
#[cfg(feature = "storage-v2")]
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

#[cfg(feature = "storage-v2")]
fn create_legacy_v1_fixture(path: &Path) {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).unwrap();
    }
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.execute_batch(
        "CREATE TABLE gateways(id TEXT PRIMARY KEY, name TEXT NOT NULL);
         CREATE TABLE flow_sessions(
             id TEXT PRIMARY KEY,
             gateway_id TEXT NOT NULL,
             upload_bytes INTEGER NOT NULL,
             download_bytes INTEGER NOT NULL
         );
         CREATE TABLE traffic_total_minute(
             timestamp INTEGER NOT NULL,
             gateway_id TEXT NOT NULL,
             upload_bytes INTEGER NOT NULL,
             download_bytes INTEGER NOT NULL
         );
         INSERT INTO gateways(id, name) VALUES ('gw-1', 'legacy-router');
         INSERT INTO flow_sessions(id, gateway_id, upload_bytes, download_bytes)
             VALUES ('flow-1', 'gw-1', 256, 0);
         INSERT INTO traffic_total_minute(timestamp, gateway_id, upload_bytes, download_bytes)
             VALUES (1700000000000, 'gw-1', 256, 0);",
    )
    .unwrap();
}

#[cfg(feature = "storage-v2")]
fn v2_batch(gateway: &str, sequence: u64, time_ms: u64) -> TelemetryBatch {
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

#[cfg(feature = "storage-v2")]
fn sqlite_table_names(connection: &rusqlite::Connection) -> Vec<String> {
    let mut stmt = connection
        .prepare("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name")
        .unwrap();
    stmt.query_map([], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap()
}

#[cfg(feature = "storage-v2")]
fn file_sha256(path: &Path) -> [u8; 32] {
    Sha256::digest(std::fs::read(path).unwrap()).into()
}

#[test]
fn default_backend_is_v2() {
    let default_config = config_from_pairs(&[]).unwrap();
    assert_eq!(default_config.storage_backend, StorageBackendMode::V2);

    let empty_override = config_from_pairs(&[(STORAGE_BACKEND_ENV, "   ")]).unwrap();
    assert_eq!(empty_override.storage_backend, StorageBackendMode::V2);

    let explicit_v2 = config_from_pairs(&[(STORAGE_BACKEND_ENV, "V2")]).unwrap();
    assert_eq!(explicit_v2.storage_backend, StorageBackendMode::V2);

    let alias_sqlite = config_from_pairs(&[(STORAGE_BACKEND_ENV, "sqlite")]).unwrap();
    assert_eq!(alias_sqlite.storage_backend, StorageBackendMode::V2);

    assert!(config_from_pairs(&[(STORAGE_BACKEND_ENV, "LEGACY")]).is_err());

    let clickhouse = config_from_pairs(&[(STORAGE_BACKEND_ENV, "ClickHouse")]).unwrap();
    assert_eq!(clickhouse.storage_backend, StorageBackendMode::ClickHouse);

    assert!(config_from_pairs(&[(STORAGE_BACKEND_ENV, "unknown-backend")]).is_err());

    let dir = tempdir().unwrap();
    let db_path = dir.path().join("default-start.db");
    let db_arg = db_path.to_str().unwrap();
    let runtime_config = config_from_pairs(&[("NETQMON_COLLECTOR_DATABASE_PATH", db_arg)]).unwrap();

    #[cfg(feature = "storage-v2")]
    {
        let state = initialize_for_test(&runtime_config).unwrap();
        assert!(state.v2_queries.is_some());
        assert!(state.lock().v2_traffic.is_some());
        let tables = sqlite_table_names(state.lock().storage.connection());
        assert!(
            tables
                .iter()
                .any(|name| name == "control_plane_schema_migrations")
        );
        assert!(!tables.iter().any(|name| name == "flow_sessions"));
    }

    #[cfg(not(feature = "storage-v2"))]
    {
        let err = initialize_for_test(&runtime_config)
            .err()
            .expect("default V2 backend without storage-v2 feature must fail closed");
        let msg = err.to_string();
        assert!(msg.contains("storage-v2"), "{msg}");
        assert!(msg.contains(STORAGE_BACKEND_CLICKHOUSE), "{msg}");
        assert!(!msg.contains("legacy"), "{msg}");
        assert!(!db_path.exists());
    }
}

#[cfg(feature = "storage-v2")]
#[test]
fn v2_first_start_creates_separate_data_dir() {
    let dir = tempdir().unwrap();
    let v1_dir = dir.path().join("v1-root");
    std::fs::create_dir_all(&v1_dir).unwrap();
    let v1_db = v1_dir.join("netqmon.db");
    create_legacy_v1_fixture(&v1_db);
    let v1_hash = file_sha256(&v1_db);
    let v1_entries_before = std::fs::read_dir(&v1_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect::<Vec<_>>();

    // Initialize V2 in its own clean directory without touching the V1 directory.
    let v2_root = dir.path().join("v2-root");
    let v2_control_db = v2_root.join("netqmon.db");
    let default_v2_dir = v2_root.join("netqmon.db.v2");
    let v2_config = config_from_pairs(&[(
        "NETQMON_COLLECTOR_DATABASE_PATH",
        v2_control_db.to_str().unwrap(),
    )])
    .unwrap();
    assert_eq!(v2_config.storage_backend, StorageBackendMode::V2);
    assert_eq!(v2_config.resolved_v2_data_dir(), default_v2_dir);

    let state = initialize_for_test(&v2_config).unwrap();
    assert!(v2_control_db.is_file());
    assert!(default_v2_dir.is_dir());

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
        "V2 control-plane DB must not contain V1 traffic tables: {tables:?}"
    );

    for expected in [
        ".v2-writer.lock",
        "ingest-seal.json",
        "ingest-checkpoint.json",
        "ingest-batches.log",
        "journal-0.log",
        "traffic-archive",
    ] {
        assert!(
            default_v2_dir.join(expected).exists(),
            "missing initialized V2 entry: {expected}"
        );
    }

    let enrolled = state
        .enroll(&EnrollRequest {
            enrollment_token: ENROLLMENT_TOKEN.into(),
            boot_id: "boot-v2".into(),
            agent_version: "2.0.0".into(),
            gateway_name: "v2-router".into(),
            protocol_version: PROTOCOL_VERSION,
        })
        .unwrap();
    assert_eq!(
        state
            .accept_batch(&v2_batch(&enrolled.gateway_id, 1, START_MS))
            .unwrap(),
        BatchDisposition::Accepted
    );
    assert!(
        state
            .run_maintenance_at(true, START_MS + 35 * DAY_MS)
            .unwrap()
    );

    let archive_entries: Vec<String> = std::fs::read_dir(default_v2_dir.join("traffic-archive"))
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

    // Also verify explicit NETQMON_STORAGE_V2_QUERY_DIR creates a separate nested data dir.
    let explicit_v2_root = dir.path().join("v2-explicit");
    let explicit_db = explicit_v2_root.join("control.db");
    let explicit_traffic_dir = explicit_v2_root.join("nested").join("traffic-v2");
    let explicit_config = config_from_pairs(&[
        (
            "NETQMON_COLLECTOR_DATABASE_PATH",
            explicit_db.to_str().unwrap(),
        ),
        (STORAGE_V2_DIR_ENV, explicit_traffic_dir.to_str().unwrap()),
    ])
    .unwrap();
    let explicit_state = initialize_for_test(&explicit_config).unwrap();
    assert!(explicit_traffic_dir.join("ingest-seal.json").is_file());
    assert!(explicit_traffic_dir.join("traffic-archive").is_dir());
    drop(explicit_state);

    // V1 directory and file remained completely untouched.
    assert_eq!(file_sha256(&v1_db), v1_hash);
    let v1_entries_after = std::fs::read_dir(&v1_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect::<Vec<_>>();
    assert_eq!(v1_entries_after, v1_entries_before);
}

#[cfg(feature = "storage-v2")]
#[test]
fn v1_traffic_db_blocks_default_startup_with_guidance() {
    // 1. Existing V1 traffic DB blocks default V2 startup without modifying or deleting it,
    //    and explains previous-release rollback.
    {
        let dir = tempdir().unwrap();
        let legacy_db = dir.path().join("netqmon.db");
        let v2_dir = dir.path().join("netqmon.db.v2");

        create_legacy_v1_fixture(&legacy_db);
        let before_hash = file_sha256(&legacy_db);
        let before_mtime = std::fs::metadata(&legacy_db).unwrap().modified().unwrap();

        let default_cfg = config_from_pairs(&[(
            "NETQMON_COLLECTOR_DATABASE_PATH",
            legacy_db.to_str().unwrap(),
        )])
        .unwrap();
        assert_eq!(default_cfg.storage_backend, StorageBackendMode::V2);
        let err = initialize_for_test(&default_cfg)
            .err()
            .expect("default V2 startup must fail closed on V1 traffic DB");
        let msg = err.to_string();
        assert!(msg.contains(".v1.bak"), "{msg}");
        assert!(msg.contains("Reset"), "{msg}");
        assert!(msg.contains("Impact"), "{msg}");
        assert!(
            msg.contains("previous V1 release"),
            "error guidance must explain deploying the previous V1 release for rollback: {msg}"
        );
        assert!(
            !v2_dir.exists(),
            "V2 dir must not be created on fail-closed"
        );
        assert_eq!(file_sha256(&legacy_db), before_hash);
        assert_eq!(
            std::fs::metadata(&legacy_db).unwrap().modified().unwrap(),
            before_mtime
        );

        let raw_v1 = rusqlite::Connection::open(&legacy_db).unwrap();
        let sessions: i64 = raw_v1
            .query_row("SELECT COUNT(*) FROM flow_sessions", [], |row| row.get(0))
            .unwrap();
        assert_eq!(sessions, 1);
    }

    // 2. Non-empty WAL sidecar blocks default V2 startup with RequiresManualConfirmation
    //    guidance without modifying or checkpointing source files.
    {
        let writer_dir = tempdir().unwrap();
        let writer_db = writer_dir.path().join("netqmon.db");
        let writer = rusqlite::Connection::open(&writer_db).unwrap();
        writer
            .execute_batch(
                "PRAGMA journal_mode = WAL;
                 PRAGMA wal_checkpoint(TRUNCATE);
                 CREATE TABLE flow_sessions(id INTEGER);
                 INSERT INTO flow_sessions VALUES (1);",
            )
            .unwrap();

        let dir = tempdir().unwrap();
        let db = dir.path().join("netqmon.db");
        let wal = dir.path().join("netqmon.db-wal");
        let v2_dir = dir.path().join("netqmon.db.v2");
        std::fs::copy(&writer_db, &db).unwrap();
        assert!(std::fs::copy(writer_dir.path().join("netqmon.db-wal"), &wal).unwrap() > 0);

        let db_hash = file_sha256(&db);
        let wal_hash = file_sha256(&wal);

        let default_cfg =
            config_from_pairs(&[("NETQMON_COLLECTOR_DATABASE_PATH", db.to_str().unwrap())])
                .unwrap();
        let err = initialize_for_test(&default_cfg)
            .err()
            .expect("default V2 startup must fail closed on non-empty WAL");
        let msg = err.to_string();
        assert!(msg.contains("manual confirmation"), "{msg}");
        assert!(msg.contains("wal_checkpoint"), "{msg}");
        assert!(msg.contains("previous V1 release"), "{msg}");
        assert!(!v2_dir.exists());
        assert_eq!(file_sha256(&db), db_hash);
        assert_eq!(file_sha256(&wal), wal_hash);
    }
}

#[test]
fn rollback_doc_matches_actual_switch() {
    let en_doc = include_str!("../../../../docs/controller-configuration.md");
    let zh_doc = include_str!("../../../../docs/controller-configuration.zh-CN.md");

    for (label, doc) in [
        ("docs/controller-configuration.md", en_doc),
        ("docs/controller-configuration.zh-CN.md", zh_doc),
    ] {
        for token in [
            STORAGE_BACKEND_ENV,
            DEFAULT_STORAGE_BACKEND,
            "sqlite",
            STORAGE_BACKEND_CLICKHOUSE,
            STORAGE_V2_DIR_ENV,
            netqmon_storage::LEGACY_PROBE_DIR_ENV,
            "NETQMON_STORAGE_BACKEND=v2",
            ".v2",
            "traffic-archive",
            "journal-",
            "manifest-",
            "PRAGMA wal_checkpoint(TRUNCATE)",
        ] {
            assert!(
                doc.contains(token),
                "{label} is missing documented token {token:?}"
            );
        }
    }

    assert!(en_doc.contains("not interchangeable"));
    assert!(en_doc.contains("never modified or deleted"));
    assert!(zh_doc.contains("数据不可互转"));
    assert!(zh_doc.contains("不会修改、删除旧 V1 数据库"));
}
