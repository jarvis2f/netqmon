use std::ffi::OsString;
use std::sync::mpsc::{self, TryRecvError};

use netqmon_protocol::v1::FlowSampleKey;
use netqmon_storage::engine::{DictionaryKind, Tier, TimeWindow};
use netqmon_storage::{LegacyV1Detection, RetentionPolicy, detect_legacy_v1};

use super::*;

const DAY: u64 = 86_400_000;
const START: u64 = 1_700_000_000_000;

fn setup() -> (tempfile::TempDir, CollectorState, Enrollment) {
    let dir = tempdir().unwrap();
    let state = CollectorState::open_v2(
        ENROLLMENT_TOKEN,
        &dir.path().join("control.db"),
        &dir.path().join("traffic"),
    )
    .unwrap();
    let enrollment = state
        .enroll(&EnrollRequest {
            enrollment_token: ENROLLMENT_TOKEN.into(),
            boot_id: "boot-1".into(),
            agent_version: "before".into(),
            gateway_name: "router".into(),
            protocol_version: PROTOCOL_VERSION,
        })
        .unwrap();
    (dir, state, enrollment)
}

fn traffic_batch(gateway: &str, sequence: u64, time: u64) -> TelemetryBatch {
    let mut batch = sample_batch(gateway, sequence);
    batch.sent_at = time;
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
        first_seen_unix_ms: time,
        last_seen_unix_ms: time,
        upload_bytes: 100,
        packets: 1,
        ..FlowDelta::default()
    };
    batch
}

fn assert_legacy_traffic_empty(connection: &rusqlite::Connection) {
    let mut tables = connection
        .prepare(
            "SELECT name FROM sqlite_schema WHERE type='table'
                  AND (name GLOB 'traffic_*' OR name GLOB 'flow_*')",
        )
        .unwrap();
    let names = tables
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert!(
        names.is_empty(),
        "V2 control-plane database must not create legacy traffic tables: {names:?}"
    );
}

#[test]
fn v2_write_path_does_not_touch_legacy_traffic_tables() {
    let (_dir, state, enrolled) = setup();
    let batch = traffic_batch(&enrolled.gateway_id, 1, START);
    assert_eq!(
        state.accept_batch(&batch).unwrap(),
        BatchDisposition::Accepted
    );
    assert_eq!(
        state.accept_batch(&batch).unwrap(),
        BatchDisposition::Duplicate
    );

    // A late sample has no direction but should update the uploaded session.
    let flow = &batch.flows[0];
    let sample = dpi::CachedResult::for_test(
        batch.gateway_id.clone(),
        batch.boot_id.clone(),
        FlowSampleKey {
            ip_version: flow.ip_version,
            protocol: flow.protocol,
            client_ip: flow.client_ip.clone(),
            client_port: flow.client_port,
            remote_ip: flow.remote_ip.clone(),
            remote_port: flow.remote_port,
            first_seen_unix_ms: flow.first_seen_unix_ms,
        },
        START,
        None,
    );
    let mut inner = state.lock();
    commit_sample_result(
        &mut inner,
        &sample,
        &super::super::sample_batch(&sample),
        &[FlowAttribution {
            application_id: "late-app".into(),
            application_confidence: 1.0,
            ..FlowAttribution::default()
        }],
    )
    .unwrap();
    assert_legacy_traffic_empty(inner.storage.connection());
    let v2 = state.v2_queries.as_ref().unwrap().lock().unwrap();
    let sessions = v2.backend.sessions().unwrap().collect::<Vec<_>>();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].upload_bytes, 100);
    assert_eq!(
        v2.backend
            .resolve(DictionaryKind::Application, sessions[0].application_id.0),
        Some("late-app")
    );
}

#[test]
fn v2_maintenance_seals_and_applies_tier_retention() {
    let (dir, state, enrolled) = setup();
    for day in 1..=4 {
        let mut batch = traffic_batch(&enrolled.gateway_id, day, day * DAY + 7_200_000);
        batch.flows[0].upload_bytes = day * 100;
        assert_eq!(
            state.accept_batch(&batch).unwrap(),
            BatchDisposition::Accepted
        );
    }
    {
        let mut inner = state.lock();
        inner
            .storage
            .save_retention_policy(
                &RetentionPolicy {
                    minute_days: 1,
                    hour_days: 2,
                    day_days: 3,
                    ..RetentionPolicy::default()
                },
                4 * DAY,
            )
            .unwrap();
    }
    assert!(
        state
            .run_maintenance_at(false, 4 * DAY + 3_600_000)
            .unwrap()
    );
    assert!(state.run_maintenance_at(true, 5 * DAY + 3_600_000).unwrap());
    assert_legacy_traffic_empty(state.lock().storage.connection());
    drop(state);

    let traffic = dir.path().join("traffic");
    let files = std::fs::read_dir(traffic.join("traffic-archive"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect::<Vec<_>>();
    assert!(
        files
            .iter()
            .any(|path| path.extension().is_some_and(|ext| ext == "parquet"))
    );
    assert!(files.iter().any(|path| {
        path.file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("manifest-")
    }));
    let reopened = netqmon_storage::engine::TrafficEngine::open(&traffic).unwrap();
    let routed = reopened
        .query_routed(
            TimeWindow {
                from_ms: 0,
                to_ms: (6 * DAY) as i64,
            },
            Tier::Day,
        )
        .unwrap();
    let totals: Vec<_> = routed
        .iter()
        .map(|slice| {
            (
                slice.tier,
                slice
                    .facts
                    .iter()
                    .map(|fact| fact.upload_bytes)
                    .sum::<u64>(),
            )
        })
        .collect();
    assert_eq!(
        totals,
        [(Tier::Day, 200), (Tier::Hour, 300), (Tier::Minute, 400)]
    );
}

#[test]
fn v2_ack_still_requires_durable_journal_before_accept() {
    let (dir, state, enrolled) = setup();
    let batch = traffic_batch(&enrolled.gateway_id, 1, START);
    let checkpoint = dir.path().join("traffic/ingest-checkpoint.json");
    let before = std::fs::read(&checkpoint).unwrap();
    let (reached, paused) = mpsc::channel();
    let (resume, proceed) = mpsc::channel();
    let (result, ack) = mpsc::channel();
    state
        .v2_queries
        .as_ref()
        .unwrap()
        .lock()
        .unwrap()
        .backend
        .pause_sync_for_test(reached, proceed);
    std::thread::scope(|scope| {
        scope.spawn(|| result.send(state.accept_batch(&batch)).unwrap());
        for journal_synced in [false, true] {
            let (journal_len, metadata_len) = paused.recv_timeout(Duration::from_secs(5)).unwrap();
            assert_eq!(journal_len > 0, journal_synced);
            assert_eq!(metadata_len, 0);
            assert!(matches!(ack.try_recv(), Err(TryRecvError::Empty)));
            assert_eq!(std::fs::read(&checkpoint).unwrap(), before);
            resume.send(()).unwrap();
        }
        assert_eq!(
            ack.recv_timeout(Duration::from_secs(5)).unwrap().unwrap(),
            BatchDisposition::Accepted
        );
        assert_ne!(std::fs::read(&checkpoint).unwrap(), before);
    });
    drop(state);
    let reopened = CollectorState::open_v2(
        ENROLLMENT_TOKEN,
        &dir.path().join("control.db"),
        &dir.path().join("traffic"),
    )
    .unwrap();
    assert_eq!(
        reopened.accept_batch(&batch).unwrap(),
        BatchDisposition::Duplicate
    );
    // A synthetic missing sequence zero would block this batch after recovery.
    let later = traffic_batch(&enrolled.gateway_id, 1025, START + 60_000);
    assert_eq!(
        reopened.accept_batch(&later).unwrap(),
        BatchDisposition::Accepted
    );
    assert_legacy_traffic_empty(reopened.lock().storage.connection());
}

#[test]
fn control_plane_tables_still_owned_by_sqlite() {
    let (_dir, state, enrolled) = setup();
    let mut batch = traffic_batch(&enrolled.gateway_id, 1, START);
    batch.agent_version = "after".into();
    batch
        .device_discovery_observations
        .push(DeviceDiscoveryObservation {
            mac: vec![0, 1, 2, 3, 4, 5],
            ip: batch.flows[0].client_ip.clone(),
            protocol: "mdns".into(),
            service: "_ipp._tcp.local".into(),
            hostname: "printer.local".into(),
            observed_at_unix_ms: START,
            ..DeviceDiscoveryObservation::default()
        });
    // The traffic append can succeed even if SQLite commit fails. The retry
    // must finish metadata and the Collector's acceptance exactly once.
    state
        .lock()
        .storage
        .connection()
        .commit_hook(Some(|| true))
        .unwrap();
    assert!(matches!(
        state.accept_batch(&batch),
        Err(TelemetryIngestError::Storage(StorageError::Sqlite(_)))
    ));
    state
        .lock()
        .storage
        .connection()
        .commit_hook(None::<fn() -> bool>)
        .unwrap();
    assert_eq!(state.lock().accepted_batches, 0);
    assert_eq!(
        state.accept_batch(&batch).unwrap(),
        BatchDisposition::Accepted
    );
    let read_evidence = || {
        state
            .query()
            .storage
            .device_evidence(&enrolled.gateway_id, &[0, 1, 2, 3, 4, 5])
            .unwrap()
    };
    let evidence = read_evidence();
    assert!(!evidence.is_empty());
    assert_eq!(
        state.accept_batch(&batch).unwrap(),
        BatchDisposition::Duplicate
    );
    assert_eq!(read_evidence(), evidence);
    assert_eq!(state.lock().accepted_batches, 1);
    let v2 = state.v2_queries.as_ref().unwrap().lock().unwrap();
    assert_eq!(
        v2.backend.sessions().unwrap().next().unwrap().upload_bytes,
        100
    );
    drop(v2);
    assert_eq!(
        state.authenticate(&enrolled.agent_token),
        Some(enrolled.gateway_id.clone())
    );
    let query = state.query();
    let sqlite = &query.storage;
    let row: (String, String, String, Vec<u8>) = sqlite
        .connection()
        .query_row(
            "SELECT g.agent_version, g.status, d.hostname, a.ip FROM gateways g
                    JOIN devices d ON d.gateway_id=g.id JOIN device_addresses a ON a.device_id=d.id
                    WHERE g.id=?1",
            [&enrolled.gateway_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap();
    assert_eq!(
        row,
        (
            "after".into(),
            "online".into(),
            "printer.local".into(),
            batch.flows[0].client_ip.clone()
        )
    );
    assert_legacy_traffic_empty(sqlite.connection());
}

#[test]
fn v2_startup_fails_closed_on_legacy_traffic_db() {
    let dir = tempdir().unwrap();
    let legacy_db = dir.path().join("netqmon.db");
    let v2_dir = dir.path().join("netqmon.db.v2");

    // Populate a legacy V1 SQLite database with traffic rows.
    let raw_v1 = rusqlite::Connection::open(&legacy_db).unwrap();
    raw_v1
        .execute_batch(
            "CREATE TABLE gateways(id TEXT PRIMARY KEY);
             CREATE TABLE flow_sessions(id TEXT PRIMARY KEY, gateway_id TEXT NOT NULL, upload_bytes INTEGER NOT NULL);
             INSERT INTO gateways(id) VALUES ('gw-v1');
             INSERT INTO flow_sessions(id, gateway_id, upload_bytes) VALUES ('flow-1', 'gw-v1', 256);",
        )
        .unwrap();
    drop(raw_v1);

    let err = match CollectorState::open_v2(ENROLLMENT_TOKEN, &legacy_db, &v2_dir) {
        Ok(_) => panic!("V2 startup must refuse to start on a legacy V1 traffic DB"),
        Err(err) => err,
    };
    let msg = err.to_string();
    assert!(msg.contains(".v1.bak"), "missing backup path in: {msg}");
    assert!(
        msg.contains("Reset"),
        "missing reset instructions in: {msg}"
    );
    assert!(msg.contains("Impact"), "missing impact notice in: {msg}");
    assert!(
        !v2_dir.exists(),
        "V2 directory must not be created on fail-closed"
    );

    // Also fail closed on unreadable/corrupt DB files.
    let corrupt_db = dir.path().join("corrupt.db");
    std::fs::write(&corrupt_db, b"corrupt non-sqlite header").unwrap();
    let corrupt_err = match CollectorState::open_v2(ENROLLMENT_TOKEN, &corrupt_db, &v2_dir) {
        Ok(_) => panic!("V2 startup must fail closed on unreadable DB"),
        Err(err) => err,
    };
    assert!(corrupt_err.to_string().contains(".v1.bak"));
}

#[test]
fn legacy_probe_with_wal_creates_no_side_files() {
    let writer_dir = tempdir().unwrap();
    let writer = rusqlite::Connection::open(writer_dir.path().join("traffic.db")).unwrap();
    writer
        .execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_checkpoint(TRUNCATE);
             CREATE TABLE flow_sessions(id INTEGER);
             INSERT INTO flow_sessions VALUES (1);",
        )
        .unwrap();

    // Simulate an unclean shutdown: a non-empty WAL sidecar exists without -shm.
    // Startup must fail closed with RequiresManualConfirmation without parsing WAL
    // frames or creating any side files in the database directory.
    let dir = tempdir().unwrap();
    let db = dir.path().join("traffic.db");
    let wal = dir.path().join("traffic.db-wal");
    std::fs::copy(writer_dir.path().join("traffic.db"), &db).unwrap();
    assert_eq!(detect_legacy_v1(&db), LegacyV1Detection::NotV1);
    assert!(std::fs::copy(writer_dir.path().join("traffic.db-wal"), &wal).unwrap() > 0);

    let before = directory_entries(dir.path());
    assert_eq!(before, ["traffic.db", "traffic.db-wal"].map(OsString::from));
    let db_hash = file_sha256(&db);
    let wal_hash = file_sha256(&wal);
    assert!(
        matches!(
            detect_legacy_v1(&db),
            LegacyV1Detection::RequiresManualConfirmation(_)
        ),
        "non-empty WAL sidecar must require manual confirmation"
    );
    assert_eq!(directory_entries(dir.path()), before);
    assert_eq!(file_sha256(&db), db_hash);
    assert_eq!(file_sha256(&wal), wal_hash);

    let err = CollectorState::open_v2(ENROLLMENT_TOKEN, &db, &dir.path().join("traffic.v2"))
        .err()
        .expect("V2 must reject startup when a non-empty WAL sidecar exists");
    let msg = err.to_string();
    assert!(msg.contains("manual confirmation"), "{msg}");
    assert!(msg.contains("wal_checkpoint"), "{msg}");
    assert!(msg.contains(".v1.bak"), "{msg}");
    assert!(!msg.contains("back up and remove"), "{msg}");
    assert_eq!(directory_entries(dir.path()), before);
    assert_eq!(file_sha256(&db), db_hash);
    assert_eq!(file_sha256(&wal), wal_hash);
}

#[test]
fn non_ascii_path_fails_closed_without_touching_v1() {
    #[cfg(target_os = "linux")]
    use std::os::unix::ffi::OsStringExt as _;

    let names = [
        OsString::from("流量%#.db"),
        #[cfg(target_os = "linux")]
        OsString::from_vec(b"traffic-\xff.db".to_vec()),
    ];

    for name in names {
        let dir = tempdir().unwrap();
        let db = dir.path().join(&name);
        let connection = rusqlite::Connection::open(&db).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE flow_sessions(id INTEGER);
                 INSERT INTO flow_sessions VALUES (1);",
            )
            .unwrap();
        drop(connection);

        // Previous URI encoding opened this decoy instead of the V1 file.
        let misencoded: String = name.to_string_lossy().bytes().map(char::from).collect();
        let decoy = dir.path().join(misencoded);
        drop(SqliteStorage::open_control_plane(&decoy).unwrap());
        let before = directory_entries(dir.path());
        let db_hash = file_sha256(&db);
        let decoy_hash = file_sha256(&decoy);
        let err = CollectorState::open_v2(ENROLLMENT_TOKEN, &db, &dir.path().join("traffic.v2"))
            .err()
            .expect("V2 must refuse the original V1 path even when the decoy exists");
        assert!(
            err.to_string().contains("legacy V1 SQLite database"),
            "{err}"
        );
        assert_eq!(directory_entries(dir.path()), before);
        assert_eq!(file_sha256(&db), db_hash);
        assert_eq!(file_sha256(&decoy), decoy_hash);
    }
}

fn directory_entries(path: &Path) -> Vec<OsString> {
    let mut entries = std::fs::read_dir(path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect::<Vec<_>>();
    entries.sort();
    entries
}

fn file_sha256(path: &Path) -> [u8; 32] {
    Sha256::digest(std::fs::read(path).unwrap()).into()
}

#[test]
fn legacy_file_is_never_deleted() {
    let dir = tempdir().unwrap();
    let legacy_db = dir.path().join("netqmon.db");
    let v2_dir = dir.path().join("netqmon.db.v2");

    let raw_v1 = rusqlite::Connection::open(&legacy_db).unwrap();
    raw_v1
        .execute_batch(
            "CREATE TABLE gateways(id TEXT PRIMARY KEY);
             CREATE TABLE flow_sessions(id TEXT PRIMARY KEY, gateway_id TEXT NOT NULL, upload_bytes INTEGER NOT NULL);
             INSERT INTO gateways(id) VALUES ('gw-v1');
             INSERT INTO flow_sessions(id, gateway_id, upload_bytes) VALUES ('flow-1', 'gw-v1', 256);",
        )
        .unwrap();
    drop(raw_v1);

    let before_hash = file_sha256(&legacy_db);
    let before_mtime = std::fs::metadata(&legacy_db).unwrap().modified().unwrap();

    assert!(CollectorState::open_v2(ENROLLMENT_TOKEN, &legacy_db, &v2_dir).is_err());

    assert!(
        legacy_db.exists(),
        "legacy database file must never be deleted"
    );
    assert_eq!(file_sha256(&legacy_db), before_hash);
    assert_eq!(
        std::fs::metadata(&legacy_db).unwrap().modified().unwrap(),
        before_mtime
    );
    // Original V1 database remains readable and intact.
    let reopened_v1 = rusqlite::Connection::open(&legacy_db).unwrap();
    let sessions: i64 = reopened_v1
        .query_row("SELECT COUNT(*) FROM flow_sessions", [], |row| row.get(0))
        .unwrap();
    assert_eq!(sessions, 1);
}

#[tokio::test]
async fn new_database_creates_only_control_plane_tables() {
    use tower::ServiceExt as _;
    let dir = tempdir().unwrap();
    let control_db = dir.path().join("control-only.db");
    let v2_dir = dir.path().join("control-only.db.v2");

    let state = CollectorState::open_v2(ENROLLMENT_TOKEN, &control_db, &v2_dir).unwrap();
    {
        let inner = state.lock();
        let mut stmt = inner
            .storage
            .connection()
            .prepare("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name")
            .unwrap();
        let tables: Vec<String> = stmt
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        for required in [
            "sites",
            "gateways",
            "users",
            "auth_sessions",
            "devices",
            "device_addresses",
            "device_evidence",
            "settings",
            "dns_observations",
            "ingest_batches",
            "self_host_endpoint_evidence",
            "control_plane_schema_migrations",
        ] {
            assert!(
                tables.iter().any(|name| name == required),
                "missing control-plane table {required}: {tables:?}"
            );
        }
        assert!(
            !tables.iter().any(|name| {
                name == "flow_sessions"
                    || name == "schema_migrations"
                    || name.starts_with("traffic_")
                    || name.starts_with("flow_")
            }),
            "unexpected legacy V1 table in V2 control-plane DB: {tables:?}"
        );
    }

    // End-to-end V2 control-plane + traffic ingestion + queries work without legacy tables.
    let enrolled = state
        .enroll(&EnrollRequest {
            enrollment_token: ENROLLMENT_TOKEN.into(),
            boot_id: "boot-v2".into(),
            agent_version: "v2".into(),
            gateway_name: "v2-gw".into(),
            protocol_version: PROTOCOL_VERSION,
        })
        .unwrap();
    assert_eq!(
        state
            .accept_batch(&traffic_batch(&enrolled.gateway_id, 1, START))
            .unwrap(),
        BatchDisposition::Accepted
    );
    assert!(state.run_maintenance_at(true, START + 2 * DAY).unwrap());

    let response = crate::internal_router(state)
        .oneshot(
            axum::http::Request::builder()
                .uri("/internal/overview")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
}

#[test]
fn legacy_probe_dir_cli_flag_parses_both_forms() {
    assert_eq!(
        crate::parse_legacy_probe_dir_args(["--other", "--legacy-probe-dir", "/var/tmp/probe"])
            .unwrap(),
        Some(std::path::PathBuf::from("/var/tmp/probe"))
    );
    assert_eq!(
        crate::parse_legacy_probe_dir_args(["--legacy-probe-dir=/data/probe"]).unwrap(),
        Some(std::path::PathBuf::from("/data/probe"))
    );
    assert!(crate::parse_legacy_probe_dir_args(["--legacy-probe-dir"]).is_err());
    assert!(crate::parse_legacy_probe_dir_args(["--legacy-probe-dir="]).is_err());
}

fn create_uncheckpointed_wal_pair(dir: &Path, filename: &str) -> (PathBuf, PathBuf) {
    let writer_dir = tempdir().unwrap();
    let writer_db = writer_dir.path().join(filename);
    let writer = rusqlite::Connection::open(&writer_db).unwrap();
    writer
        .execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_checkpoint(TRUNCATE);
             CREATE TABLE flow_sessions(id INTEGER);
             INSERT INTO flow_sessions VALUES (1);",
        )
        .unwrap();

    let db = dir.join(filename);
    let wal = dir.join(format!("{filename}-wal"));
    std::fs::copy(&writer_db, &db).unwrap();
    assert!(std::fs::copy(writer_dir.path().join(format!("{filename}-wal")), &wal).unwrap() > 0);
    (db, wal)
}

#[test]
fn unreadable_legacy_does_not_create_v2_control_plane_tables() {
    // 1. Non-empty WAL (RequiresManualConfirmation) leaves source files intact and
    //    creates neither .v2 directories nor control-plane tables.
    {
        let dir = tempdir().unwrap();
        let (db, wal) = create_uncheckpointed_wal_pair(dir.path(), "unreadable.db");
        let v2_dir = dir.path().join("unreadable.db.v2");

        let before_entries = directory_entries(dir.path());
        let db_hash = file_sha256(&db);
        let wal_hash = file_sha256(&wal);

        let err = match CollectorState::open_v2(ENROLLMENT_TOKEN, &db, &v2_dir) {
            Ok(_) => panic!("startup must be rejected when non-empty WAL exists"),
            Err(err) => err,
        };
        assert!(
            err.to_string()
                .contains("upgrade requires manual confirmation"),
            "expected fail-closed manual confirmation error, got: {err}"
        );
        assert!(SqliteStorage::open_control_plane(&db).is_err());
        assert!(!v2_dir.exists(), "no .v2 directory may be created");
        assert_eq!(
            directory_entries(dir.path()),
            before_entries,
            "no control-plane DB, -wal, or -shm files may be created"
        );
        assert_eq!(file_sha256(&db), db_hash);
        assert_eq!(file_sha256(&wal), wal_hash);

        let uri = format!("file://{}?immutable=1", db.display());
        let ro = rusqlite::Connection::open_with_flags(
            uri,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                | rusqlite::OpenFlags::SQLITE_OPEN_URI
                | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .unwrap();
        let has_control_plane_table: bool = ro
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM sqlite_schema
                    WHERE type = 'table'
                      AND name IN ('control_plane_schema_migrations', 'sites', 'gateways', 'users')
                )",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            !has_control_plane_table,
            "V2 control-plane tables must never be created when WAL requires manual confirmation"
        );
    }

    // 2. Corrupted main header (Unreadable) leaves the source file intact and
    //    creates neither .v2 directories nor control-plane tables.
    {
        let dir = tempdir().unwrap();
        let db = dir.path().join("corrupt-main.db");
        let v2_dir = dir.path().join("corrupt-main.db.v2");
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch("CREATE TABLE probe_hold(id INTEGER);")
            .unwrap();
        drop(conn);

        // Corrupt SQLite magic bytes so the header check fails as Unreadable.
        let mut bytes = std::fs::read(&db).unwrap();
        bytes[0..4].copy_from_slice(b"BAD!");
        std::fs::write(&db, &bytes).unwrap();

        let before_entries = directory_entries(dir.path());
        let db_hash = file_sha256(&db);

        let err = match CollectorState::open_v2(ENROLLMENT_TOKEN, &db, &v2_dir) {
            Ok(_) => panic!("startup must be rejected when main header is unreadable"),
            Err(err) => err,
        };
        assert!(
            err.to_string()
                .contains("upgrade requires manual confirmation"),
            "expected fail-closed manual confirmation error, got: {err}"
        );
        assert!(SqliteStorage::open_control_plane(&db).is_err());
        assert!(!v2_dir.exists());
        assert_eq!(directory_entries(dir.path()), before_entries);
        assert_eq!(file_sha256(&db), db_hash);
    }
}

#[tokio::test]
async fn endpoint_expiration_runs_when_ingest_is_idle() {
    let (_dir, state, enrollment) = setup();
    state
        .lock()
        .storage
        .connection()
        .execute(
            "INSERT INTO self_host_endpoint_evidence
         (gateway_id, ip, protocol, port, application_id, confidence, source, last_seen, expires_at)
         VALUES (?1, x'C0000201', 6, 1234, 'expired', 1, 'classifier', 0, 1),
                (?1, x'C0000201', 6, 1234, 'live', 1, 'classifier', 0, ?2)",
            rusqlite::params![enrollment.gateway_id, i64::MAX],
        )
        .unwrap();

    spawn_endpoint_evidence_maintenance(&state);
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let count: i64 = state.lock().storage.connection().query_row(
                "SELECT COUNT(*) FROM self_host_endpoint_evidence WHERE application_id='expired'",
                [], |row| row.get(0)
            ).unwrap();
            if count == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let live: i64 = state
        .lock()
        .storage
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM self_host_endpoint_evidence WHERE application_id='live'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(live, 1);
}
