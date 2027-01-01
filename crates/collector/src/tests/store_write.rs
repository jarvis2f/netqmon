use std::sync::mpsc::{self, TryRecvError};

use netqmon_protocol::v1::FlowSampleKey;
use netqmon_storage::RetentionPolicy;
use netqmon_storage::engine::{DictionaryKind, Tier, TimeWindow};

use super::*;

const DAY: u64 = 86_400_000;
const START: u64 = 1_700_000_000_000;

fn setup() -> (tempfile::TempDir, CollectorState, Enrollment) {
    let dir = tempdir().unwrap();
    let state = CollectorState::open_with_traffic_dir(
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
        "local control-plane database must not create legacy traffic tables: {names:?}"
    );
}

#[test]
fn traffic_write_path_does_not_touch_legacy_traffic_tables() {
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
    let traffic = state.traffic_queries.as_ref().unwrap().lock().unwrap();
    let sessions = traffic.backend.sessions().unwrap().collect::<Vec<_>>();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].upload_bytes, 100);
    assert_eq!(
        traffic
            .backend
            .resolve(DictionaryKind::Application, sessions[0].application_id.0),
        Some("late-app")
    );
}

#[test]
fn traffic_maintenance_seals_and_applies_tier_retention() {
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
fn traffic_ack_still_requires_durable_journal_before_accept() {
    let (dir, state, enrolled) = setup();
    let batch = traffic_batch(&enrolled.gateway_id, 1, START);
    let checkpoint = dir.path().join("traffic/ingest-checkpoint.json");
    let before = std::fs::read(&checkpoint).unwrap();
    let (reached, paused) = mpsc::channel();
    let (resume, proceed) = mpsc::channel();
    let (result, ack) = mpsc::channel();
    state
        .traffic_queries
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
    let reopened = CollectorState::open_with_traffic_dir(
        ENROLLMENT_TOKEN,
        &dir.path().join("control.db"),
        &dir.path().join("traffic"),
    )
    .unwrap();
    assert_eq!(
        reopened.accept_batch(&batch).unwrap(),
        BatchDisposition::Duplicate
    );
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
    let traffic = state.traffic_queries.as_ref().unwrap().lock().unwrap();
    assert_eq!(
        traffic
            .backend
            .sessions()
            .unwrap()
            .next()
            .unwrap()
            .upload_bytes,
        100
    );
    drop(traffic);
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
fn dns_retention_slice_does_not_repeat_traffic_maintenance() {
    let (_dir, state, gateway) = setup();
    {
        let inner = state.lock();
        inner
            .storage
            .connection()
            .execute(
                "INSERT INTO dns_observations
                    (gateway_id, client_ip, domain, answer_ip, record_type, ttl, observed_at, expires_at)
                 VALUES (?1, X'C0000201', 'example.test', X'C0000202', 1, 1, ?2, ?3)",
                rusqlite::params![gateway.gateway_id, START as i64, START as i64 + 1_000],
            )
            .unwrap();
    }

    let batch = state.prune_expired_dns(START + 2_000, 500).unwrap();
    let deleted = batch.deleted;
    let complete = batch.progress == crate::DnsPruneProgress::Complete;
    assert_eq!(deleted, 1);
    assert!(complete);
    let count: i64 = state
        .lock()
        .storage
        .connection()
        .query_row("SELECT COUNT(*) FROM dns_observations", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(count, 0);
}

#[tokio::test]
async fn new_database_creates_only_control_plane_tables() {
    use tower::ServiceExt as _;
    let dir = tempdir().unwrap();
    let control_db = dir.path().join("control-only.db");
    let traffic_dir = dir.path().join("control-only.db.traffic");

    let state =
        CollectorState::open_with_traffic_dir(ENROLLMENT_TOKEN, &control_db, &traffic_dir).unwrap();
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
            "gateway_public_addresses",
            "behavior_episodes",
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
            "unexpected legacy V1 table in local control-plane DB: {tables:?}"
        );
    }

    let enrolled = state
        .enroll(&EnrollRequest {
            enrollment_token: ENROLLMENT_TOKEN.into(),
            boot_id: "test-boot".into(),
            agent_version: "1.2.0".into(),
            gateway_name: "test-gateway".into(),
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

#[test]
fn startup_recovers_control_plane_wal() {
    let dir = tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let live = root.join("live.db");
    let storage = netqmon_storage::SqliteStorage::open_control_plane(&live).unwrap();
    storage
        .connection()
        .execute(
            "INSERT INTO settings(key, value, updated_at) VALUES ('probe', 'wal', 1)",
            [],
        )
        .unwrap();
    let wal = root.join("live.db-wal");
    assert!(
        std::fs::metadata(&wal).unwrap().len() > 0,
        "expected an uncheckpointed WAL while the writer is open"
    );

    let crashed = root.join("crashed.db");
    std::fs::copy(&live, &crashed).unwrap();
    std::fs::copy(&wal, root.join("crashed.db-wal")).unwrap();
    let live_shm = root.join("live.db-shm");
    if let Ok(meta) = std::fs::metadata(&live_shm)
        && meta.len() > 0
    {
        std::fs::copy(&live_shm, root.join("crashed.db-shm")).unwrap();
    }
    drop(storage);

    let recovered = crate::open_sqlite_for_collector(&crashed).unwrap();
    let value: String = recovered
        .connection()
        .query_row(
            "SELECT value FROM settings WHERE key = 'probe'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(value, "wal");
}

#[test]
fn compaction_only_selects_archives_over_the_threshold() {
    let needs = netqmon_storage::engine::ArchiveCompactionNeeds {
        traffic: false,
        sessions: true,
        contrib: false,
    };
    assert_eq!(
        super::compaction_selection(false, needs),
        super::CompactionSelection {
            traffic: false,
            sessions: true,
            contrib: false,
        }
    );
    assert_eq!(
        super::compaction_selection(true, needs),
        super::CompactionSelection::ALL
    );
    assert!(!super::compaction_selection(false, Default::default()).any());
}

#[test]
fn compaction_outcome_respects_interval_between_ticks() {
    let dir = tempdir().unwrap();
    let control_db = dir.path().join("compaction.db");
    let traffic_dir = dir.path().join("compaction.traffic");
    let state =
        CollectorState::open_with_traffic_dir(ENROLLMENT_TOKEN, &control_db, &traffic_dir).unwrap();

    let first = state
        .run_maintenance_locked(
            crate::MaintenanceKind::Rollup,
            crate::COMPACTION_INTERVAL_MS,
        )
        .unwrap();
    assert_eq!(first, crate::CompactionOutcome::Completed);

    let within_window = state
        .run_maintenance_locked(
            crate::MaintenanceKind::Rollup,
            crate::COMPACTION_INTERVAL_MS + 60_000,
        )
        .unwrap();
    assert_eq!(within_window, crate::CompactionOutcome::NotDue);

    let after_window = state
        .run_maintenance_locked(
            crate::MaintenanceKind::Rollup,
            crate::COMPACTION_INTERVAL_MS * 2,
        )
        .unwrap();
    assert_eq!(after_window, crate::CompactionOutcome::Completed);
}

#[test]
fn with_traffic_store_rejects_database_path_and_non_directory() {
    let dir = tempdir().unwrap();
    let control_db = dir.path().join("control.db");
    let regular_file = dir.path().join("not-a-dir");
    std::fs::write(&regular_file, b"file").unwrap();

    let storage = crate::open_sqlite_for_collector(&control_db).unwrap();
    let state = CollectorState::with_storage(
        ENROLLMENT_TOKEN,
        storage,
        crate::classifier::ClassifierHandle::test_default(),
    )
    .unwrap();
    let same_path_err = match state.with_traffic_store(&control_db) {
        Ok(_) => panic!("must reject traffic directory equal to sqlite database path"),
        Err(err) => err,
    };
    assert!(same_path_err.to_string().contains("separate directory"));

    let storage = crate::open_sqlite_for_collector(&control_db).unwrap();
    let state = CollectorState::with_storage(
        ENROLLMENT_TOKEN,
        storage,
        crate::classifier::ClassifierHandle::test_default(),
    )
    .unwrap();
    let file_err = match state.with_traffic_store(&regular_file) {
        Ok(_) => panic!("must reject existing non-directory traffic path"),
        Err(err) => err,
    };
    assert!(file_err.to_string().contains("not a directory"));
}

#[tokio::test]
async fn dns_prune_round_reports_backlog_when_lock_times_out_and_drains_multi_batch_ttl() {
    let (_dir, state, gateway) = setup();
    let now = crate::http_ingest::unix_time_ms();
    {
        let inner = state.lock();
        for index in 0..7_u64 {
            inner
                .storage
                .connection()
                .execute(
                    "INSERT INTO dns_observations
                        (gateway_id, client_ip, domain, answer_ip, record_type, ttl, observed_at, expires_at)
                     VALUES (?1, X'C0000201', ?2, X'C0000202', 1, 1, ?3, ?4)",
                    rusqlite::params![
                        gateway.gateway_id,
                        format!("expired-{index}.test"),
                        (now - 5_000) as i64,
                        (now - 1_000 - index) as i64
                    ],
                )
                .unwrap();
        }
    }

    let held_guard = state.retention_lock.clone().lock_owned().await;
    let blocked = crate::http_ingest::run_dns_prune_round(
        state.clone(),
        std::time::Duration::from_millis(25),
        4,
    )
    .await;
    assert_eq!(
        blocked,
        crate::http_ingest::DnsPruneRound {
            deleted: 0,
            outcome: crate::http_ingest::DnsPruneRoundOutcome::BacklogPending,
        }
    );
    drop(held_guard);

    let drained = crate::http_ingest::run_dns_prune_round(
        state.clone(),
        std::time::Duration::from_secs(2),
        4,
    )
    .await;
    assert_eq!(
        drained,
        crate::http_ingest::DnsPruneRound {
            deleted: 7,
            outcome: crate::http_ingest::DnsPruneRoundOutcome::Drained,
        }
    );
}

#[tokio::test]
async fn health_endpoints_return_503_when_traffic_engine_requires_reopen() {
    let (_dir, state, _gateway) = setup();
    let public = http_ingest::public_router(state.clone());
    let internal = http_ingest::internal_router(state.clone());

    for (router, uri) in [
        (&public, "/health"),
        (&public, "/v1/ingest/health"),
        (&internal, "/internal/health"),
    ] {
        let response = router
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "expected 200 on {uri}");
    }

    state
        .traffic_reopen_required
        .as_ref()
        .expect("local traffic store exposes reopen handle")
        .store(true, std::sync::atomic::Ordering::Release);

    for (router, uri) in [
        (&public, "/health"),
        (&public, "/v1/ingest/health"),
        (&internal, "/internal/health"),
    ] {
        let response = router
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "expected 503 on {uri} when traffic engine requires reopening"
        );
    }
}
