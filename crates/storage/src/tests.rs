use netqmon_protocol::v1::{
    DeviceObservation, Direction, DnsObservation, DnsRecordType, FlowDelta, FlowLifecycle,
    FlowScope, NatType, PathType, TelemetryBatch,
};
use tempfile::tempdir;

use super::*;

const NOW: u64 = 1_700_000_000_000;

fn setup() -> SqliteStorage {
    let mut storage = SqliteStorage::open_control_plane_in_memory().unwrap();
    assert!(
        storage
            .save_gateway("gateway-1", "router", "0.1.0", &[7; 32], NOW)
            .unwrap()
    );
    storage
}

#[test]
fn gateway_public_address_history_records_only_changes() {
    let mut storage = Storage::Sqlite(setup());
    assert_eq!(
        storage.gateway_public_address("gateway-1").unwrap(),
        None,
        "no address is recorded before the agent reports one"
    );

    assert!(
        storage
            .record_gateway_public_address("gateway-1", "8.8.8.8", NOW)
            .unwrap()
    );
    assert!(
        !storage
            .record_gateway_public_address("gateway-1", "8.8.8.8", NOW + 1_000)
            .unwrap(),
        "an unchanged address must not append a history row"
    );
    assert!(
        storage
            .record_gateway_public_address("gateway-1", "1.1.1.1", NOW + 2_000)
            .unwrap()
    );
    assert!(
        storage
            .record_gateway_public_address("gateway-1", "8.8.8.8", NOW + 3_000)
            .unwrap(),
        "returning to an earlier address is a change"
    );
    assert_eq!(
        storage
            .gateway_public_address("gateway-1")
            .unwrap()
            .map(|record| record.address),
        Some("8.8.8.8".to_owned())
    );

    let rows: Vec<(i64, String, i64)> = storage
        .connection()
        .prepare(
            "SELECT seq, address, updated_at FROM gateway_public_addresses
             WHERE gateway_id = 'gateway-1' ORDER BY seq",
        )
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(
        rows,
        vec![
            (1, "8.8.8.8".to_owned(), i64::try_from(NOW).unwrap()),
            (2, "1.1.1.1".to_owned(), i64::try_from(NOW + 2_000).unwrap()),
            (3, "8.8.8.8".to_owned(), i64::try_from(NOW + 3_000).unwrap()),
        ]
    );

    // A wall-clock step backwards must not hide the newest change: seq orders
    // the history independently of updated_at.
    assert!(
        storage
            .record_gateway_public_address("gateway-1", "9.9.9.9", NOW - 60_000)
            .unwrap()
    );
    assert_eq!(
        storage
            .gateway_public_address("gateway-1")
            .unwrap()
            .map(|record| (record.address, record.updated_at)),
        Some(("9.9.9.9".to_owned(), NOW - 60_000))
    );

    // Rapid address flapping stays bounded while keeping the newest row.
    for index in 0..300_u64 {
        let address = if index % 2 == 0 { "8.8.8.8" } else { "1.1.1.1" };
        storage
            .record_gateway_public_address("gateway-1", address, NOW + 10_000 + index)
            .unwrap();
    }
    let retained: i64 = storage
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM gateway_public_addresses WHERE gateway_id = 'gateway-1'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(retained, 256);
    assert_eq!(
        storage
            .gateway_public_address("gateway-1")
            .unwrap()
            .map(|record| record.address),
        Some("1.1.1.1".to_owned())
    );
}

#[test]
fn gateway_public_address_refreshes_updated_at_in_place_after_interval() {
    const HOUR_MS: u64 = 60 * 60 * 1_000;
    let mut storage = Storage::Sqlite(setup());

    assert!(
        storage
            .record_gateway_public_address("gateway-1", "8.8.8.8", NOW)
            .unwrap()
    );
    // Within the refresh interval, updated_at stays untouched.
    assert!(
        !storage
            .record_gateway_public_address("gateway-1", "8.8.8.8", NOW + 30 * 60 * 1_000)
            .unwrap()
    );
    assert_eq!(
        storage
            .gateway_public_address("gateway-1")
            .unwrap()
            .map(|record| (record.address, record.updated_at)),
        Some(("8.8.8.8".to_owned(), NOW))
    );

    // At/after the refresh interval, updated_at refreshes in place without adding a row.
    let refreshed_at = NOW + HOUR_MS;
    assert!(
        !storage
            .record_gateway_public_address("gateway-1", "8.8.8.8", refreshed_at)
            .unwrap()
    );
    assert_eq!(
        storage
            .gateway_public_address("gateway-1")
            .unwrap()
            .map(|record| (record.address, record.updated_at)),
        Some(("8.8.8.8".to_owned(), refreshed_at))
    );
    let rows: Vec<(i64, String, i64)> = storage
        .connection()
        .prepare(
            "SELECT seq, address, updated_at FROM gateway_public_addresses
             WHERE gateway_id = 'gateway-1' ORDER BY seq",
        )
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(
        rows,
        vec![(
            1,
            "8.8.8.8".to_owned(),
            i64::try_from(refreshed_at).unwrap()
        )]
    );

    // A wall-clock step backwards must not regress updated_at on the unchanged row.
    assert!(
        !storage
            .record_gateway_public_address("gateway-1", "8.8.8.8", NOW + 1_000)
            .unwrap()
    );
    assert_eq!(
        storage
            .gateway_public_address("gateway-1")
            .unwrap()
            .map(|record| record.updated_at),
        Some(refreshed_at)
    );
}

#[test]
fn generic_settings_and_retention_round_trip() {
    let mut backend = SqliteStorage::open_control_plane_in_memory().unwrap();
    let mut storage = Storage::Sqlite(SqliteStorage::open_control_plane_in_memory().unwrap());

    assert_eq!(backend.load_setting("missing").unwrap(), None);
    backend.save_setting("custom", "first", NOW).unwrap();
    assert_eq!(
        backend.load_setting("custom").unwrap().as_deref(),
        Some("first")
    );
    backend.save_setting("custom", "second", NOW + 1).unwrap();
    assert_eq!(
        backend.load_setting("custom").unwrap().as_deref(),
        Some("second")
    );

    assert_eq!(
        serde_json::to_value(storage.load_retention_policy().unwrap()).unwrap(),
        serde_json::to_value(RetentionPolicy::default()).unwrap()
    );
    let policy = RetentionPolicy {
        dns_days: 9,
        ..RetentionPolicy::default()
    };
    storage.save_retention_policy(&policy, NOW).unwrap();
    assert_eq!(
        serde_json::to_value(storage.load_retention_policy().unwrap()).unwrap(),
        serde_json::to_value(policy).unwrap()
    );
    storage
        .save_setting(
            "retention",
            r#"{"flow_sessions_days":2,"dns_days":11,"minute_days":15,"hour_days":100,"day_days":5}"#,
            NOW + 2,
        )
        .unwrap();
    let legacy = storage.load_retention_policy().unwrap();
    assert_eq!(legacy.flow_sessions_days, 2);
    assert_eq!(legacy.dns_days, 11);
    assert_eq!(legacy.minute_days, 15);
    assert_eq!(legacy.hour_days, 100);
    assert_eq!(legacy.day_days, 5);
}

fn batch(sequence: u64, lifecycle: FlowLifecycle) -> TelemetryBatch {
    TelemetryBatch {
        gateway_id: "gateway-1".to_owned(),
        boot_id: "boot-1".to_owned(),
        sequence,
        sent_at: NOW + sequence * 1_000,
        agent_version: "0.1.0".to_owned(),
        protocol_version: 1,
        device_observations: vec![DeviceObservation {
            mac: vec![2, 0, 0, 0, 0, 1],
            ip: vec![192, 0, 2, u8::try_from(10 + sequence).unwrap()],
            hostname: "laptop".to_owned(),
            last_seen_unix_ms: NOW + sequence,
            dhcp: None,
        }],
        dns_observations: vec![DnsObservation {
            client_ip: vec![192, 0, 2, 10],
            domain: "example.com".to_owned(),
            answer_ip: vec![198, 51, 100, 1],
            record_type: DnsRecordType::A as i32,
            ttl_seconds: 60,
            observed_at_unix_ms: NOW,
        }],
        flows: vec![FlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: vec![192, 0, 2, 10],
            client_port: 50_000,
            remote_ip: vec![198, 51, 100, 1],
            remote_port: 443,
            direction: Direction::Upload as i32,
            upload_bytes: 100,
            download_bytes: 50,
            packets: 3,
            first_seen_unix_ms: NOW,
            last_seen_unix_ms: NOW + sequence * 1_000,
            lifecycle: lifecycle as i32,
            client_mac: vec![2, 0, 0, 0, 0, 1],
            scope: FlowScope::Internet as i32,
            path_type: PathType::Forwarded as i32,
            nat: NatType::Snat as i32,
            source_segment: "192.0.2.0/24".to_owned(),
            destination_segment: "internet".to_owned(),
            ..FlowDelta::default()
        }],
        ..TelemetryBatch::default()
    }
}

#[test]
fn empty_control_plane_migrates_and_configures_pragmas() {
    let storage = SqliteStorage::open_control_plane_in_memory().unwrap();
    let count: i64 = storage
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name IN (
                'control_plane_schema_migrations', 'sites', 'gateways', 'users',
                'auth_sessions', 'devices', 'device_addresses', 'device_evidence',
                'dns_observations', 'ingest_batches', 'settings',
                'self_host_endpoint_evidence', 'gateway_public_addresses',
                'behavior_episodes')",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 14);
    let legacy_tables: i64 = storage
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'
                AND (name = 'flow_sessions' OR name LIKE 'traffic_%' OR name LIKE 'flow_rollup_%')",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(legacy_tables, 0);
    for (pragma, expected) in [
        ("foreign_keys", 1),
        ("synchronous", 1),
        ("busy_timeout", 5_000),
    ] {
        let value: i64 = storage
            .connection()
            .query_row(&format!("PRAGMA {pragma}"), [], |row| row.get(0))
            .unwrap();
        assert_eq!(value, expected, "{pragma}");
    }
}

#[test]
fn control_plane_migration_and_gateway_survive_reopen() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("netqmon.db");
    {
        let mut storage = SqliteStorage::open_control_plane(&path).unwrap();
        assert!(
            storage
                .save_gateway("gateway-1", "router", "0.1.0", &[9; 32], NOW)
                .unwrap()
        );
    }
    let storage = SqliteStorage::open_control_plane(&path).unwrap();
    assert_eq!(storage.gateway().unwrap().unwrap().id, "gateway-1");
    let journal_mode: String = storage
        .connection()
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .unwrap();
    assert_eq!(journal_mode, "wal");
    let migrations: i64 = storage
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM control_plane_schema_migrations",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(migrations, 3);
}

#[test]
fn behavior_episodes_upsert_query_retract_and_prune_round_trip() {
    let mut storage = SqliteStorage::open_control_plane_in_memory().unwrap();
    storage
        .save_gateway("gw-1", "gw", "1.2.1", &[1; 32], 1_700_000_000_000)
        .unwrap();

    let mut episode = BehaviorEpisodeRecord {
        gateway_id: "gw-1".into(),
        device_mac: vec![0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
        behavior_id: "sustained_download".into(),
        stable_group_id: "device".into(),
        rule_version: "tb-v1".into(),
        active_since_window_end_ms: 1_700_000_600_000,
        group_kind: "device".into(),
        client_ip: None,
        protocol: None,
        client_port: None,
        state: "active".into(),
        started_at_ms: 1_700_000_000_000,
        ended_at_ms: None,
        last_evaluated_window_end_ms: 1_700_000_660_000,
        peak_consecutive_hits: 3,
        peak_window_from_ms: 1_700_000_060_000,
        peak_window_to_ms: 1_700_000_660_000,
        peak_evidence_json: r#"{"download_bytes":100000000}"#.into(),
        updated_at_ms: 1_700_000_660_010,
    };
    storage.upsert_behavior_episode(&episode).unwrap();

    // Update to resolved with newer updated_at_ms.
    episode.state = "resolved".into();
    episode.ended_at_ms = Some(1_700_000_840_000);
    episode.last_evaluated_window_end_ms = 1_700_000_840_000;
    episode.peak_consecutive_hits = 5;
    episode.updated_at_ms = 1_700_000_840_010;
    storage.upsert_behavior_episode(&episode).unwrap();

    // Older updated_at_ms write must not overwrite newer state.
    let mut stale_write = episode.clone();
    stale_write.state = "active".into();
    stale_write.updated_at_ms = 1_700_000_700_000;
    storage.upsert_behavior_episode(&stale_write).unwrap();

    let rows = storage
        .query_behavior_episodes(&BehaviorEpisodeQuery {
            from_ms: 1_700_000_000_000,
            to_ms: 1_700_001_000_000,
            gateway_id: Some("gw-1".into()),
            device_mac: Some(vec![0x02, 0x00, 0x00, 0x00, 0x00, 0x01]),
            behavior_id: Some("sustained_download".into()),
            limit: 10,
        })
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0], episode);

    // Retraction removes the episode cleanly.
    storage
        .retract_behavior_episode(
            "gw-1",
            &[0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            "sustained_download",
            "device",
            "tb-v1",
            1_700_000_600_000,
            1_700_000_900_000,
        )
        .unwrap();
    assert!(
        storage
            .query_behavior_episodes(&BehaviorEpisodeQuery {
                from_ms: 1_700_000_000_000,
                to_ms: 1_700_001_000_000,
                gateway_id: None,
                device_mac: None,
                behavior_id: None,
                limit: 10,
            })
            .unwrap()
            .is_empty()
    );

    // Re-insert and verify retention pruning.
    storage.upsert_behavior_episode(&episode).unwrap();
    assert_eq!(
        storage.prune_behavior_episodes(1_700_000_800_000).unwrap(),
        0
    );
    assert_eq!(
        storage.prune_behavior_episodes(1_700_000_900_000).unwrap(),
        1
    );
}

#[test]
fn wal_truncate_checkpoint_respects_threshold_and_preserves_file_database_data() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("wal-checkpoint.db");
    {
        let storage = SqliteStorage::open_control_plane(&path).unwrap();
        storage
            .connection()
            .execute_batch(
                "PRAGMA wal_autocheckpoint=0;
                 CREATE TABLE checkpoint_fixture(payload BLOB NOT NULL);
                 WITH RECURSIVE n(i) AS (
                     VALUES(1) UNION ALL SELECT i + 1 FROM n WHERE i < 1024
                 )
                 INSERT INTO checkpoint_fixture(payload)
                 SELECT randomblob(4096) FROM n;",
            )
            .unwrap();
        let wal_path = wal_sidecar_path(&path);
        let wal_bytes = std::fs::metadata(&wal_path).unwrap().len();
        assert!(wal_bytes >= 32 * 1024);

        assert!(
            SqliteStorage::checkpoint_wal_if_larger_than(&path, wal_bytes + 1)
                .unwrap()
                .is_none()
        );
        let checkpoint = SqliteStorage::checkpoint_wal_if_larger_than(&path, 32 * 1024)
            .unwrap()
            .unwrap();
        assert_eq!(checkpoint.busy, 0);
        assert!(checkpoint.wal_bytes_before >= 32 * 1024);
        assert_eq!(checkpoint.wal_bytes_after, 0);
    }

    let reopened = SqliteStorage::open_control_plane(&path).unwrap();
    let count: i64 = reopened
        .connection()
        .query_row("SELECT COUNT(*) FROM checkpoint_fixture", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(count, 1024);
}

#[test]
fn stale_gateway_credentials_rotate_without_changing_identity() {
    let mut storage = SqliteStorage::open_control_plane_in_memory().unwrap();
    assert!(
        storage
            .save_gateway("gateway-1", "router", "0.1.0", &[7; 32], NOW)
            .unwrap()
    );

    assert!(
        storage
            .replace_stale_gateway(
                "gateway-1",
                "replacement-router",
                "0.1.0-beta.4",
                &[9; 32],
                NOW,
                NOW + 1_000,
            )
            .unwrap()
    );
    let gateway = storage.gateway().unwrap().unwrap();
    assert_eq!(gateway.id, "gateway-1");
    assert_eq!(gateway.agent_token_hash, [9; 32]);
    assert_eq!(gateway.last_seen_ms, NOW + 1_000);

    assert!(
        !storage
            .replace_stale_gateway(
                "gateway-1",
                "another-router",
                "0.1.0-beta.4",
                &[11; 32],
                NOW,
                NOW + 2_000,
            )
            .unwrap()
    );
    let gateway = storage.gateway().unwrap().unwrap();
    assert_eq!(gateway.agent_token_hash, [9; 32]);
    assert_eq!(gateway.last_seen_ms, NOW + 1_000);
}

#[test]
fn self_host_client_enrichment_is_per_ip_and_rejects_shared_ip_apps() {
    let mut storage = setup();
    let mut first = batch(1, FlowLifecycle::Ended);
    let server_ip = vec![192, 0, 2, 31];
    first.flows[0].remote_ip.clone_from(&server_ip);
    first.flows[0].remote_port = 8096;
    first.device_observations.push(DeviceObservation {
        mac: vec![2, 0, 0, 0, 0, 31],
        ip: server_ip.clone(),
        hostname: "server".to_owned(),
        last_seen_unix_ms: NOW + 1_000,
        dhcp: None,
    });
    let jellyfin = FlowAttribution {
        application_id: "jellyfin".to_owned(),
        application_confidence: 0.99,
        confidence: 0.99,
        evidence_json: r#"[{"type":"self_host_application","source":"rule","weight":0.99}]"#
            .to_owned(),
        ..FlowAttribution::default()
    };
    storage
        .persist_control_plane_batch(&first, &[jellyfin], &[], NOW + 1_000)
        .unwrap();
    let enriched: Option<String> = storage
        .connection()
        .query_row(
            "SELECT application_id FROM device_addresses WHERE ip=?1",
            [&server_ip],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(enriched.as_deref(), Some("jellyfin"));

    let mut shared = first.clone();
    shared.sequence = 2;
    shared.flows[0].remote_port = 8123;
    shared.flows[0].last_seen_unix_ms = NOW + 2_000;
    let home_assistant = FlowAttribution {
        application_id: "home_assistant".to_owned(),
        application_confidence: 0.99,
        confidence: 0.99,
        evidence_json: r#"[{"type":"self_host_application","source":"rule","weight":0.99}]"#
            .to_owned(),
        ..FlowAttribution::default()
    };
    storage
        .persist_control_plane_batch(&shared, &[home_assistant], &[], NOW + 2_000)
        .unwrap();
    let enriched: Option<String> = storage
        .connection()
        .query_row(
            "SELECT application_id FROM device_addresses WHERE ip=?1",
            [&server_ip],
            |row| row.get(0),
        )
        .unwrap();
    assert!(enriched.is_none());

    let mut conflict = shared;
    conflict.sequence = 3;
    conflict.flows[0].last_seen_unix_ms = NOW + 3_000;
    let shared_ip = FlowAttribution {
        evidence_json:
            r#"[{"type":"self_host_shared_ip","source":"endpoint_consensus","weight":1.0}]"#
                .to_owned(),
        ..FlowAttribution::default()
    };
    storage
        .persist_control_plane_batch(&conflict, &[shared_ip], &[], NOW + 3_000)
        .unwrap();
    let endpoint_count: i64 = storage
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM self_host_endpoint_evidence WHERE ip=?1",
            [&server_ip],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(endpoint_count, 0);
}

#[test]
fn administrator_and_hashed_sessions_are_persisted() {
    let mut storage = SqliteStorage::open_control_plane_in_memory().unwrap();
    assert!(!storage.admin_exists().unwrap());
    assert!(
        storage
            .create_admin("user-1", "admin", "$argon2id$test", NOW)
            .unwrap()
    );
    assert!(
        !storage
            .create_admin("user-2", "other", "hash", NOW)
            .unwrap()
    );
    assert!(storage.admin_exists().unwrap());
    assert_eq!(
        storage
            .user_by_username("admin")
            .unwrap()
            .unwrap()
            .password_hash,
        "$argon2id$test"
    );

    let digest = [7_u8; 32];
    storage
        .create_session("user-1", &digest, NOW, NOW + 60_000)
        .unwrap();
    let session = storage.session(&digest, NOW + 1).unwrap().unwrap();
    assert_eq!(session.username, "admin");
    assert!(storage.session(&digest, NOW + 60_000).unwrap().is_none());
    assert!(storage.delete_session(&digest).unwrap());
    assert!(!storage.delete_session(&digest).unwrap());
}

#[test]
fn dns_resolution_is_time_aware_and_client_scoped() {
    let mut storage = setup();
    let mut observations = batch(1, FlowLifecycle::Active);
    observations.flows.clear();
    observations.dns_observations = vec![
        DnsObservation {
            client_ip: vec![192, 0, 2, 10],
            domain: "video.example".to_owned(),
            answer_ip: vec![198, 51, 100, 1],
            record_type: DnsRecordType::A as i32,
            ttl_seconds: 60,
            observed_at_unix_ms: NOW,
        },
        DnsObservation {
            client_ip: vec![192, 0, 2, 11],
            domain: "chat.example".to_owned(),
            answer_ip: vec![198, 51, 100, 1],
            record_type: DnsRecordType::A as i32,
            ttl_seconds: 120,
            observed_at_unix_ms: NOW,
        },
    ];
    storage
        .persist_control_plane_batch(&observations, &[], &[], NOW)
        .unwrap();

    assert_eq!(
        storage
            .resolve_domain(
                "gateway-1",
                &[192, 0, 2, 10],
                &[198, 51, 100, 1],
                NOW + 59_999,
            )
            .unwrap()
            .as_deref(),
        Some("video.example")
    );
    assert_eq!(
        storage
            .resolve_domain(
                "gateway-1",
                &[192, 0, 2, 11],
                &[198, 51, 100, 1],
                NOW + 59_999,
            )
            .unwrap()
            .as_deref(),
        Some("chat.example")
    );
    assert_eq!(
        storage
            .resolve_domain(
                "gateway-1",
                &[192, 0, 2, 10],
                &[198, 51, 100, 1],
                NOW + 60_000,
            )
            .unwrap(),
        None
    );
    assert_eq!(
        storage
            .resolve_recent_domain(
                "gateway-1",
                &[192, 0, 2, 10],
                &[198, 51, 100, 1],
                NOW + 60_000,
                NOW,
            )
            .unwrap(),
        Some(("video.example".to_owned(), NOW))
    );
    assert_eq!(
        storage
            .resolve_recent_domain(
                "gateway-1",
                &[192, 0, 2, 10],
                &[198, 51, 100, 1],
                NOW + 60_000,
                NOW + 1,
            )
            .unwrap(),
        None
    );
    let batched_lookups = (0..251)
        .map(|index| RecentDomainLookup {
            client_ip: if index % 2 == 0 {
                &[192, 0, 2, 10]
            } else {
                &[192, 0, 2, 11]
            },
            answer_ip: &[198, 51, 100, 1],
            at_ms: NOW + 60_000,
            not_before_ms: if index == 249 { NOW + 1 } else { NOW },
        })
        .collect::<Vec<_>>();
    let batched = storage
        .resolve_recent_domains("gateway-1", &batched_lookups)
        .unwrap();
    assert_eq!(batched.len(), batched_lookups.len());
    assert_eq!(batched[0], Some(("video.example".to_owned(), NOW)));
    assert_eq!(batched[1], Some(("chat.example".to_owned(), NOW)));
    assert_eq!(batched[248], Some(("video.example".to_owned(), NOW)));
    assert_eq!(batched[249], None);
    assert_eq!(batched[250], Some(("video.example".to_owned(), NOW)));
    let mut plan = storage
        .connection()
        .prepare(
            "EXPLAIN QUERY PLAN SELECT domain, observed_at FROM dns_observations
             WHERE gateway_id=?1 AND client_ip=?2 AND answer_ip=?3
               AND observed_at>=?4 AND observed_at<=?5
             ORDER BY observed_at DESC, id DESC LIMIT 1",
        )
        .unwrap();
    let plan = plan
        .query_map(
            params![
                "gateway-1",
                &[192_u8, 0, 2, 10][..],
                &[198_u8, 51, 100, 1][..],
                NOW as i64,
                (NOW + 60_000) as i64
            ],
            |row| row.get::<_, String>(3),
        )
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert!(
        plan.iter()
            .any(|step| step.contains("INDEX dns_observations_lookup")),
        "unexpected recent DNS history query plan: {plan:?}"
    );
    let mut batch_plan = storage
        .connection()
        .prepare(
            "EXPLAIN QUERY PLAN
             WITH lookups(lookup_id,client_ip,answer_ip,at_ms,not_before_ms) AS (
                 VALUES (0,?2,?3,?4,?5)
             )
             SELECT q.lookup_id,d.domain,d.observed_at FROM lookups q
             LEFT JOIN dns_observations d ON d.id=(
                 SELECT id FROM dns_observations
                 WHERE gateway_id=?1 AND client_ip=q.client_ip AND answer_ip=q.answer_ip
                   AND observed_at>=q.not_before_ms AND observed_at<=q.at_ms
                 ORDER BY observed_at DESC,id DESC LIMIT 1
             )",
        )
        .unwrap();
    let batch_plan = batch_plan
        .query_map(
            params![
                "gateway-1",
                &[192_u8, 0, 2, 10][..],
                &[198_u8, 51, 100, 1][..],
                (NOW + 60_000) as i64,
                NOW as i64
            ],
            |row| row.get::<_, String>(3),
        )
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert!(
        batch_plan
            .iter()
            .any(|step| step.contains("INDEX dns_observations_lookup")),
        "unexpected batched recent DNS query plan: {batch_plan:?}"
    );
}

#[test]
fn dns_prune_splits_ttl_and_age_paths_with_indexes() {
    let mut storage = setup();
    let now = NOW as i64;
    let cutoff = now - 7 * 86_400_000;
    let insert = |storage: &SqliteStorage, kind: &str, observed_at: i64, expires_at: i64| {
        storage
            .connection()
            .execute(
                "INSERT INTO dns_observations
                    (gateway_id, client_ip, domain, answer_ip, record_type, ttl, observed_at, expires_at)
                 VALUES ('gateway-1', X'C0000201', ?1, X'C0000202', 1, 60, ?2, ?3)",
                params![kind, observed_at, expires_at],
            )
            .unwrap();
    };
    for index in 0..4 {
        insert(&storage, &format!("ttl-{index}"), now, now - 1);
    }
    for index in 0..3 {
        insert(&storage, &format!("age-{index}"), cutoff - 1, now + 60_000);
    }
    for index in 0..3 {
        insert(&storage, &format!("fresh-{index}"), now, now + 60_000);
    }

    let (deleted, complete) = storage.prune_dns_observations(now as u64, 7, 4).unwrap();
    assert_eq!(deleted, 4, "shared budget must cap one invocation");
    assert!(!complete);
    let ttl_left: i64 = storage
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM dns_observations WHERE domain LIKE 'ttl-%'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let age_left: i64 = storage
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM dns_observations WHERE domain LIKE 'age-%'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(ttl_left, 2);
    assert_eq!(age_left, 1);

    let mut complete = false;
    for _ in 0..4 {
        let (_, done) = storage.prune_dns_observations(now as u64, 7, 4).unwrap();
        if done {
            complete = true;
            break;
        }
    }
    assert!(complete);
    let remaining: Vec<String> = storage
        .connection()
        .prepare("SELECT domain FROM dns_observations ORDER BY domain")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(remaining.len(), 3);
    assert!(remaining.iter().all(|domain| domain.starts_with("fresh-")));

    for (query, index) in [
        (
            "EXPLAIN QUERY PLAN SELECT rowid FROM dns_observations
             WHERE expires_at < ?1 ORDER BY expires_at LIMIT ?2",
            "dns_observations_expires_at",
        ),
        (
            "EXPLAIN QUERY PLAN SELECT rowid FROM dns_observations
             WHERE observed_at < ?1 ORDER BY observed_at LIMIT ?2",
            "dns_observations_observed_at",
        ),
    ] {
        let plan: Vec<String> = storage
            .connection()
            .prepare(query)
            .unwrap()
            .query_map(params![now as i64, 10], |row| row.get::<_, String>(3))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert!(
            plan.iter().any(|step| step.contains(index)),
            "expected {index} in plan, got {plan:?}"
        );
    }
}

#[test]
fn dns_prune_keeps_both_paths_progressing_with_a_tiny_batch() {
    let mut storage = setup();
    let now = NOW as i64;
    let cutoff = now - 7 * 86_400_000;
    for (domain, observed_at, expires_at) in
        [("ttl", now, now - 1), ("age", cutoff - 1, now + 60_000)]
    {
        storage
            .connection()
            .execute(
                "INSERT INTO dns_observations
                    (gateway_id, client_ip, domain, answer_ip, record_type, ttl, observed_at, expires_at)
                 VALUES ('gateway-1', X'C0000201', ?1, X'C0000202', 1, 60, ?2, ?3)",
                params![domain, observed_at, expires_at],
            )
            .unwrap();
    }
    let (deleted, complete) = storage.prune_dns_observations(now as u64, 7, 1).unwrap();
    assert_eq!(deleted, 2);
    assert!(!complete);
    let (deleted, complete) = storage.prune_dns_observations(now as u64, 7, 1).unwrap();
    assert_eq!(deleted, 0);
    assert!(complete);
}

#[test]
fn dns_prune_reports_incomplete_when_ttl_half_batch_fills() {
    let mut storage = setup();
    let now = NOW as i64;
    for index in 0..5 {
        storage
            .connection()
            .execute(
                "INSERT INTO dns_observations
                    (gateway_id, client_ip, domain, answer_ip, record_type, ttl, observed_at, expires_at)
                 VALUES ('gateway-1', X'C0000201', ?1, X'C0000202', 1, 60, ?2, ?3)",
                params![format!("ttl-only-{index}"), now, now - 1],
            )
            .unwrap();
    }
    let (deleted, complete) = storage.prune_dns_observations(now as u64, 7, 4).unwrap();
    assert_eq!(deleted, 2);
    assert!(!complete);
    let mut rounds = 0;
    loop {
        let (deleted, complete) = storage.prune_dns_observations(now as u64, 7, 4).unwrap();
        rounds += 1;
        if complete {
            break;
        }
        assert!(rounds < 10);
        assert!(deleted > 0);
    }
    assert_eq!(rounds, 2);
    let left: i64 = storage
        .connection()
        .query_row("SELECT COUNT(*) FROM dns_observations", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(left, 0);
}

#[test]
fn dns_prune_uses_strict_boundaries_and_zero_days_keeps_age_rows() {
    let mut storage = setup();
    let now = NOW as i64;
    let cutoff = now - 7 * 86_400_000;
    for (domain, observed_at, expires_at) in [
        ("boundary-ttl", now, now),
        ("boundary-age", cutoff, now + 1),
        ("old-age", cutoff - 1, now + 1),
        ("expired", now, now - 1),
    ] {
        storage
            .connection()
            .execute(
                "INSERT INTO dns_observations
                    (gateway_id, client_ip, domain, answer_ip, record_type, ttl, observed_at, expires_at)
                 VALUES ('gateway-1', X'C0000201', ?1, X'C0000202', 1, 60, ?2, ?3)",
                params![domain, observed_at, expires_at],
            )
            .unwrap();
    }
    let (deleted, complete) = storage.prune_dns_observations(now as u64, 0, 100).unwrap();
    assert_eq!(deleted, 1);
    assert!(complete);
    let remaining: Vec<String> = storage
        .connection()
        .prepare("SELECT domain FROM dns_observations ORDER BY domain")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(remaining, vec!["boundary-age", "boundary-ttl", "old-age"]);

    let (deleted, complete) = storage.prune_dns_observations(now as u64, 7, 100).unwrap();
    assert_eq!(deleted, 1);
    assert!(complete);
    let age_left: i64 = storage
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM dns_observations WHERE domain LIKE '%age'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(age_left, 1);
}

#[test]
fn device_evidence_accumulates_and_survives_reopen() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("netqmon.db");
    let mac = vec![2, 0, 0, 0, 0, 1];
    for (sequence, observed_at, confidence, metadata_json) in [
        (1, NOW + 10, 0.7, r#"{"rule":"iphone-hostname"}"#),
        (2, NOW + 20, 0.8, r#"{"rule":"iphone-hostname-v2"}"#),
    ] {
        let mut storage = SqliteStorage::open_control_plane(&path).unwrap();
        if storage.gateway().unwrap().is_none() {
            storage
                .save_gateway("gateway-1", "router", "0.1.0", &[7; 32], NOW)
                .unwrap();
        }
        let identity = DeviceIdentityUpdate {
            mac: mac.clone(),
            vendor: Some("Apple".to_owned()),
            device_type: Some("smartphone".to_owned()),
            os_family: Some("iOS".to_owned()),
            model: None,
            confidence: Some("medium".to_owned()),
            vendor_confidence: confidence,
            device_type_confidence: 0.8,
            os_confidence: 0.75,
            model_confidence: 0.0,
            private_mac: true,
            evidence_json: "[]".to_owned(),
            evidence: vec![DeviceEvidenceUpdate {
                source: "hostname".to_owned(),
                field: "vendor".to_owned(),
                value: "Apple".to_owned(),
                confidence,
                observed_at,
                metadata_json: metadata_json.to_owned(),
            }],
        };
        let current_batch = batch(sequence, FlowLifecycle::Active);
        storage
            .persist_control_plane_batch(
                &current_batch,
                &[],
                std::slice::from_ref(&identity),
                observed_at,
            )
            .unwrap();
        if sequence == 2 {
            assert_eq!(
                storage
                    .persist_control_plane_batch(&current_batch, &[], &[identity], observed_at)
                    .unwrap(),
                PersistDisposition::Duplicate
            );
        }
    }

    let storage = SqliteStorage::open_control_plane(&path).unwrap();
    let evidence = storage.device_evidence("gateway-1", &mac).unwrap();
    assert_eq!(evidence.len(), 1);
    assert_eq!(evidence[0].first_seen, NOW + 10);
    assert_eq!(evidence[0].last_seen, NOW + 20);
    assert_eq!(evidence[0].hit_count, 2);
    assert!((evidence[0].confidence - 0.8).abs() < f64::EPSILON);
    assert_eq!(
        evidence[0].metadata_json,
        r#"{"rule":"iphone-hostname-v2"}"#
    );
}

#[test]
fn manual_device_type_survives_identification_and_reopen() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("netqmon.db");
    let mut storage = SqliteStorage::open_control_plane(&path).unwrap();
    storage
        .save_gateway("gateway-1", "router", "test", &[7; 32], NOW)
        .unwrap();
    for sequence in 1..=3 {
        let identity = DeviceIdentityUpdate {
            mac: vec![2, 0, 0, 0, 0, 1],
            vendor: None,
            device_type: Some(if sequence == 1 { "laptop" } else { "desktop" }.to_owned()),
            os_family: None,
            model: None,
            confidence: Some("high".to_owned()),
            vendor_confidence: 0.0,
            device_type_confidence: 0.9,
            os_confidence: 0.0,
            model_confidence: 0.0,
            private_mac: false,
            evidence_json: "[]".to_owned(),
            evidence: vec![],
        };
        storage
            .persist_control_plane_batch(
                &batch(sequence, FlowLifecycle::Active),
                &[],
                &[identity],
                NOW,
            )
            .unwrap();
        if sequence == 1 {
            assert!(
                storage
                    .update_client(1, Some(Some("Office")), Some(Some("printer")))
                    .unwrap()
            );
        }
        if sequence == 2 {
            drop(storage);
            storage = SqliteStorage::open_control_plane(&path).unwrap();
        }
        let (effective, detected, manual, name): (String, String, String, String) = storage
            .connection()
            .query_row(
                "SELECT COALESCE(device_type_override, device_type), device_type, device_type_override, display_name FROM devices WHERE id=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap();
        assert_eq!(effective, "printer");
        assert_eq!(detected, if sequence == 1 { "laptop" } else { "desktop" });
        assert_eq!(manual, "printer");
        assert_eq!(name, "Office");
    }
    storage.update_client(1, None, Some(None)).unwrap();
    let (effective, manual): (String, Option<String>) = storage
        .connection()
        .query_row(
            "SELECT COALESCE(device_type_override, device_type), device_type_override FROM devices WHERE id=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(effective, "desktop");
    assert!(manual.is_none());
}

#[test]
fn device_upsert_keeps_identity_when_ip_changes() {
    let mut storage = setup();
    storage
        .persist_control_plane_batch(&batch(1, FlowLifecycle::Active), &[], &[], NOW)
        .unwrap();
    storage
        .persist_control_plane_batch(&batch(2, FlowLifecycle::Active), &[], &[], NOW + 1_000)
        .unwrap();
    for (table, expected) in [("devices", 1), ("device_addresses", 2)] {
        let count: i64 = storage
            .connection()
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(count, expected, "{table}");
    }
}

#[test]
fn duplicate_device_identity_updates_keep_first_match() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("duplicate-device-identities.db");
    let mut storage = SqliteStorage::open_control_plane(&path).unwrap();
    storage
        .save_gateway("gateway-1", "router", "0.1.0", &[7; 32], NOW)
        .unwrap();
    let input = batch(1, FlowLifecycle::Ended);
    let first = DeviceIdentityUpdate {
        mac: vec![2, 0, 0, 0, 0, 1],
        vendor: Some("first-match".to_owned()),
        device_type: None,
        os_family: None,
        model: None,
        confidence: Some("medium".to_owned()),
        vendor_confidence: 0.7,
        device_type_confidence: 0.0,
        os_confidence: 0.0,
        model_confidence: 0.0,
        private_mac: false,
        evidence_json: "[]".to_owned(),
        evidence: Vec::new(),
    };
    let mut second = first.clone();
    second.vendor = Some("second-match".to_owned());

    assert_eq!(
        storage
            .persist_control_plane_batch(&input, &[], &[first, second], NOW)
            .unwrap(),
        PersistDisposition::Accepted
    );
    let vendor: Option<String> = storage
        .connection()
        .query_row(
            "SELECT vendor FROM devices WHERE gateway_id='gateway-1' AND mac=?1",
            [vec![2, 0, 0, 0, 0, 1]],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(vendor.as_deref(), Some("first-match"));
}

#[test]
fn retention_policy_roundtrip() {
    let mut storage = SqliteStorage::open_control_plane_in_memory().unwrap();
    let default = storage.load_retention_policy().unwrap();
    assert_eq!(default.flow_sessions_days, 7);
    assert_eq!(default.dns_days, 0);
    assert_eq!(default.minute_days, 1);
    assert_eq!(default.hour_days, 7);
    assert_eq!(default.day_days, 30);

    let custom = RetentionPolicy {
        flow_sessions_days: 14,
        dns_days: 3,
        minute_days: 60,
        hour_days: 180,
        day_days: 730,
    };
    storage.save_retention_policy(&custom, NOW).unwrap();
    let loaded = storage.load_retention_policy().unwrap();
    assert_eq!(loaded.flow_sessions_days, 14);
    assert_eq!(loaded.dns_days, 3);
    assert_eq!(loaded.minute_days, 60);
    assert_eq!(loaded.hour_days, 180);
    assert_eq!(loaded.day_days, 730);

    let updated = RetentionPolicy {
        flow_sessions_days: 1,
        ..RetentionPolicy::default()
    };
    storage.save_retention_policy(&updated, NOW + 1000).unwrap();
    let reloaded = storage.load_retention_policy().unwrap();
    assert_eq!(reloaded.flow_sessions_days, 1);
    assert_eq!(reloaded.dns_days, 0);
}

#[test]
fn database_size_is_positive() {
    let storage = SqliteStorage::open_control_plane_in_memory().unwrap();
    let size = storage.database_size_bytes().unwrap();
    assert!(size > 0);
}

#[test]
fn late_application_dpi_upgrades_an_unknown_flow_identity() {
    let mut current = FlowAttribution::default();
    super::apply_late_protocol_preserving_identity(
        &mut current,
        &FlowAttribution {
            domain: Some("v11-hcd.douyinvod.com".into()),
            organization_id: "bytedance".into(),
            organization_confidence: 0.96,
            application_id: "douyin".into(),
            application_confidence: 0.96,
            category_id: "streaming".into(),
            confidence: 0.96,
            reason: "domain_suffix:v11-hcd.douyinvod.com".into(),
            evidence_json: "[]".into(),
            ..Default::default()
        },
    );
    assert_eq!(current.application_id, "douyin");
    assert_eq!(current.organization_id, "bytedance");
    assert_eq!(current.domain.as_deref(), Some("v11-hcd.douyinvod.com"));
    assert_eq!(current.category_id, "streaming");
    assert!((current.application_confidence - 0.96).abs() < f64::EPSILON);
}

#[test]
fn attribution_merge_reports_only_material_changes() {
    let incoming = service_attribution();
    let mut current = FlowAttribution::default();
    assert!(current.merge(&incoming));
    let merged = current.clone();
    assert!(!current.merge(&incoming));
    assert_eq!(current, merged);

    let mut domain_only = FlowAttribution::default();
    let domain = FlowAttribution {
        domain: Some("only.example".into()),
        ..Default::default()
    };
    assert!(domain_only.merge(&domain));
    assert!(!domain_only.merge(&domain));
}

#[test]
fn late_transport_dpi_preserves_application_and_tracker_identity() {
    let mut current = FlowAttribution {
        domain: Some("tracker.example".into()),
        application_id: "private-tracker".into(),
        organization_id: "tracker-owner".into(),
        category_id: "p2p".into(),
        traffic_role: "tracker_service".into(),
        confidence: 1.0,
        ..Default::default()
    };
    super::apply_late_protocol_preserving_identity(
        &mut current,
        &FlowAttribution {
            protocol_id: "tls".into(),
            protocol_confidence: 1.0,
            confidence: 0.8,
            ..Default::default()
        },
    );
    assert_eq!(current.protocol_id, "tls");
    assert_eq!(current.domain.as_deref(), Some("tracker.example"));
    assert_eq!(current.application_id, "private-tracker");
    assert_eq!(current.organization_id, "tracker-owner");
    assert_eq!(current.category_id, "p2p");
    assert_eq!(current.traffic_role, "tracker_service");
    assert!((current.confidence - 1.0).abs() < f64::EPSILON);
}

fn service_attribution() -> FlowAttribution {
    FlowAttribution {
        domain: Some("video.example.test".into()),
        application_id: "video-app".into(),
        application_confidence: 0.88,
        category_id: "streaming".into(),
        confidence: 0.88,
        ..Default::default()
    }
}

#[test]
fn same_device_dns_miss_does_not_scan_unrelated_answer_history() {
    let mut storage = setup();
    let mut input = batch(1, FlowLifecycle::Ended);
    input.device_observations[0].ip = input.flows[0].client_ip.clone();
    storage
        .persist_control_plane_batch(&input, &[], &[], NOW)
        .unwrap();
    storage
        .connection()
        .execute_batch(
            "WITH RECURSIVE history(n) AS (
                SELECT 1 UNION ALL SELECT n+1 FROM history WHERE n<4000
             )
             INSERT INTO dns_observations(
                gateway_id, client_ip, domain, answer_ip, record_type, ttl,
                observed_at, expires_at
             ) SELECT gateway_id, client_ip, domain, answer_ip, record_type, ttl,
                      observed_at, expires_at
               FROM dns_observations CROSS JOIN history;",
        )
        .unwrap();
    let mut statement = storage.connection().prepare(SAME_DEVICE_DNS_QUERY).unwrap();
    let missing_answer = [203_u8, 0, 113, 99];
    let domain: Option<String> = statement
        .query_row(
            params![
                "gateway-1",
                input.flows[0].client_ip,
                missing_answer.as_slice(),
                to_i64(NOW + 1_000)
            ],
            |row| row.get(0),
        )
        .optional()
        .unwrap();
    assert!(domain.is_none());
    let steps = statement.get_status(rusqlite::StatementStatus::VmStep);
    assert!(steps < 200, "DNS miss executed {steps} SQLite VM steps");
}

#[test]
fn dual_stack_dns_requires_fresh_unambiguous_device_identity_and_ttl() {
    let mut storage = setup();
    let mut input = batch(1, FlowLifecycle::Ended);
    let ipv4 = input.flows[0].client_ip.clone();
    let ipv6 = vec![0x20; 16];
    let mac = input.flows[0].client_mac.clone();
    input.device_observations = vec![
        DeviceObservation {
            mac: mac.clone(),
            ip: ipv4.clone(),
            last_seen_unix_ms: NOW,
            ..Default::default()
        },
        DeviceObservation {
            mac: mac.clone(),
            ip: ipv6.clone(),
            last_seen_unix_ms: NOW,
            ..Default::default()
        },
        DeviceObservation {
            mac: vec![2, 0, 0, 0, 0, 2],
            ip: vec![192, 0, 2, 99],
            last_seen_unix_ms: NOW,
            ..Default::default()
        },
    ];
    input.dns_observations[0].client_ip = ipv6;
    storage
        .persist_control_plane_batch(&input, &[], &[], NOW)
        .unwrap();
    let answer = &input.flows[0].remote_ip;
    assert_eq!(
        storage
            .resolve_domain("gateway-1", &ipv4, answer, NOW + 1_000)
            .unwrap()
            .as_deref(),
        Some("example.com")
    );
    assert!(
        storage
            .resolve_domain("gateway-1", &[192, 0, 2, 99], answer, NOW + 1_000)
            .unwrap()
            .is_none()
    );
    assert!(
        storage
            .resolve_domain("gateway-1", &ipv4, answer, NOW + 60_000)
            .unwrap()
            .is_none()
    );
    let mut reassigned = batch(2, FlowLifecycle::Ended);
    reassigned.flows.clear();
    reassigned.dns_observations.clear();
    reassigned.device_observations = vec![DeviceObservation {
        mac: vec![2, 0, 0, 0, 0, 2],
        ip: ipv4.clone(),
        last_seen_unix_ms: NOW + 2_000,
        ..Default::default()
    }];
    storage
        .persist_control_plane_batch(&reassigned, &[], &[], NOW + 2_000)
        .unwrap();
    assert!(
        storage
            .resolve_domain("gateway-1", &ipv4, answer, NOW + 3_000)
            .unwrap()
            .is_none()
    );
}

fn metadata_only_batch(sequence: u64) -> TelemetryBatch {
    TelemetryBatch {
        gateway_id: "gateway-1".into(),
        boot_id: "boot-1".into(),
        agent_version: "0.1.0".into(),
        sequence,
        ..Default::default()
    }
}

#[test]
fn ingest_reuses_fixed_dml_preparations() {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let mut storage = setup();
    let prepares = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&prepares);
    storage
        .connection()
        .authorizer(Some(move |context: AuthContext<'_>| {
            if matches!(
                context.action,
                AuthAction::Insert {
                    table_name: "ingest_batches"
                } | AuthAction::Update {
                    table_name: "gateways",
                    column_name: "last_seen"
                } | AuthAction::Delete {
                    table_name: "self_host_endpoint_evidence"
                } | AuthAction::Update {
                    table_name: "device_addresses",
                    column_name: "application_id"
                }
            ) {
                count.fetch_add(1, Ordering::Relaxed);
            }
            Authorization::Allow
        }))
        .unwrap();

    for sequence in 1..=3 {
        if sequence == 3 {
            storage.endpoint_cleanup_last_run = None;
        }
        storage
            .persist_control_plane_batch(&metadata_only_batch(sequence), &[], &[], NOW)
            .unwrap();
        assert_eq!(
            prepares.load(Ordering::Relaxed),
            4,
            "after batch {sequence}"
        );
    }
}

#[test]
fn gateway_heartbeat_uses_persisted_state_across_connections() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("control.sqlite");
    let mut first = SqliteStorage::open_control_plane(&path).unwrap();
    first
        .save_gateway("gateway-1", "router", "0.1.0", &[7; 32], NOW)
        .unwrap();
    first.connection().execute(
        "INSERT INTO gateways(id, site_id, name, agent_token_hash, agent_version, status, last_seen, created_at)
         SELECT 'gateway-2', site_id, name, agent_token_hash, agent_version, 'offline', last_seen, created_at
         FROM gateways WHERE id='gateway-1'",
        [],
    ).unwrap();
    let mut second = first.independent_connection(false).unwrap().unwrap();
    let last_seen = |store: &SqliteStorage, gateway: &str| {
        store
            .connection()
            .query_row(
                "SELECT last_seen FROM gateways WHERE id=?1",
                [gateway],
                |row| {
                    row.get::<_, i64>(0)
                        .map(|value| u64::try_from(value).unwrap())
                },
            )
            .unwrap()
    };

    let mut input = metadata_only_batch(1);
    first
        .persist_control_plane_batch(&input, &[], &[], NOW + 5_000)
        .unwrap();
    input.sequence = 2;
    second
        .persist_control_plane_batch(&input, &[], &[], NOW + 9_999)
        .unwrap();
    assert_eq!(last_seen(&first, "gateway-1"), NOW + 5_000);
    input.sequence = 3;
    second
        .persist_control_plane_batch(&input, &[], &[], NOW + 10_000)
        .unwrap();
    assert_eq!(last_seen(&first, "gateway-1"), NOW + 10_000);

    input.gateway_id = "gateway-2".into();
    second
        .persist_control_plane_batch(&input, &[], &[], NOW + 1_000)
        .unwrap();
    assert_eq!(last_seen(&first, "gateway-2"), NOW + 1_000);

    input.gateway_id = "gateway-1".into();
    input.sequence = 4;
    input.agent_version = "0.2.0".into();
    second
        .persist_control_plane_batch(&input, &[], &[], NOW + 10_001)
        .unwrap();
    assert_eq!(last_seen(&first, "gateway-1"), NOW + 10_001);

    input.sequence = 5;
    input.agent_version = "0.1.0".into();
    first
        .persist_control_plane_batch(&input, &[], &[], NOW + 10_002)
        .unwrap();
    assert_eq!(last_seen(&second, "gateway-1"), NOW + 10_002);
    assert_eq!(last_seen(&second, "gateway-2"), NOW + 1_000);
}

#[test]
fn endpoint_cleanup_throttles_sweeps_and_expires_idle_gateway_rows() {
    let mut storage = setup();
    storage.connection().execute(
        "INSERT INTO gateways(id, site_id, name, agent_token_hash, agent_version, status, last_seen, created_at)
         SELECT 'gateway-2', site_id, name, agent_token_hash, agent_version, status, last_seen, created_at
         FROM gateways WHERE id='gateway-1'",
        [],
    ).unwrap();
    storage
        .persist_control_plane_batch(&metadata_only_batch(1), &[], &[], NOW)
        .unwrap();
    storage
        .connection()
        .execute(
            "INSERT INTO self_host_endpoint_evidence
         (gateway_id, ip, protocol, port, application_id, confidence, source, last_seen, expires_at)
         VALUES ('gateway-2', x'C0000201', 6, 1234, 'example', 1, 'classifier', 0, ?1)",
            [to_i64(NOW + 1)],
        )
        .unwrap();
    storage
        .connection()
        .execute_batch(
            "INSERT INTO devices(gateway_id, mac, first_seen, last_seen)
         VALUES ('gateway-2', x'020000000002', 0, 0);
         INSERT INTO device_addresses(device_id, ip, ip_version, first_seen, last_seen,
                                      application_id, application_confidence, application_source,
                                      application_last_seen)
         SELECT id, x'C0000201', 4, 0, 0, 'example', 1, 'classifier', 0
         FROM devices WHERE gateway_id='gateway-2';",
        )
        .unwrap();
    let attributed_addresses = |storage: &SqliteStorage| {
        storage
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM device_addresses WHERE application_id IS NOT NULL",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
    };
    let count = |storage: &SqliteStorage| {
        storage
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM self_host_endpoint_evidence",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
    };

    storage
        .persist_control_plane_batch(&metadata_only_batch(2), &[], &[], NOW + 2)
        .unwrap();
    assert_eq!(count(&storage), 1);
    assert_eq!(attributed_addresses(&storage), 1);
    storage.endpoint_cleanup_last_run = Some(Instant::now() - Duration::from_secs(30));
    storage.maintain_endpoint_evidence(NOW + 30_000).unwrap();
    assert_eq!(count(&storage), 0);
    assert_eq!(attributed_addresses(&storage), 0);
}

#[test]
fn failed_endpoint_sweep_leaves_throttle_open_for_retry() {
    let mut storage = setup();
    storage
        .connection()
        .execute_batch(
            "INSERT INTO self_host_endpoint_evidence
         (gateway_id, ip, protocol, port, application_id, confidence, source, last_seen, expires_at)
         VALUES ('gateway-1', x'C0000201', 6, 1234, 'example', 1, 'classifier', 0, 0);
         CREATE TRIGGER fail_sweep BEFORE DELETE ON self_host_endpoint_evidence
         BEGIN SELECT RAISE(ABORT, 'test sweep failure'); END;",
        )
        .unwrap();

    let batch = metadata_only_batch(1);
    assert!(
        storage
            .persist_control_plane_batch(&batch, &[], &[], NOW)
            .is_err()
    );
    assert!(storage.endpoint_cleanup_last_run.is_none());
    storage
        .connection()
        .execute_batch("DROP TRIGGER fail_sweep")
        .unwrap();
    assert_eq!(
        storage
            .persist_control_plane_batch(&batch, &[], &[], NOW)
            .unwrap(),
        PersistDisposition::Accepted
    );
    let remaining: i64 = storage
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM self_host_endpoint_evidence",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(remaining, 0);
}

#[test]
fn gateway_platform_versions_bypass_heartbeat_throttle() {
    let mut storage = setup();
    let mut input = metadata_only_batch(1);
    input.health.get_or_insert_default().kernel_version = "6.6".into();
    storage
        .persist_control_plane_batch(&input, &[], &[], NOW + 1)
        .unwrap();
    input.sequence = 2;
    input.health.get_or_insert_default().openwrt_version = "24.10".into();
    storage
        .persist_control_plane_batch(&input, &[], &[], NOW + 2)
        .unwrap();
    let versions_and_seen = storage
        .connection()
        .query_row(
            "SELECT kernel_version, openwrt_version, last_seen FROM gateways WHERE id='gateway-1'",
            [],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(
        versions_and_seen,
        ("6.6".into(), "24.10".into(), to_i64(NOW + 2))
    );
}

#[test]
fn query_engine_incremental_hot_sync_handles_windows_writes_and_unload() {
    use crate::engine::{TrafficEngine, TrafficRetention};
    use crate::query::{Dimension, FactKey, QueryEngine, QueryLimits, QueryPlan, TimeWindow};

    const HOUR_MS_I64: i64 = 3_600_000;
    const DAY_MS_I64: i64 = 24 * HOUR_MS_I64;

    let dir = tempdir().unwrap();
    let mut backend = TrafficEngine::open(dir.path()).unwrap();
    let make_batch = |seq: u64, ts: i64, up: u64| TelemetryBatch {
        gateway_id: "gateway-1".to_owned(),
        boot_id: "boot-1".to_owned(),
        sequence: seq,
        sent_at: u64::try_from(ts).unwrap(),
        flows: vec![FlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: vec![10, 0, 0, 2],
            client_port: 40_000 + u32::try_from(seq).unwrap(),
            remote_ip: vec![198, 51, 100, 1],
            remote_port: 443,
            scope: FlowScope::Internet as i32,
            direction: Direction::Upload as i32,
            lifecycle: FlowLifecycle::Ended as i32,
            first_seen_unix_ms: u64::try_from(ts).unwrap(),
            last_seen_unix_ms: u64::try_from(ts + 1).unwrap(),
            upload_bytes: up,
            download_bytes: up / 2,
            packets: 1,
            ..FlowDelta::default()
        }],
        ..TelemetryBatch::default()
    };

    backend
        .append_batch(&make_batch(1, DAY_MS_I64, 100), &[], DAY_MS_I64 as u64)
        .unwrap();
    backend
        .append_batch(
            &make_batch(2, 2 * DAY_MS_I64 + HOUR_MS_I64, 200),
            &[],
            (2 * DAY_MS_I64 + HOUR_MS_I64) as u64,
        )
        .unwrap();

    let engine = QueryEngine::new(QueryLimits::default()).unwrap();
    let w1 = QueryPlan {
        window: TimeWindow {
            from_ms: DAY_MS_I64,
            to_ms: DAY_MS_I64 + HOUR_MS_I64,
        },
        tier: None,
        dimension: Dimension::Total,
        limit: 10,
        offset: 0,
    };
    let w2 = QueryPlan {
        window: TimeWindow {
            from_ms: 2 * DAY_MS_I64,
            to_ms: 3 * DAY_MS_I64,
        },
        ..w1
    };

    assert_eq!(
        engine.execute(&backend, w1).unwrap().rows[0].upload_bytes,
        100
    );
    assert_eq!(
        engine.execute(&backend, w2).unwrap().rows[0].upload_bytes,
        200
    );

    backend
        .append_batch(
            &make_batch(3, 2 * DAY_MS_I64 + HOUR_MS_I64, 50),
            &[],
            (2 * DAY_MS_I64 + HOUR_MS_I64) as u64,
        )
        .unwrap();
    assert_eq!(
        engine.execute(&backend, w2).unwrap().rows[0].upload_bytes,
        250
    );
    assert_eq!(
        engine.execute(&backend, w1).unwrap().rows[0].upload_bytes,
        100
    );

    backend
        .maintain_traffic(
            u64::try_from(3 * DAY_MS_I64).unwrap(),
            TrafficRetention {
                minute_days: 1,
                hour_days: 2,
                day_days: 0,
            },
        )
        .unwrap();
    let after_unload = engine.execute(&backend, w2).unwrap();
    assert_eq!(after_unload.rows[0].key, FactKey::Total);
    assert_eq!(after_unload.rows[0].upload_bytes, 250);
}

#[test]
fn insight_minutes_late_reclassify_updates_protocol_first_seen_across_reopen() {
    use crate::FlowAttribution;
    use crate::engine::{TrafficEngine, TrafficRetention};

    const DAY_MS_I64: i64 = 24 * 3_600_000;
    let dir = tempdir().unwrap();
    let mut backend = TrafficEngine::open(dir.path()).unwrap();
    let flow = FlowDelta {
        ip_version: 4,
        protocol: 17,
        client_ip: vec![10, 0, 0, 2],
        client_port: 51_000,
        remote_ip: vec![198, 51, 100, 1],
        remote_port: 443,
        scope: FlowScope::Internet as i32,
        direction: Direction::Upload as i32,
        lifecycle: FlowLifecycle::Active as i32,
        first_seen_unix_ms: u64::try_from(DAY_MS_I64).unwrap(),
        last_seen_unix_ms: u64::try_from(DAY_MS_I64 + 1_000).unwrap(),
        upload_bytes: 120,
        download_bytes: 240,
        packets: 4,
        ..FlowDelta::default()
    };
    let input = TelemetryBatch {
        gateway_id: "gateway-1".to_owned(),
        boot_id: "boot-1".to_owned(),
        sequence: 1,
        sent_at: u64::try_from(DAY_MS_I64 + 1_000).unwrap(),
        flows: vec![flow.clone()],
        ..TelemetryBatch::default()
    };
    backend
        .append_batch(
            &input,
            &[FlowAttribution::default()],
            u64::try_from(DAY_MS_I64).unwrap(),
        )
        .unwrap();

    let late = FlowAttribution {
        application_id: "youtube".to_owned(),
        protocol_id: "quic".to_owned(),
        confidence: 0.9,
        ..FlowAttribution::default()
    };
    backend
        .reclassify_flow(
            "gateway-1",
            &flow,
            &late,
            u64::try_from(DAY_MS_I64 + 5_000).unwrap(),
        )
        .unwrap();

    let mut quic_id = None;
    for row in backend
        .insight_window(DAY_MS_I64, DAY_MS_I64 + 60_000)
        .unwrap()
        .rows
    {
        if row.key.protocol != 0 {
            quic_id = Some(row.key.protocol);
        }
    }
    let quic_id = quic_id.expect("reclassified protocol ID");
    let expected_event_at = u64::try_from(DAY_MS_I64 + 1_000).unwrap();
    assert_eq!(
        backend.insight_protocol_first_seen(quic_id),
        Some(expected_event_at)
    );

    backend
        .maintain_traffic(
            u64::try_from(DAY_MS_I64 + 3_600_000).unwrap(),
            TrafficRetention {
                minute_days: 1,
                hour_days: 2,
                day_days: 0,
            },
        )
        .unwrap();
    drop(backend);

    let reopened = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(
        reopened.insight_protocol_first_seen(quic_id),
        Some(expected_event_at)
    );
}
