#![allow(clippy::too_many_lines)]

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use netqmon_protocol::v1::quality_observation::Detail;
use netqmon_protocol::v1::{
    ActiveProbeWindow, AttributionRevision, DnsQualityWindow, InterfaceWindow, QualityBatch,
    QualityMetrics, QualityObservation, TcpQualityWindow,
};
use netqmon_storage::quality::{IngestError, QualityStore};
use rusqlite::{Error, OptionalExtension, params};
use serde_json::{Value, json};
use tempfile::TempDir;

const SECOND: u64 = 1_000;
const MINUTE: u64 = 60_000;
const HOUR: u64 = 3_600_000;
const DAY: u64 = 86_400_000;
const MIB: u64 = 1024 * 1024;
const BASE: u64 = 1_699_999_200_000;
const GATEWAY: &str = "gw-test";
const STREAM: &str = "0123456789abcdef0123456789abcdef";

fn temp_path(name: &str) -> (TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join(name);
    (dir, path)
}

#[cfg(unix)]
fn file_mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[cfg(unix)]
fn set_file_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn read_journal_mode(path: &Path) -> String {
    rusqlite::Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .unwrap()
    .query_row("PRAGMA journal_mode", [], |r| r.get(0))
    .unwrap()
}

struct DatabaseSnapshot {
    bytes: Vec<u8>,
    journal_mode: String,
    directory: Vec<String>,
    #[cfg(unix)]
    mode: u32,
}

fn snapshot_database(path: &Path) -> DatabaseSnapshot {
    let mut directory: Vec<String> = fs::read_dir(path.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    directory.sort();
    DatabaseSnapshot {
        bytes: fs::read(path).unwrap(),
        journal_mode: read_journal_mode(path),
        directory,
        #[cfg(unix)]
        mode: file_mode(path),
    }
}

fn assert_database_untouched(path: &Path, before: &DatabaseSnapshot) {
    let after = snapshot_database(path);
    assert_eq!(after.bytes, before.bytes, "database contents changed");
    assert_eq!(
        after.journal_mode, before.journal_mode,
        "journal mode changed"
    );
    assert_eq!(
        after.directory, before.directory,
        "directory entries changed"
    );
    #[cfg(unix)]
    assert_eq!(after.mode, before.mode, "database permissions changed");
}

fn create_quality_database(path: &Path, page_size: u32, version: i64) {
    let db = rusqlite::Connection::open(path).unwrap();
    db.execute_batch(&format!(
        "PRAGMA page_size={page_size};
         PRAGMA auto_vacuum=INCREMENTAL;
         PRAGMA journal_mode=DELETE;"
    ))
    .unwrap();
    db.execute_batch(include_str!("../../../migrations/quality/001.sql"))
        .unwrap();
    if version != 2 {
        db.execute(
            "UPDATE quality_schema_migrations SET version=?1 WHERE rowid=2",
            params![version],
        )
        .unwrap();
    }
    db.execute(
        "INSERT INTO quality_streams(gateway_id,stream_id,highwater,ingested_at)
         VALUES(?1,?2,X'01',1)",
        params![GATEWAY, STREAM],
    )
    .unwrap();
    let actual_page_size: u32 = db.query_row("PRAGMA page_size", [], |r| r.get(0)).unwrap();
    assert_eq!(actual_page_size, page_size);
    let actual_version: i64 = db
        .query_row(
            "SELECT max(version) FROM quality_schema_migrations",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(actual_version, version);
    assert_eq!(
        db.query_row::<String, _, _>("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap(),
        "delete"
    );
}

fn batch(
    gateway: &str,
    stream: &str,
    sequence: u64,
    observations: Vec<QualityObservation>,
) -> QualityBatch {
    QualityBatch {
        gateway_id: gateway.to_owned(),
        stream_id: stream.to_owned(),
        sequence,
        quality_protocol_version: netqmon_protocol::quality::VERSION,
        observations,
        ..Default::default()
    }
}

fn attempt_metrics(attempts: u64) -> QualityMetrics {
    QualityMetrics {
        attempts,
        successes: attempts,
        eligible: attempts,
        observed: attempts,
        latency_count: attempts,
        latency_sum_us: attempts * 1_000,
        latency_min_us: 1_000,
        latency_max_us: 1_000,
        ..Default::default()
    }
}

fn active_obs(
    target_id: &str,
    method: &str,
    path: &str,
    family: &str,
    at_ms: u64,
    metrics: QualityMetrics,
) -> QualityObservation {
    QualityObservation {
        observed_at_ms: at_ms,
        path: path.to_owned(),
        family: family.to_owned(),
        metrics: Some(metrics),
        detail: Some(Detail::Active(ActiveProbeWindow {
            target_id: target_id.to_owned(),
            method: method.to_owned(),
            outcome: "success".to_owned(),
            ..Default::default()
        })),
        ..Default::default()
    }
}

#[allow(clippy::too_many_arguments)]
fn tcp_obs(
    at_ms: u64,
    client_id: &str,
    flow_id: &str,
    grant_id: &str,
    direction: &str,
    deep: bool,
    retransmitted: u64,
    segments: u64,
    metrics: QualityMetrics,
) -> QualityObservation {
    QualityObservation {
        observed_at_ms: at_ms,
        path: "wan".to_owned(),
        family: "ipv4".to_owned(),
        client_id: client_id.to_owned(),
        quality_flow_id: flow_id.to_owned(),
        grant_id: grant_id.to_owned(),
        metrics: Some(metrics),
        detail: Some(Detail::Tcp(TcpQualityWindow {
            direction: direction.to_owned(),
            deep,
            retransmitted,
            segments,
            ..Default::default()
        })),
    }
}

fn filters(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn count_rows(store: &QualityStore, table: &str) -> i64 {
    store
        .connection()
        .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
        .unwrap()
}

fn bucket_count(store: &QualityStore, dimension: &str, id: &str, width: u64) -> i64 {
    store
        .connection()
        .query_row(
            "SELECT count(*) FROM quality_bucket
             WHERE gateway_id=? AND dimension=? AND id=? AND width_ms=?",
            params![GATEWAY, dimension, id, width],
            |r| r.get(0),
        )
        .unwrap()
}

fn bucket_widths(store: &QualityStore, dimension: &str, id: &str) -> Vec<i64> {
    let mut stmt = store
        .connection()
        .prepare(
            "SELECT DISTINCT width_ms FROM quality_bucket
             WHERE gateway_id=? AND dimension=? AND id=? ORDER BY width_ms",
        )
        .unwrap();
    stmt.query_map(params![GATEWAY, dimension, id], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn stats_at(
    store: &QualityStore,
    dimension: &str,
    id: &str,
    width: u64,
    at_ms: u64,
) -> Option<Value> {
    store
        .connection()
        .query_row(
            "SELECT stats FROM quality_bucket
             WHERE gateway_id=? AND dimension=? AND id=? AND width_ms=? AND at_ms=? AND deep=0",
            params![GATEWAY, dimension, id, width, at_ms],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .unwrap()
        .map(|stats| serde_json::from_str(&stats).unwrap())
}

fn stats_deep(
    store: &QualityStore,
    dimension: &str,
    id: &str,
    width: u64,
    at_ms: u64,
) -> Option<Value> {
    store
        .connection()
        .query_row(
            "SELECT stats FROM quality_bucket
             WHERE gateway_id=? AND dimension=? AND id=? AND width_ms=? AND at_ms=? AND deep=1",
            params![GATEWAY, dimension, id, width, at_ms],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .unwrap()
        .map(|stats| serde_json::from_str(&stats).unwrap())
}

fn maintain_fully(store: &mut QualityStore, now_ms: u64) {
    for _ in 0..4 {
        store.maintain(now_ms).unwrap();
    }
}

fn assert_close(value: &Value, expected: f64) {
    let actual = value
        .as_f64()
        .unwrap_or_else(|| panic!("not a number: {value}"));
    assert!(
        (actual - expected).abs() < 1e-6,
        "expected {expected}, got {actual}"
    );
}

#[test]
fn replay_conflicts_tombstones_and_rollback_are_atomic() {
    let (_dir, path) = temp_path("quality.sqlite3");
    let mut store = QualityStore::open(&path).unwrap();

    let b1 = batch(
        GATEWAY,
        STREAM,
        1,
        vec![active_obs(
            "target-1",
            "icmp",
            "wan",
            "ipv4",
            BASE,
            attempt_metrics(2),
        )],
    );
    let ack1 = store.ingest(&b1, b"hash-1", &[true], BASE).unwrap();
    assert_eq!(ack1.gateway_id, GATEWAY);
    assert_eq!(ack1.stream_id, STREAM);
    assert_eq!(ack1.sequence, 1);
    assert_eq!(
        ack1.quality_protocol_version,
        netqmon_protocol::quality::VERSION
    );
    assert_eq!(ack1.license_filtered, 0);

    let replay = store
        .ingest(&b1, b"hash-1", &[true], BASE + SECOND)
        .unwrap();
    assert_eq!(replay.license_filtered, 0);
    assert_eq!(
        stats_at(&store, "target", "target-1", 10_000, BASE).unwrap()["attempts"],
        json!(2)
    );

    let conflict = store.ingest(&b1, b"hash-other", &[true], BASE).unwrap_err();
    assert!(matches!(conflict, IngestError::Conflict));
    assert_eq!(
        stats_at(&store, "target", "target-1", 10_000, BASE).unwrap()["attempts"],
        json!(2)
    );

    let b2 = batch(
        GATEWAY,
        STREAM,
        2,
        vec![
            active_obs(
                "target-1",
                "icmp",
                "wan",
                "ipv4",
                BASE + 10_000,
                attempt_metrics(2),
            ),
            active_obs(
                "target-2",
                "icmp",
                "wan",
                "ipv4",
                BASE + 10_000,
                attempt_metrics(2),
            ),
        ],
    );
    let ack2 = store.ingest(&b2, b"hash-2", &[false, true], BASE).unwrap();
    assert_eq!(ack2.license_filtered, 1);
    let replay2 = store.ingest(&b2, b"hash-2", &[true, true], BASE).unwrap();
    assert_eq!(replay2.license_filtered, 1);
    assert_eq!(
        bucket_count(&store, "target", "target-1", 10_000),
        1,
        "disallowed observation must stay filtered"
    );
    assert_eq!(
        stats_at(&store, "target", "target-1", 10_000, BASE).unwrap()["attempts"],
        json!(2)
    );
    assert_eq!(
        stats_at(&store, "target", "target-2", 10_000, BASE + 10_000).unwrap()["attempts"],
        json!(2)
    );
    assert!(matches!(
        store
            .ingest(&b2, b"hash-tampered", &[true, true], BASE)
            .unwrap_err(),
        IngestError::Conflict
    ));

    let b3 = batch(
        GATEWAY,
        STREAM,
        3,
        vec![active_obs(
            "target-3",
            "icmp",
            "wan",
            "ipv4",
            BASE + 20_000,
            attempt_metrics(7),
        )],
    );
    let rollback = store
        .ingest_with(&b3, b"hash-3", &[true], BASE, |_| Err(Error::InvalidQuery))
        .unwrap_err();
    assert!(matches!(
        rollback,
        IngestError::Database(Error::InvalidQuery)
    ));
    assert_eq!(bucket_count(&store, "target", "target-3", 10_000), 0);
    assert_eq!(count_rows(&store, "quality_receipts"), 2);
    let highwater: Vec<u8> = store
        .connection()
        .query_row("SELECT highwater FROM quality_streams", [], |r| r.get(0))
        .unwrap();
    assert_eq!(highwater, 2u64.to_be_bytes());

    let ack3 = store.ingest(&b3, b"hash-3", &[true], BASE).unwrap();
    assert_eq!(ack3.sequence, 3);
    assert_eq!(
        stats_at(&store, "target", "target-3", 10_000, BASE + 20_000).unwrap()["attempts"],
        json!(7)
    );
    assert_eq!(count_rows(&store, "quality_receipts"), 3);

    let mut bad_detail = active_obs(
        "target-5",
        "icmp",
        "wan",
        "ipv4",
        BASE + 30_000,
        attempt_metrics(3),
    );
    bad_detail.detail = None;
    let b4 = batch(
        GATEWAY,
        STREAM,
        4,
        vec![
            active_obs(
                "target-4",
                "icmp",
                "wan",
                "ipv4",
                BASE + 30_000,
                attempt_metrics(3),
            ),
            bad_detail,
        ],
    );
    assert!(matches!(
        store
            .ingest(&b4, b"hash-4", &[true, true], BASE)
            .unwrap_err(),
        IngestError::Database(Error::InvalidQuery)
    ));
    assert_eq!(bucket_count(&store, "target", "target-4", 10_000), 0);
    assert_eq!(count_rows(&store, "quality_receipts"), 3);

    maintain_fully(&mut store, BASE + 2 * DAY);
    assert_eq!(count_rows(&store, "quality_receipts"), 0);
    let tombstone = store.ingest(&b2, b"hash-changed", &[true, true], BASE + 2 * DAY);
    let tombstone = tombstone.unwrap();
    assert_eq!(tombstone.sequence, 2);
    assert_eq!(tombstone.license_filtered, 0);
    assert_eq!(
        stats_at(&store, "target", "target-2", 60_000, BASE).unwrap()["attempts"],
        json!(2)
    );
    assert_eq!(count_rows(&store, "quality_receipts"), 0);

    let b5 = batch(
        GATEWAY,
        STREAM,
        5,
        vec![active_obs(
            "target-6",
            "icmp",
            "wan",
            "ipv4",
            BASE + 2 * DAY,
            attempt_metrics(1),
        )],
    );
    assert_eq!(
        store
            .ingest(&b5, b"hash-5", &[true], BASE + 2 * DAY)
            .unwrap()
            .sequence,
        5
    );
    let highwater: Vec<u8> = store
        .connection()
        .query_row("SELECT highwater FROM quality_streams", [], |r| r.get(0))
        .unwrap();
    assert_eq!(highwater, 5u64.to_be_bytes());
}

#[test]
fn bucket_aggregation_alignment_and_query_windows() {
    let (_dir, path) = temp_path("quality.sqlite3");
    let mut store = QualityStore::open(&path).unwrap();
    let now = BASE + MINUTE;

    let mut hist1 = vec![0u64; 20];
    hist1[1] = 1;
    hist1[2] = 1;
    hist1[3] = 1;
    let m1 = QualityMetrics {
        attempts: 4,
        successes: 3,
        timeouts: 1,
        latency_sum_us: 12_000,
        latency_count: 3,
        latency_min_us: 1_000,
        latency_max_us: 8_000,
        histogram_schema: 1,
        histogram: hist1,
        jitter_sum_us: 500,
        jitter_count: 2,
        eligible: 5,
        observed: 4,
        excluded: 1,
        dropped: 0,
    };
    let mut hist2 = vec![0u64; 20];
    hist2[4] = 1;
    hist2[5] = 1;
    let m2 = QualityMetrics {
        attempts: 2,
        successes: 2,
        timeouts: 0,
        latency_sum_us: 6_000,
        latency_count: 2,
        latency_min_us: 2_000,
        latency_max_us: 5_000,
        histogram_schema: 1,
        histogram: hist2,
        jitter_sum_us: 300,
        jitter_count: 1,
        eligible: 2,
        observed: 2,
        ..Default::default()
    };

    let b1 = batch(
        GATEWAY,
        STREAM,
        1,
        vec![active_obs(
            "target-1",
            "icmp",
            "wan",
            "ipv4",
            BASE + SECOND,
            m1,
        )],
    );
    let b2 = batch(
        GATEWAY,
        STREAM,
        2,
        vec![active_obs(
            "target-1",
            "icmp",
            "wan",
            "ipv4",
            BASE + 5 * SECOND,
            m2,
        )],
    );
    let iface = QualityObservation {
        observed_at_ms: BASE + 7 * SECOND,
        path: "wan".to_owned(),
        family: String::new(),
        metrics: Some(QualityMetrics {
            observed: 1,
            eligible: 1,
            ..Default::default()
        }),
        detail: Some(Detail::Interface(InterfaceWindow {
            ifindex: 3,
            generation: 7,
            rx_bps: Some(50_000_000),
            tx_bps: Some(10_000_000),
            drops: Some(2),
            backlog_bytes: Some(4_096),
            kind: "veth".to_owned(),
            handle: 1,
            parent: 2,
            ..Default::default()
        })),
        ..Default::default()
    };
    let b3 = batch(GATEWAY, STREAM, 3, vec![iface]);
    for (sequence, batch, digest) in [
        (1, &b1, b"h1".as_slice()),
        (2, &b2, b"h2".as_slice()),
        (3, &b3, b"h3".as_slice()),
    ] {
        let ack = store.ingest(batch, digest, &[true], now).unwrap();
        assert_eq!(ack.sequence, sequence);
    }

    assert_eq!(
        bucket_widths(&store, "target", "target-1"),
        vec![10_000, 60_000, 900_000, 3_600_000]
    );
    assert_eq!(
        bucket_widths(&store, "interface", "3-7-veth-1-2"),
        vec![10_000, 60_000, 900_000, 3_600_000]
    );

    let aggregated = stats_at(&store, "target", "target-1", 10_000, BASE).unwrap();
    assert_eq!(aggregated["windows"], json!(2));
    assert_eq!(aggregated["attempts"], json!(6));
    assert_eq!(aggregated["successes"], json!(5));
    assert_eq!(aggregated["timeouts"], json!(1));
    assert_eq!(aggregated["latency_count"], json!(5));
    assert_eq!(aggregated["latency_sum_us"], json!(18_000));
    assert_eq!(aggregated["latency_min_us"], json!(1_000));
    assert_eq!(aggregated["latency_max_us"], json!(8_000));
    assert_eq!(aggregated["jitter_sum_us"], json!(800));
    assert_eq!(aggregated["jitter_count"], json!(3));
    assert_eq!(aggregated["eligible"], json!(7));
    assert_eq!(aggregated["observed"], json!(6));
    assert_eq!(
        aggregated["histogram"],
        json!([0, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
    );
    let latest: i64 = store
        .connection()
        .query_row(
            "SELECT latest_observed_at FROM quality_bucket
             WHERE gateway_id=? AND dimension='target' AND id='target-1' AND width_ms=10000
             AND at_ms=? AND deep=0",
            params![GATEWAY, BASE],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(latest, i64::try_from(BASE + 5 * SECOND).unwrap());

    let f = filters(&[]);
    let overview = store.query(GATEWAY, "overview", &f, false).unwrap();
    assert_eq!(overview["attempts"], json!(6));
    assert_eq!(overview["successes"], json!(5));
    assert_eq!(overview["timeouts"], json!(1));
    assert_close(&overview["latency_ms"], 18_000.0 / 5.0 * 0.001);
    assert_close(&overview["jitter_ms"], 800.0 / 3.0 * 0.001);
    assert_close(&overview["availability_pct"], 5.0 / 6.0 * 100.0);
    assert_close(&overview["loss_pct"], 1.0 / 6.0 * 100.0);
    assert_close(&overview["coverage_pct"], 6.0 / 7.0 * 100.0);
    assert!(overview["retransmission_pct"].is_null());
    assert!(overview["rx_bps"].is_null());

    let targets = store.query(GATEWAY, "targets", &f, false).unwrap();
    let items = targets["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], json!("target-1"));
    assert_eq!(items[0]["method"], json!("icmp"));
    assert_eq!(items[0]["family"], json!("ipv4"));
    assert_eq!(items[0]["path"], json!("wan"));
    assert_eq!(items[0]["attempts"], json!(6));

    let interface_filters = filters(&[("download_bps", "100000000"), ("upload_bps", "50000000")]);
    let interfaces = store
        .query(GATEWAY, "interfaces", &interface_filters, false)
        .unwrap();
    let items = interfaces["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], json!("3-7-veth-1-2"));
    assert_eq!(items[0]["rx_bps"], json!(50_000_000.0));
    assert_eq!(items[0]["tx_bps"], json!(10_000_000.0));
    assert_eq!(items[0]["drops"], json!(2));
    assert_eq!(items[0]["backlog_bytes"], json!(4_096));
    assert_close(&items[0]["utilization_pct"], 50.0);
    let no_capacity = filters(&[("download_bps", "0"), ("upload_bps", "-1")]);
    let interfaces = store
        .query(GATEWAY, "interfaces", &no_capacity, false)
        .unwrap();
    assert!(interfaces["items"][0]["utilization_pct"].is_null());

    let window = filters(&[
        ("from_ms", &BASE.to_string()),
        ("to_ms", &(BASE + 10_000).to_string()),
    ]);
    let series = store.query(GATEWAY, "series", &window, false).unwrap();
    let points = series["points"].as_array().unwrap();
    assert_eq!(points.len(), 1);
    assert_eq!(points[0]["at_ms"], json!(BASE));
    assert_eq!(points[0]["attempts"], json!(6));
    let empty_window = filters(&[
        ("from_ms", &(BASE + 10_000).to_string()),
        ("to_ms", &(BASE + 10_000).to_string()),
    ]);
    let series = store
        .query(GATEWAY, "series", &empty_window, false)
        .unwrap();
    assert!(series["points"].as_array().unwrap().is_empty());

    let b4 = batch(
        GATEWAY,
        STREAM,
        4,
        vec![active_obs(
            "target-1",
            "tcp",
            "wan",
            "ipv4",
            BASE + 9 * SECOND,
            attempt_metrics(1),
        )],
    );
    store.ingest(&b4, b"h4", &[true], now).unwrap();
    let series = store.query(GATEWAY, "series", &window, false).unwrap();
    let point = &series["points"][0];
    assert_eq!(point["attempts"], json!(7));
    assert_eq!(point["successes"], json!(6));
    assert!(point["latency_ms"].is_null());
    assert!(point["jitter_ms"].is_null());
    assert!(point["availability_pct"].is_null());
    assert!(point["loss_pct"].is_null());
    assert_close(&point["coverage_pct"], 7.0 / 8.0 * 100.0);
    let targets = store.query(GATEWAY, "targets", &f, false).unwrap();
    assert_eq!(targets["items"].as_array().unwrap().len(), 2);
    let tcp_only = filters(&[("method", "tcp")]);
    let targets = store.query(GATEWAY, "targets", &tcp_only, false).unwrap();
    assert_eq!(targets["items"].as_array().unwrap().len(), 1);
    assert_eq!(targets["items"][0]["attempts"], json!(1));
}

#[test]
fn permission_filtering_and_pro_query_boundaries() {
    let (_dir, path) = temp_path("quality.sqlite3");
    let mut store = QualityStore::open(&path).unwrap();

    let filtered_active = active_obs(
        "target-hidden",
        "icmp",
        "wan",
        "ipv4",
        BASE,
        attempt_metrics(9),
    );
    let deep_tcp = tcp_obs(
        BASE + SECOND,
        "client-a",
        "",
        "grant-1",
        "upload",
        true,
        10,
        100,
        QualityMetrics {
            attempts: 2,
            successes: 1,
            timeouts: 1,
            latency_sum_us: 3_000,
            latency_count: 2,
            latency_min_us: 1_000,
            latency_max_us: 2_000,
            jitter_sum_us: 500,
            jitter_count: 1,
            eligible: 2,
            observed: 2,
            ..Default::default()
        },
    );
    let filtered_dns = QualityObservation {
        observed_at_ms: BASE + SECOND,
        path: "wan".to_owned(),
        family: "ipv4".to_owned(),
        metrics: Some(attempt_metrics(9)),
        detail: Some(Detail::Dns(DnsQualityWindow {
            scope: "lan".to_owned(),
            rcode: 2,
        })),
        ..Default::default()
    };
    let b1 = batch(
        GATEWAY,
        STREAM,
        1,
        vec![filtered_active, deep_tcp, filtered_dns],
    );
    let ack = store
        .ingest(&b1, b"h1", &[false, true, false], BASE + SECOND)
        .unwrap();
    assert_eq!(ack.license_filtered, 2);
    assert_eq!(bucket_count(&store, "target", "target-hidden", 10_000), 0);
    assert_eq!(bucket_count(&store, "gateway", "lan", 3_600_000), 0);
    assert_eq!(bucket_count(&store, "gateway", "upload", 10_000), 1);
    assert_eq!(bucket_count(&store, "client", "client-a", 60_000), 1);
    assert_eq!(
        bucket_count(&store, "application", "unattributed", 60_000),
        1
    );
    assert_eq!(count_rows(&store, "quality_attribution_pending"), 0);

    let replay = store
        .ingest(&b1, b"h1", &[true, true, true], BASE + SECOND)
        .unwrap();
    assert_eq!(replay.license_filtered, 2);
    assert_eq!(bucket_count(&store, "target", "target-hidden", 10_000), 0);

    let f = filters(&[]);
    let basic = store.query(GATEWAY, "overview", &f, false).unwrap();
    assert!(basic["attempts"].is_null());
    assert!(basic["retransmission_pct"].is_null());
    let pro = store.query(GATEWAY, "overview", &f, true).unwrap();
    assert_eq!(pro["attempts"], json!(2));
    assert_eq!(pro["successes"], json!(1));
    assert_eq!(pro["timeouts"], json!(1));
    assert_close(&pro["availability_pct"], 50.0);
    assert_close(&pro["retransmission_pct"], 10.0);
    assert_eq!(pro["sampled_payload_bytes"], 100);
    assert_eq!(pro["suspected_retransmitted_bytes"], 10);
    assert!(basic.get("sampled_payload_bytes").is_none());

    assert!(matches!(
        store.query(GATEWAY, "applications", &f, false),
        Err(Error::InvalidQuery)
    ));
    let applications = store.query(GATEWAY, "applications", &f, true).unwrap();
    let items = applications["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], json!("unattributed"));
    assert_eq!(items[0]["attempts"], json!(2));
    assert_close(&items[0]["retransmission_pct"], 10.0);

    let clients = store.query(GATEWAY, "clients", &f, false).unwrap();
    assert!(clients["items"].as_array().unwrap().is_empty());
    let clients = store.query(GATEWAY, "clients", &f, true).unwrap();
    let items = clients["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], json!("client-a"));
    assert_eq!(items[0]["attempts"], json!(2));
    assert_close(&items[0]["retransmission_pct"], 10.0);

    let app_filter = filters(&[("application_id", "unattributed")]);
    assert!(matches!(
        store.query(GATEWAY, "overview", &app_filter, false),
        Err(Error::InvalidQuery)
    ));
    let filtered_pro = store.query(GATEWAY, "overview", &app_filter, true).unwrap();
    assert_eq!(filtered_pro["attempts"], json!(2));
}

#[test]
fn detail_key_admission_is_bounded_per_minute() {
    let (_dir, path) = temp_path("quality.sqlite3");
    let mut store = QualityStore::open(&path).unwrap();
    let observations = (0..65)
        .map(|index| {
            tcp_obs(
                BASE + SECOND,
                &format!("client-{index:02}"),
                "",
                "",
                "upload",
                true,
                0,
                1,
                attempt_metrics(1),
            )
        })
        .collect();
    let b1 = batch(GATEWAY, STREAM, 1, observations);
    store
        .ingest(&b1, b"h1", &[true; 65], BASE + SECOND)
        .unwrap();

    assert_eq!(bucket_count(&store, "client", "client-00", 60_000), 1);
    assert_eq!(bucket_count(&store, "client", "client-63", 60_000), 1);
    assert_eq!(bucket_count(&store, "client", "client-64", 60_000), 0);
    assert_eq!(bucket_count(&store, "client", "other", 60_000), 1);
    let distinct: i64 = store
        .connection()
        .query_row(
            "SELECT count(DISTINCT id) FROM quality_bucket
             WHERE gateway_id=? AND dimension='client' AND width_ms=60000",
            params![GATEWAY],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(distinct, 65);
}

#[test]
fn late_attribution_correction_is_idempotent_and_evidence_order_bounded() {
    let (_dir, path) = temp_path("quality.sqlite3");
    let mut store = QualityStore::open(&path).unwrap();
    let now = BASE + 10 * SECOND;
    let first = BASE + SECOND;
    let second = BASE + 4 * SECOND;
    let b1 = batch(
        GATEWAY,
        STREAM,
        1,
        vec![
            tcp_obs(
                first,
                "client-old",
                "flow-1",
                "grant-1",
                "upload",
                true,
                2,
                20,
                attempt_metrics(2),
            ),
            tcp_obs(
                second,
                "client-old",
                "flow-1",
                "grant-1",
                "upload",
                true,
                3,
                30,
                attempt_metrics(2),
            ),
        ],
    );
    store.ingest(&b1, b"h1", &[true, true], now).unwrap();
    assert_eq!(count_rows(&store, "quality_attribution_pending"), 2);
    let pending = stats_deep(&store, "client", "client-old", 60_000, BASE).unwrap();
    assert_eq!(pending["windows"], json!(2));
    assert_eq!(pending["attempts"], json!(4));
    assert_eq!(
        stats_deep(&store, "application", "unattributed", 60_000, BASE).unwrap()["attempts"],
        json!(4)
    );

    assert_eq!(
        store
            .correct_attribution(
                GATEWAY,
                STREAM,
                "flow-1",
                1,
                Some("client-new"),
                Some("app-new"),
                now,
                false,
            )
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .correct_attribution(
                GATEWAY,
                STREAM,
                "flow-1",
                0,
                Some("client-new"),
                Some("app-new"),
                now,
                true,
            )
            .unwrap(),
        0
    );
    assert!(matches!(
        store.correct_attribution(
            GATEWAY,
            STREAM,
            "flow-1",
            1,
            Some(&"x".repeat(193)),
            None,
            now,
            true,
        ),
        Err(Error::InvalidQuery)
    ));
    assert_eq!(
        stats_deep(&store, "client", "client-old", 60_000, BASE).unwrap()["attempts"],
        json!(4)
    );

    assert_eq!(
        store
            .correct_attribution(
                GATEWAY,
                STREAM,
                "flow-1",
                1,
                Some("client-new"),
                Some("app-new"),
                now,
                true,
            )
            .unwrap(),
        2
    );
    assert_eq!(bucket_count(&store, "client", "client-old", 60_000), 0);
    assert_eq!(
        bucket_count(&store, "application", "unattributed", 60_000),
        0
    );
    assert_eq!(
        stats_deep(&store, "client", "client-new", 60_000, BASE).unwrap()["attempts"],
        json!(4)
    );
    assert_eq!(
        stats_deep(&store, "application", "app-new", 60_000, BASE).unwrap()["attempts"],
        json!(4)
    );
    let rows: Vec<(Vec<u8>, String, String)> = {
        let mut stmt = store
            .connection()
            .prepare(
                "SELECT evidence_order,client_id,application_id FROM quality_attribution_pending
                 ORDER BY rowid",
            )
            .unwrap();
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    assert_eq!(rows.len(), 2);
    for (evidence_order, client, app) in rows {
        assert_eq!(evidence_order, 1u64.to_be_bytes());
        assert_eq!(client, "client-new");
        assert_eq!(app, "app-new");
    }

    assert_eq!(
        store
            .correct_attribution(
                GATEWAY,
                STREAM,
                "flow-1",
                1,
                Some("client-new"),
                Some("app-new"),
                now,
                true,
            )
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .correct_attribution(GATEWAY, STREAM, "flow-1", 2, None, None, now, true)
            .unwrap(),
        2
    );
    assert_eq!(
        stats_deep(&store, "client", "client-new", 60_000, BASE).unwrap()["attempts"],
        json!(4)
    );
    assert_eq!(
        stats_deep(&store, "application", "app-new", 60_000, BASE).unwrap()["attempts"],
        json!(4)
    );
    assert_eq!(
        store
            .correct_attribution(
                GATEWAY,
                STREAM,
                "flow-1",
                3,
                Some("client-final"),
                None,
                now,
                true,
            )
            .unwrap(),
        2
    );
    assert_eq!(bucket_count(&store, "client", "client-new", 60_000), 0);
    assert_eq!(
        stats_deep(&store, "client", "client-final", 60_000, BASE).unwrap()["attempts"],
        json!(4)
    );
    assert_eq!(
        stats_deep(&store, "application", "app-new", 60_000, BASE).unwrap()["attempts"],
        json!(4)
    );
    let total_clients: i64 = store
        .connection()
        .query_row(
            "SELECT sum(CAST(json_extract(stats,'$.attempts') AS INTEGER))
             FROM quality_bucket WHERE dimension='client' AND width_ms=60000",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(total_clients, 4);

    let expired = second + 6 * HOUR;
    assert_eq!(
        store
            .correct_attribution(
                GATEWAY,
                STREAM,
                "flow-1",
                4,
                Some("too-late"),
                Some("too-late"),
                expired,
                true,
            )
            .unwrap(),
        0
    );
    assert_eq!(
        stats_deep(&store, "client", "client-final", 60_000, BASE).unwrap()["attempts"],
        json!(4)
    );
    maintain_fully(&mut store, expired);
    assert_eq!(count_rows(&store, "quality_attribution_pending"), 0);
    let budget: (i64, i64) = store
        .connection()
        .query_row(
            "SELECT entries,bytes FROM quality_pending_budget WHERE singleton=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(budget, (0, 0));

    let attribution = |flow: &str, at_ms: u64| QualityObservation {
        observed_at_ms: at_ms,
        path: "wan".to_owned(),
        family: "ipv4".to_owned(),
        client_id: "client-a".to_owned(),
        quality_flow_id: flow.to_owned(),
        grant_id: "grant-1".to_owned(),
        detail: Some(Detail::Attribution(AttributionRevision {
            first_seen_ns: 123,
            flow_key: vec![1, 2, 3],
            generation: 7,
        })),
        ..Default::default()
    };
    let b2 = batch(
        GATEWAY,
        STREAM,
        2,
        vec![attribution("flow-attr", BASE + 5 * SECOND)],
    );
    store.ingest(&b2, b"h2", &[true], now).unwrap();
    assert_eq!(count_rows(&store, "quality_flow_links"), 1);
    let old_at = now;
    let b3 = batch(GATEWAY, STREAM, 3, vec![attribution("flow-old", old_at)]);
    store.ingest(&b3, b"h3", &[true], now + 6 * HOUR).unwrap();
    assert_eq!(count_rows(&store, "quality_flow_links"), 1);
    assert_eq!(bucket_count(&store, "target", "flow-attr", 10_000), 0);
}

#[test]
fn retention_timeliness_and_maintenance_expire_correctly() {
    let (_dir, path) = temp_path("quality.sqlite3");
    let mut store = QualityStore::open(&path).unwrap();
    let now = BASE + 10 * DAY;
    let recent = now - 10 * MINUTE;
    let old_two_days = now - 2 * DAY;
    let expired = now - 91 * DAY;
    let boundary = now - DAY - 10_000;
    let deep_recent = now - 5 * MINUTE;
    let attr_recent = now - 10 * MINUTE;

    let seqs = [
        batch(
            GATEWAY,
            STREAM,
            1,
            vec![active_obs(
                "target-1",
                "icmp",
                "wan",
                "ipv4",
                recent,
                attempt_metrics(2),
            )],
        ),
        batch(
            GATEWAY,
            STREAM,
            2,
            vec![active_obs(
                "target-old2d",
                "icmp",
                "wan",
                "ipv4",
                old_two_days,
                attempt_metrics(4),
            )],
        ),
        batch(
            GATEWAY,
            STREAM,
            3,
            vec![active_obs(
                "target-expired",
                "icmp",
                "wan",
                "ipv4",
                expired,
                attempt_metrics(8),
            )],
        ),
        batch(
            GATEWAY,
            STREAM,
            4,
            vec![active_obs(
                "target-boundary",
                "icmp",
                "wan",
                "ipv4",
                boundary,
                attempt_metrics(16),
            )],
        ),
        batch(
            GATEWAY,
            STREAM,
            5,
            vec![tcp_obs(
                deep_recent,
                "client-1",
                "flow-1",
                "grant-1",
                "upload",
                true,
                1,
                10,
                attempt_metrics(1),
            )],
        ),
        batch(
            GATEWAY,
            STREAM,
            6,
            vec![QualityObservation {
                observed_at_ms: attr_recent,
                path: "wan".to_owned(),
                family: "ipv4".to_owned(),
                client_id: "client-1".to_owned(),
                quality_flow_id: "flow-attr".to_owned(),
                grant_id: "grant-1".to_owned(),
                detail: Some(Detail::Attribution(AttributionRevision {
                    first_seen_ns: 1,
                    flow_key: vec![9],
                    generation: 1,
                })),
                ..Default::default()
            }],
        ),
    ];
    for (index, batch) in seqs.iter().enumerate() {
        store
            .ingest(batch, format!("h{}", index + 1).as_bytes(), &[true], now)
            .unwrap();
    }

    assert_eq!(
        bucket_widths(&store, "target", "target-1"),
        vec![10_000, 60_000, 900_000, 3_600_000]
    );
    assert_eq!(
        bucket_widths(&store, "target", "target-old2d"),
        vec![60_000, 900_000, 3_600_000]
    );
    assert_eq!(
        bucket_widths(&store, "target", "target-boundary"),
        vec![60_000, 900_000, 3_600_000]
    );
    assert!(bucket_widths(&store, "target", "target-expired").is_empty());
    assert_eq!(
        bucket_widths(&store, "client", "client-1"),
        vec![60_000, 900_000, 3_600_000]
    );
    assert_eq!(
        bucket_widths(&store, "application", "unattributed"),
        vec![60_000, 900_000, 3_600_000]
    );
    assert_eq!(count_rows(&store, "quality_bucket"), 20);
    assert_eq!(count_rows(&store, "quality_attribution_pending"), 1);
    assert_eq!(count_rows(&store, "quality_flow_links"), 1);
    assert_eq!(count_rows(&store, "quality_receipts"), 6);

    let f = filters(&[]);
    let overview = store.query(GATEWAY, "overview", &f, false).unwrap();
    assert_eq!(overview["attempts"], json!(2));
    let old_window = filters(&[
        ("target_id", "target-old2d"),
        ("from_ms", &old_two_days.to_string()),
        ("to_ms", &(old_two_days + MINUTE).to_string()),
    ]);
    let series = store.query(GATEWAY, "series", &old_window, false).unwrap();
    let points = series["points"].as_array().unwrap();
    assert_eq!(points.len(), 1);
    assert_eq!(points[0]["at_ms"], json!(old_two_days));
    assert_eq!(points[0]["attempts"], json!(4));

    maintain_fully(&mut store, now + 7 * HOUR);
    assert_eq!(count_rows(&store, "quality_attribution_pending"), 0);
    assert_eq!(count_rows(&store, "quality_flow_links"), 0);
    assert_eq!(count_rows(&store, "quality_receipts"), 6);
    assert_eq!(bucket_count(&store, "target", "target-1", 10_000), 1);
    assert_eq!(bucket_count(&store, "client", "client-1", 60_000), 1);
    assert_eq!(count_rows(&store, "quality_bucket"), 20);

    maintain_fully(&mut store, now + 8 * DAY);
    assert_eq!(count_rows(&store, "quality_receipts"), 0);
    assert_eq!(bucket_count(&store, "target", "target-old2d", 60_000), 0);
    assert_eq!(bucket_count(&store, "target", "target-old2d", 900_000), 1);
    assert_eq!(bucket_count(&store, "target", "target-old2d", 3_600_000), 1);
    assert_eq!(bucket_count(&store, "target", "target-1", 10_000), 0);
    assert_eq!(bucket_count(&store, "client", "client-1", 60_000), 0);
    assert_eq!(bucket_count(&store, "client", "client-1", 900_000), 0);
    assert_eq!(bucket_count(&store, "client", "client-1", 3_600_000), 1);
    assert_eq!(
        bucket_widths(&store, "gateway", "upload"),
        vec![900_000, 3_600_000]
    );
    assert_eq!(count_rows(&store, "quality_bucket"), 10);

    let replay = batch(
        GATEWAY,
        STREAM,
        2,
        vec![active_obs(
            "target-old2d",
            "icmp",
            "wan",
            "ipv4",
            old_two_days,
            attempt_metrics(999),
        )],
    );
    let ack = store
        .ingest(&replay, b"tampered", &[true], now + 8 * DAY)
        .unwrap();
    assert_eq!(ack.sequence, 2);
    assert_eq!(ack.license_filtered, 0);
    assert_eq!(
        stats_at(&store, "target", "target-old2d", 900_000, old_two_days).unwrap()["attempts"],
        json!(4)
    );

    maintain_fully(&mut store, now + 32 * DAY);
    assert_eq!(bucket_count(&store, "target", "target-old2d", 900_000), 0);
    assert_eq!(bucket_count(&store, "target", "target-old2d", 3_600_000), 1);
    assert_eq!(bucket_count(&store, "client", "client-1", 3_600_000), 0);
    assert_eq!(
        bucket_count(&store, "application", "unattributed", 3_600_000),
        0
    );
    assert_eq!(count_rows(&store, "quality_bucket"), 4);

    maintain_fully(&mut store, now + 91 * DAY);
    assert_eq!(count_rows(&store, "quality_bucket"), 0);
    assert_eq!(count_rows(&store, "quality_streams"), 1);
    let highwater: Vec<u8> = store
        .connection()
        .query_row("SELECT highwater FROM quality_streams", [], |r| r.get(0))
        .unwrap();
    assert_eq!(highwater, 6u64.to_be_bytes());
}

#[test]
fn backup_snapshot_is_independent_and_integrity_checked() {
    let (dir, path) = temp_path("quality.sqlite3");
    let mut store = QualityStore::open(&path).unwrap();
    let now = BASE + MINUTE;
    let b1 = batch(
        GATEWAY,
        STREAM,
        1,
        vec![active_obs(
            "target-1",
            "icmp",
            "wan",
            "ipv4",
            BASE + SECOND,
            attempt_metrics(4),
        )],
    );
    store.ingest(&b1, b"h1", &[true], now).unwrap();

    let backup_path = dir.path().join("quality-backup.sqlite3");
    store.backup(&backup_path).unwrap();
    assert!(backup_path.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&backup_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert!(store.backup(&backup_path).is_err());

    let mut backup_store = QualityStore::open(&backup_path).unwrap();
    let check: String = backup_store
        .connection()
        .query_row("PRAGMA quick_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(check, "ok");
    let f = filters(&[]);
    assert_eq!(
        backup_store.query(GATEWAY, "overview", &f, false).unwrap()["attempts"],
        json!(4)
    );
    assert_eq!(
        backup_store
            .ingest(&b1, b"h1", &[true], now)
            .unwrap()
            .sequence,
        1
    );
    assert!(matches!(
        backup_store
            .ingest(&b1, b"h-other", &[true], now)
            .unwrap_err(),
        IngestError::Conflict
    ));

    let b2 = batch(
        GATEWAY,
        STREAM,
        2,
        vec![active_obs(
            "target-1",
            "icmp",
            "wan",
            "ipv4",
            BASE + 10 * SECOND,
            attempt_metrics(5),
        )],
    );
    store.ingest(&b2, b"h2", &[true], now).unwrap();
    assert_eq!(
        backup_store.query(GATEWAY, "overview", &f, false).unwrap()["attempts"],
        json!(4)
    );
    assert_eq!(
        store.query(GATEWAY, "overview", &f, false).unwrap()["attempts"],
        json!(9)
    );
    drop(backup_store);
    drop(store);

    let reopened = QualityStore::open(&path).unwrap();
    let check: String = reopened
        .connection()
        .query_row("PRAGMA quick_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(check, "ok");
    assert_eq!(
        reopened.query(GATEWAY, "overview", &f, false).unwrap()["attempts"],
        json!(9)
    );
}

#[test]
fn storage_pressure_rejects_metrics_and_detail_at_thresholds() {
    let (_dir, path) = temp_path("quality.sqlite3");
    let mut store = QualityStore::open(&path).unwrap();
    let now = BASE + SECOND;
    let b1 = batch(
        GATEWAY,
        STREAM,
        1,
        vec![tcp_obs(
            BASE + SECOND,
            "client-seed",
            "flow-seed",
            "grant-1",
            "upload",
            true,
            1,
            10,
            attempt_metrics(1),
        )],
    );
    store.ingest(&b1, b"h1", &[true], now).unwrap();
    assert_eq!(count_rows(&store, "quality_attribution_pending"), 1);

    fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(233 * MIB)
        .unwrap();
    assert!(store.physical_bytes().unwrap() >= 232 * MIB);
    let b2 = batch(
        GATEWAY,
        STREAM,
        2,
        vec![tcp_obs(
            BASE + 2 * SECOND,
            "client-detail",
            "flow-detail",
            "grant-1",
            "upload",
            true,
            2,
            20,
            attempt_metrics(2),
        )],
    );
    store.ingest(&b2, b"h2", &[true], now).unwrap();
    assert_eq!(bucket_count(&store, "client", "client-detail", 60_000), 0);
    assert_eq!(
        bucket_count(&store, "application", "unattributed", 60_000),
        1,
        "only the seed contributed an application projection"
    );
    assert_eq!(count_rows(&store, "quality_attribution_pending"), 1);
    let gateway = stats_deep(&store, "gateway", "upload", 10_000, BASE);
    let gateway = gateway.expect("deep gateway bucket remains a basic projection");
    assert_eq!(gateway["attempts"], json!(3));

    assert_eq!(
        store
            .correct_attribution(
                GATEWAY,
                STREAM,
                "flow-seed",
                1,
                Some("client-new"),
                Some("app-new"),
                now,
                true,
            )
            .unwrap(),
        0
    );

    fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(248 * MIB)
        .unwrap();
    assert!(store.physical_bytes().unwrap() >= 248 * MIB);
    let b3 = batch(
        GATEWAY,
        STREAM,
        3,
        vec![active_obs(
            "target-rejected",
            "icmp",
            "wan",
            "ipv4",
            BASE + 3 * SECOND,
            attempt_metrics(9),
        )],
    );
    assert!(matches!(
        store.ingest(&b3, b"h3", &[true], now).unwrap_err(),
        IngestError::Pressure
    ));
    assert_eq!(bucket_count(&store, "target", "target-rejected", 10_000), 0);
    assert_eq!(count_rows(&store, "quality_receipts"), 2);
    let highwater: Vec<u8> = store
        .connection()
        .query_row("SELECT highwater FROM quality_streams", [], |r| r.get(0))
        .unwrap();
    assert_eq!(highwater, 2u64.to_be_bytes());
}

#[test]
fn maintenance_pressure_evicts_bounded_detail_and_preserves_summaries() {
    let (_dir, path) = temp_path("quality.sqlite3");
    let mut store = QualityStore::open(&path).unwrap();
    let b1 = batch(
        GATEWAY,
        STREAM,
        1,
        vec![tcp_obs(
            BASE,
            "client-p",
            "flow-p",
            "grant-1",
            "upload",
            true,
            1,
            10,
            attempt_metrics(1),
        )],
    );
    let bulk = (0..600u64)
        .map(|index| {
            active_obs(
                "target-bulk",
                "icmp",
                "wan",
                "ipv4",
                BASE - index * 10_000,
                attempt_metrics(1),
            )
        })
        .collect();
    let b2 = batch(GATEWAY, STREAM, 2, bulk);
    store.ingest(&b1, b"h1", &[true], BASE).unwrap();
    store.ingest(&b2, b"h2", &vec![true; 600], BASE).unwrap();
    let target60: i64 = store
        .connection()
        .query_row(
            "SELECT count(*) FROM quality_bucket
             WHERE gateway_id=? AND dimension='target' AND id='target-bulk' AND width_ms=60000",
            params![GATEWAY],
            |r| r.get(0),
        )
        .unwrap();
    assert!(target60 > 0);

    fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(193 * MIB)
        .unwrap();
    assert!(store.physical_bytes().unwrap() >= 192 * MIB);

    store.maintain(BASE + 7 * HOUR).unwrap();
    assert_eq!(count_rows(&store, "quality_attribution_pending"), 0);
    assert_eq!(bucket_count(&store, "client", "client-p", 60_000), 0);
    assert_eq!(
        bucket_count(&store, "application", "unattributed", 60_000),
        0
    );
    assert_eq!(bucket_count(&store, "client", "client-p", 900_000), 1);
    assert_eq!(bucket_count(&store, "client", "client-p", 3_600_000), 1);
    assert_eq!(bucket_count(&store, "gateway", "upload", 60_000), 1);
    assert_eq!(
        bucket_count(&store, "target", "target-bulk", 10_000),
        600,
        "target 10s buckets are not yet expired at seven hours"
    );
    let after_seven_hours: i64 = store
        .connection()
        .query_row(
            "SELECT count(*) FROM quality_bucket
             WHERE gateway_id=? AND dimension='target' AND id='target-bulk' AND width_ms=60000",
            params![GATEWAY],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(after_seven_hours, target60);

    let mut total_deleted;
    let mut first_call_deleted = 0;
    for call in 0..10 {
        let before = count_rows(&store, "quality_bucket")
            + count_rows(&store, "quality_attribution_pending")
            + count_rows(&store, "quality_flow_links")
            + count_rows(&store, "quality_receipts");
        store.maintain(BASE + 2 * DAY).unwrap();
        let after = count_rows(&store, "quality_bucket")
            + count_rows(&store, "quality_attribution_pending")
            + count_rows(&store, "quality_flow_links")
            + count_rows(&store, "quality_receipts");
        total_deleted = before - after;
        assert!(total_deleted >= 0);
        assert!(
            total_deleted <= 500,
            "maintenance evicted {total_deleted} rows in one pass"
        );
        if call == 0 {
            first_call_deleted = total_deleted;
        }
        if bucket_count(&store, "target", "target-bulk", 10_000) == 0 {
            break;
        }
    }
    assert!(first_call_deleted > 0);
    assert!(first_call_deleted <= 500);
    assert_eq!(bucket_count(&store, "target", "target-bulk", 10_000), 0);
    let after_two_days: i64 = store
        .connection()
        .query_row(
            "SELECT count(*) FROM quality_bucket
             WHERE gateway_id=? AND dimension='target' AND id='target-bulk' AND width_ms=60000",
            params![GATEWAY],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(after_two_days, target60);
    assert_eq!(bucket_count(&store, "gateway", "upload", 900_000), 1);
    assert_eq!(bucket_count(&store, "gateway", "upload", 3_600_000), 1);
    assert_eq!(bucket_count(&store, "client", "client-p", 3_600_000), 1);
}

#[test]
fn unsupported_schema_version_is_rejected() {
    let (_dir, path) = temp_path("quality.sqlite3");
    {
        let store = QualityStore::open(&path).unwrap();
        store
            .connection()
            .execute(
                "UPDATE quality_schema_migrations SET version=3 WHERE rowid=2",
                [],
            )
            .unwrap();
    }
    assert!(matches!(
        QualityStore::open(&path),
        Err(Error::InvalidQuery)
    ));
}

#[test]
fn incompatible_page_size_is_rejected_without_side_effects() {
    let (dir, path) = temp_path("quality-8k.sqlite3");
    create_quality_database(&path, 8192, 2);
    #[cfg(unix)]
    set_file_mode(&path, 0o640);
    let before = snapshot_database(&path);
    assert_eq!(before.journal_mode, "delete");
    assert_eq!(before.directory, vec!["quality-8k.sqlite3"]);
    #[cfg(unix)]
    assert_eq!(before.mode, 0o640);

    assert!(matches!(
        QualityStore::open(&path),
        Err(Error::InvalidQuery)
    ));
    assert_database_untouched(&path, &before);

    let destination = dir.path().join("quality-backup.sqlite3");
    assert!(matches!(
        QualityStore::backup_existing(&path, &destination),
        Err(Error::InvalidQuery)
    ));
    assert!(!destination.exists());
    assert_database_untouched(&path, &before);
}

#[test]
fn unsupported_schema_version_is_rejected_before_permission_changes() {
    let (dir, path) = temp_path("quality-v2.sqlite3");
    create_quality_database(&path, 4096, 3);
    #[cfg(unix)]
    set_file_mode(&path, 0o640);
    let before = snapshot_database(&path);
    assert_eq!(before.journal_mode, "delete");
    assert_eq!(before.directory, vec!["quality-v2.sqlite3"]);
    #[cfg(unix)]
    assert_eq!(before.mode, 0o640);

    assert!(matches!(
        QualityStore::open(&path),
        Err(Error::InvalidQuery)
    ));
    assert_database_untouched(&path, &before);

    let destination = dir.path().join("quality-v2-backup.sqlite3");
    assert!(matches!(
        QualityStore::backup_existing(&path, &destination),
        Err(Error::InvalidQuery)
    ));
    assert!(!destination.exists());
    assert_database_untouched(&path, &before);
}

#[test]
fn normal_4kib_quality_database_opens_and_backs_up() {
    let (dir, path) = temp_path("quality-4k.sqlite3");
    create_quality_database(&path, 4096, 2);
    #[cfg(unix)]
    set_file_mode(&path, 0o640);

    let store = QualityStore::open(&path).unwrap();
    assert_eq!(
        store
            .connection()
            .query_row::<u32, _, _>("PRAGMA page_size", [], |r| r.get(0))
            .unwrap(),
        4096
    );
    assert_eq!(
        store
            .connection()
            .query_row::<String, _, _>("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap(),
        "wal"
    );
    #[cfg(unix)]
    assert_eq!(file_mode(&path), 0o600);

    let destination = dir.path().join("quality-backup.sqlite3");
    QualityStore::backup_existing(&path, &destination).unwrap();
    assert!(destination.exists());
    #[cfg(unix)]
    assert_eq!(file_mode(&destination), 0o600);
    let backup = QualityStore::open(&destination).unwrap();
    assert_eq!(
        backup
            .connection()
            .query_row::<String, _, _>("PRAGMA quick_check", [], |r| r.get(0))
            .unwrap(),
        "ok"
    );
    assert_eq!(
        backup
            .connection()
            .query_row::<i64, _, _>("SELECT count(*) FROM quality_streams", [], |r| r.get(0))
            .unwrap(),
        1
    );
}

#[test]
fn reader_is_read_only_and_holds_independent_snapshots() {
    let (_dir, path) = temp_path("quality.sqlite3");
    let mut store = QualityStore::open(&path).unwrap();
    let now = BASE + MINUTE;
    let b1 = batch(
        GATEWAY,
        STREAM,
        1,
        vec![active_obs(
            "target-1",
            "icmp",
            "wan",
            "ipv4",
            BASE + SECOND,
            attempt_metrics(4),
        )],
    );
    store.ingest(&b1, b"h1", &[true], now).unwrap();

    let reader = store.reader().unwrap().expect("file-backed store reader");
    let query_only: i64 = reader
        .connection()
        .query_row("PRAGMA query_only", [], |r| r.get(0))
        .unwrap();
    assert_eq!(query_only, 1);
    let cache_size: i64 = reader
        .connection()
        .query_row("PRAGMA cache_size", [], |r| r.get(0))
        .unwrap();
    assert_eq!(cache_size, -512);

    let f = filters(&[]);
    assert_eq!(
        reader.query(GATEWAY, "overview", &f, false).unwrap()["attempts"],
        json!(4)
    );
    assert!(matches!(
        reader.connection().execute("DELETE FROM quality_bucket", []),
        Err(Error::SqliteFailure(e, _)) if e.code == rusqlite::ErrorCode::ReadOnly
    ));
    assert_eq!(bucket_count(&store, "target", "target-1", 10_000), 1);

    reader.connection().execute_batch("BEGIN").unwrap();
    assert_eq!(
        reader.query(GATEWAY, "overview", &f, false).unwrap()["attempts"],
        json!(4)
    );
    let b2 = batch(
        GATEWAY,
        STREAM,
        2,
        vec![active_obs(
            "target-1",
            "icmp",
            "wan",
            "ipv4",
            BASE + 10 * SECOND,
            attempt_metrics(5),
        )],
    );
    store.ingest(&b2, b"h2", &[true], now).unwrap();
    assert_eq!(
        store.query(GATEWAY, "overview", &f, false).unwrap()["attempts"],
        json!(9)
    );
    assert_eq!(
        reader.query(GATEWAY, "overview", &f, false).unwrap()["attempts"],
        json!(4),
        "a held read transaction keeps its snapshot while the writer commits"
    );
    reader.connection().execute_batch("COMMIT").unwrap();
    assert_eq!(
        reader.query(GATEWAY, "overview", &f, false).unwrap()["attempts"],
        json!(9)
    );

    let memory = QualityStore::open(std::path::Path::new(":memory:")).unwrap();
    assert!(memory.reader().unwrap().is_none());
}

#[test]
fn backup_existing_snapshots_live_store_and_refuses_overwrite() {
    let (dir, path) = temp_path("quality.sqlite3");
    let mut store = QualityStore::open(&path).unwrap();
    let now = BASE + MINUTE;
    let b1 = batch(
        GATEWAY,
        STREAM,
        1,
        vec![active_obs(
            "target-1",
            "icmp",
            "wan",
            "ipv4",
            BASE + SECOND,
            attempt_metrics(4),
        )],
    );
    store.ingest(&b1, b"h1", &[true], now).unwrap();

    let backup_path = dir.path().join("quality-backup.sqlite3");
    QualityStore::backup_existing(&path, &backup_path).unwrap();
    assert!(backup_path.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&backup_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    let before = fs::read(&backup_path).unwrap();
    assert!(QualityStore::backup_existing(&path, &backup_path).is_err());
    assert_eq!(
        fs::read(&backup_path).unwrap(),
        before,
        "an existing destination must not be overwritten"
    );
    let sentinel = dir.path().join("sentinel");
    fs::write(&sentinel, b"keep").unwrap();
    assert!(QualityStore::backup_existing(&path, &sentinel).is_err());
    assert_eq!(fs::read(&sentinel).unwrap(), b"keep");

    let b2 = batch(
        GATEWAY,
        STREAM,
        2,
        vec![active_obs(
            "target-1",
            "icmp",
            "wan",
            "ipv4",
            BASE + 10 * SECOND,
            attempt_metrics(5),
        )],
    );
    store.ingest(&b2, b"h2", &[true], now).unwrap();
    let backup = QualityStore::open(&backup_path).unwrap();
    let check: String = backup
        .connection()
        .query_row("PRAGMA quick_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(check, "ok");
    let f = filters(&[]);
    assert_eq!(
        backup.query(GATEWAY, "overview", &f, false).unwrap()["attempts"],
        json!(4)
    );
    assert_eq!(
        store.query(GATEWAY, "overview", &f, false).unwrap()["attempts"],
        json!(9)
    );
}

#[test]
fn backup_existing_rejects_invalid_sources() {
    let (dir, destination) = temp_path("destination.sqlite3");

    let missing = dir.path().join("missing.sqlite3");
    assert!(QualityStore::backup_existing(&missing, &destination).is_err());
    assert!(!destination.exists());

    let garbage = dir.path().join("garbage.sqlite3");
    fs::write(&garbage, b"not a sqlite database").unwrap();
    assert!(QualityStore::backup_existing(&garbage, &destination).is_err());
    assert!(!destination.exists());

    let unrelated = dir.path().join("unrelated.sqlite3");
    {
        let db = rusqlite::Connection::open(&unrelated).unwrap();
        db.execute_batch("CREATE TABLE other(value TEXT); INSERT INTO other VALUES('x');")
            .unwrap();
    }
    assert!(QualityStore::backup_existing(&unrelated, &destination).is_err());
    assert!(!destination.exists());

    let unsupported = dir.path().join("quality-v2.sqlite3");
    {
        let store = QualityStore::open(&unsupported).unwrap();
        store
            .connection()
            .execute(
                "UPDATE quality_schema_migrations SET version=3 WHERE rowid=2",
                [],
            )
            .unwrap();
    }
    assert!(matches!(
        QualityStore::backup_existing(&unsupported, &destination),
        Err(Error::InvalidQuery)
    ));
    assert!(!destination.exists());

    let good = dir.path().join("quality.sqlite3");
    let _store = QualityStore::open(&good).unwrap();
    let missing_parent = dir.path().join("missing-dir").join("backup.sqlite3");
    assert!(QualityStore::backup_existing(&good, &missing_parent).is_err());
    assert!(!missing_parent.exists());

    #[cfg(unix)]
    {
        let link = dir.path().join("quality-link.sqlite3");
        std::os::unix::fs::symlink(&good, &link).unwrap();
        let linked_destination = dir.path().join("linked-backup.sqlite3");
        assert!(QualityStore::backup_existing(&link, &linked_destination).is_err());
        assert!(!linked_destination.exists());
    }
}

#[test]
fn pending_attribution_and_flow_links_evict_oldest_when_full() {
    let (_dir, path) = temp_path("quality.sqlite3");
    let mut store = QualityStore::open(&path).unwrap();
    let now = BASE + 10 * MINUTE;

    // Fill quality_attribution_pending right up to the 8 MiB budget and
    // quality_flow_links right up to the 16,384 row cap with older entries.
    {
        let db = store.connection();
        db.execute_batch("BEGIN").unwrap();
        {
            let mut stmt = db
                .prepare(
                    "INSERT INTO quality_attribution_pending
                     (gateway_id,stream_id,quality_flow_id,sequence,ordinal,observed_at,evidence_order,client_id,application_id,contribution,size_bytes)
                     VALUES(?1,?2,?3,?4,?5,?6,?7,'old-client','unattributed','{}',?8)",
                )
                .unwrap();
            for i in 0..8_388u64 {
                stmt.execute(params![
                    GATEWAY,
                    STREAM,
                    format!("old-flow-{i:08x}"),
                    1u64.to_be_bytes(),
                    i as i64,
                    BASE + i,
                    0u64.to_be_bytes(),
                    1_000i64,
                ])
                .unwrap();
            }
            let mut link_stmt = db
                .prepare(
                    "INSERT INTO quality_flow_links
                     (gateway_id,stream_id,quality_flow_id,flow_key,first_seen_ns,generation,observed_at)
                     VALUES(?1,?2,?3,?4,?5,?6,?7)",
                )
                .unwrap();
            for i in 0..16_384u64 {
                link_stmt
                    .execute(params![
                        GATEWAY,
                        STREAM,
                        format!("old-link-{i:08x}"),
                        vec![1u8; 32],
                        1u64.to_be_bytes(),
                        1u64.to_be_bytes(),
                        BASE + i,
                    ])
                    .unwrap();
            }
        }
        db.execute_batch("COMMIT").unwrap();
    }

    let fresh_flow = "fresh-flow-000000000000000000001";
    let deep_obs = QualityObservation {
        observed_at_ms: now,
        client_id: "192.168.2.50".into(),
        family: "ipv4".into(),
        path: "br-lan".into(),
        quality_flow_id: fresh_flow.into(),
        grant_id: "grant-1".into(),
        metrics: Some(attempt_metrics(2)),
        detail: Some(Detail::Tcp(TcpQualityWindow {
            deep: true,
            direction: "upload".into(),
            segments: 10,
            retransmitted: 1,
            ..Default::default()
        })),
    };
    let link_obs = QualityObservation {
        observed_at_ms: now,
        quality_flow_id: fresh_flow.into(),
        grant_id: "grant-1".into(),
        detail: Some(Detail::Attribution(AttributionRevision {
            flow_key: vec![9u8; 32],
            first_seen_ns: 42,
            generation: 1,
        })),
        ..Default::default()
    };
    let batch = batch(GATEWAY, STREAM, 10, vec![deep_obs, link_obs]);
    store
        .ingest(&batch, &[7u8; 32], &[true, true], now)
        .unwrap();

    let (entries, bytes): (i64, i64) = store
        .connection()
        .query_row(
            "SELECT entries, bytes FROM quality_pending_budget WHERE singleton=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert!(entries <= 16_384);
    assert!(bytes <= 8_388_608);
    assert!(count_rows(&store, "quality_flow_links") <= 16_384);

    let fresh_pending: i64 = store
        .connection()
        .query_row(
            "SELECT count(*) FROM quality_attribution_pending WHERE quality_flow_id=?",
            params![fresh_flow],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        fresh_pending, 1,
        "fresh pending attribution row must be stored after evicting oldest entries"
    );
    let fresh_link: i64 = store
        .connection()
        .query_row(
            "SELECT count(*) FROM quality_flow_links WHERE quality_flow_id=?",
            params![fresh_flow],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        fresh_link, 1,
        "fresh flow link must be stored after evicting oldest links"
    );

    let corrected = store
        .correct_attribution(
            GATEWAY,
            STREAM,
            fresh_flow,
            1,
            Some("device-50"),
            Some("app-fresh"),
            now,
            true,
        )
        .unwrap();
    assert_eq!(corrected, 1);
}
