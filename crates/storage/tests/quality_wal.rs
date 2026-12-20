#![allow(clippy::too_many_lines)]

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use netqmon_protocol::v1::quality_observation::Detail;
use netqmon_protocol::v1::{
    ActiveProbeWindow, QualityBatch, QualityHealth, QualityMetrics, QualityObservation,
};
use netqmon_storage::quality::{IngestError, QualityStore};
use rusqlite::params;
use serde_json::json;
use tempfile::TempDir;

const MIB: u64 = 1024 * 1024;
const SECOND: u64 = 1_000;
const MINUTE: u64 = 60_000;
const DAY: u64 = 86_400_000;
// Aligned to ten seconds, a minute, fifteen minutes and an hour.
const BASE: u64 = 1_699_999_200_000;
const NOW: u64 = BASE + MINUTE;
const FUTURE: u64 = BASE + 2 * DAY;
const SOFT: u64 = 192 * MIB;
const DETAIL_LIMIT: u64 = 232 * MIB;
const GUARD: u64 = 248 * MIB;
const CONTROL_LIMIT: u64 = 252 * MIB;
const PHYSICAL_CAP: u64 = 256 * MIB;
const GATEWAY: &str = "gw-wal";
const STREAM: &str = "0123456789abcdef0123456789abcdef";
const TARGET_COUNT: usize = 128;
const MAX_BATCHES: u64 = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileSizes {
    main: u64,
    wal: u64,
    shm: u64,
}

impl FileSizes {
    fn total(self) -> u64 {
        self.main.saturating_add(self.wal).saturating_add(self.shm)
    }
}

fn temp_path(name: &str) -> (TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join(name);
    (dir, path)
}

fn path_with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut value = OsString::from(path.as_os_str());
    value.push(suffix);
    PathBuf::from(value)
}

fn file_len(path: &Path, label: &str) -> u64 {
    match fs::metadata(path) {
        Ok(meta) => meta.len(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
        Err(error) => panic!("stat {label} at {}: {error}", path.display()),
    }
}

fn file_sizes(path: &Path) -> FileSizes {
    FileSizes {
        main: file_len(path, "main DB"),
        wal: file_len(&path_with_suffix(path, "-wal"), "WAL"),
        shm: file_len(&path_with_suffix(path, "-shm"), "SHM"),
    }
}

fn assert_within_cap(store: &QualityStore, path: &Path, label: &str) -> FileSizes {
    let sizes = file_sizes(path);
    assert!(
        sizes.total() <= PHYSICAL_CAP,
        "{label}: main+WAL+SHM {sizes:?} = {} bytes exceeds 256 MiB cap ({PHYSICAL_CAP})",
        sizes.total()
    );
    let reported = store.physical_bytes().expect("physical_bytes");
    assert_eq!(
        reported,
        sizes.total(),
        "{label}: physical_bytes {reported} != file sizes {sizes:?}"
    );
    sizes
}

fn batch(sequence: u64, observations: Vec<QualityObservation>) -> QualityBatch {
    QualityBatch {
        gateway_id: GATEWAY.to_owned(),
        stream_id: STREAM.to_owned(),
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

fn active_obs(target_id: &str, at_ms: u64, attempts: u64) -> QualityObservation {
    QualityObservation {
        observed_at_ms: at_ms,
        path: "wan".to_owned(),
        family: "ipv4".to_owned(),
        metrics: Some(attempt_metrics(attempts)),
        detail: Some(Detail::Active(ActiveProbeWindow {
            target_id: target_id.to_owned(),
            method: "icmp".to_owned(),
            outcome: "success".to_owned(),
            ..Default::default()
        })),
        ..Default::default()
    }
}

fn count_rows(store: &QualityStore, table: &str) -> i64 {
    store
        .connection()
        .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
            row.get(0)
        })
        .unwrap_or_else(|error| panic!("count {table}: {error}"))
}

fn deleteable_counts(store: &QualityStore) -> [i64; 4] {
    [
        count_rows(store, "quality_bucket"),
        count_rows(store, "quality_receipts"),
        count_rows(store, "quality_attribution_pending"),
        count_rows(store, "quality_flow_links"),
    ]
}

fn highwater(store: &QualityStore) -> Vec<u8> {
    store
        .connection()
        .query_row("SELECT highwater FROM quality_streams", [], |row| {
            row.get(0)
        })
        .expect("read stream highwater")
}

#[test]
#[ignore = "fills a real WAL to the 248 MiB pressure guard with a pinned SQLite reader"]
fn pinned_reader_pressure_health_replay_maintenance_and_recovery() {
    let (dir, path) = temp_path("quality.sqlite3");
    let mut store = QualityStore::open(&path).expect("open quality store");
    let sizes = assert_within_cap(&store, &path, "after open");
    assert!(
        sizes.total() < SOFT,
        "fresh store should start below the soft watermark: {sizes:?}"
    );

    let targets: Vec<String> = (0..TARGET_COUNT)
        .map(|index| format!("target-{index}"))
        .collect();
    let seed = batch(1, vec![active_obs(&targets[0], BASE, 1)]);
    store
        .ingest(&seed, b"wal-seed-digest", &[true], NOW)
        .expect("seed batch");
    let seed_sizes = assert_within_cap(&store, &path, "after seed");
    assert!(seed_sizes.total() < SOFT);

    let reader = store
        .reader()
        .expect("open reader")
        .expect("file-backed store has a reader");
    reader
        .connection()
        .execute_batch("BEGIN")
        .expect("begin read transaction");
    let filters = HashMap::new();
    let initial_snapshot = reader
        .query(GATEWAY, "overview", &filters, false)
        .expect("initial reader snapshot query");
    assert_eq!(
        initial_snapshot["attempts"],
        json!(1),
        "reader snapshot must include the seed observation"
    );

    let observations: Vec<QualityObservation> = targets
        .iter()
        .map(|target| active_obs(target, BASE, 1))
        .collect();
    let allowed = vec![true; observations.len()];
    let mut sequence = 2u64;
    let mut committed = 1u64;
    let mut batches = 0u64;
    let pressure_sizes = loop {
        assert!(
            sequence <= MAX_BATCHES,
            "pressure was not reached after {batches} batches; files={:?} physical={}",
            file_sizes(&path),
            store.physical_bytes().unwrap()
        );
        let current = batch(sequence, observations.clone());
        let digest = format!("wal-digest-{sequence}");
        match store.ingest(&current, digest.as_bytes(), &allowed, NOW) {
            Ok(ack) => {
                assert_eq!(ack.gateway_id, GATEWAY);
                assert_eq!(ack.stream_id, STREAM);
                assert_eq!(ack.sequence, sequence);
                assert_eq!(
                    ack.quality_protocol_version,
                    netqmon_protocol::quality::VERSION
                );
                assert_eq!(ack.license_filtered, 0);
                let sizes =
                    assert_within_cap(&store, &path, &format!("after committed batch {sequence}"));
                if batches % 50 == 0 {
                    eprintln!(
                        "committed batch {sequence}: main={} wal={} shm={} total={} MiB",
                        sizes.main,
                        sizes.wal,
                        sizes.shm,
                        sizes.total() / MIB
                    );
                }
                committed = sequence;
                batches += 1;
                sequence += 1;
            }
            Err(IngestError::Pressure) => {
                let sizes = assert_within_cap(
                    &store,
                    &path,
                    &format!("after pressure rejection at batch {sequence}"),
                );
                eprintln!(
                    "pressure at batch {sequence}: main={} wal={} shm={} total={} bytes ({} MiB)",
                    sizes.main,
                    sizes.wal,
                    sizes.shm,
                    sizes.total(),
                    sizes.total() / MIB
                );
                break sizes;
            }
            Err(other) => panic!(
                "batch {sequence} failed unexpectedly with {other:?}; files={:?}",
                file_sizes(&path)
            ),
        }
    };
    assert!(
        pressure_sizes.total() >= GUARD.saturating_sub(4 * MIB),
        "pressure should be reached near the 248 MiB guard (including projected main pages), files={pressure_sizes:?}"
    );
    assert!(
        pressure_sizes.total() <= PHYSICAL_CAP,
        "pressure state exceeds 256 MiB: {pressure_sizes:?}"
    );
    assert!(
        batches > 0,
        "at least one synthetic batch must commit before pressure"
    );

    let receipts = count_rows(&store, "quality_receipts");
    assert_eq!(
        receipts,
        i64::try_from(committed).expect("committed sequence fits i64"),
        "rejected pressure batch must not leave a receipt"
    );
    assert_eq!(
        highwater(&store),
        committed.to_be_bytes(),
        "rejected pressure batch must not advance stream highwater"
    );
    let target_attempts: i64 = store
        .connection()
        .query_row(
            "SELECT json_extract(stats,'$.attempts') FROM quality_bucket
             WHERE gateway_id=? AND dimension='target' AND deep=0 AND width_ms=10000
             AND at_ms=? AND id=? AND method='icmp' AND family='ipv4'
             AND path='wan'",
            params![GATEWAY, BASE, targets[0]],
            |row| row.get(0),
        )
        .expect("read target attempts");
    assert_eq!(
        target_attempts,
        i64::try_from(committed).expect("committed sequence fits i64"),
        "rejected pressure batch must not update buckets"
    );
    assert!(
        !store.metric_write_available().expect("metric availability"),
        "metric and detail writes must be unavailable at pressure"
    );
    assert!(
        store
            .control_write_available()
            .expect("control availability"),
        "control reserve must remain available at pressure"
    );

    let pinned_snapshot = reader
        .query(GATEWAY, "overview", &filters, false)
        .expect("pinned reader snapshot query");
    assert_eq!(
        pinned_snapshot["attempts"],
        json!(1),
        "pinned reader must keep its pre-pressure snapshot"
    );

    let health_sequence = committed + 1;
    let health_batch = QualityBatch {
        gateway_id: GATEWAY.to_owned(),
        stream_id: STREAM.to_owned(),
        sequence: health_sequence,
        quality_protocol_version: netqmon_protocol::quality::VERSION,
        observations: Vec::new(),
        health: Some(QualityHealth {
            dropped_windows: 7,
            reasons: vec!["pressure".to_owned()],
            sampling_level: Some(2),
        }),
        ..Default::default()
    };
    let health_digest = b"wal-health-digest";
    let before_health = file_sizes(&path);
    assert!(before_health.total() < CONTROL_LIMIT);
    let health_ack = store
        .ingest(&health_batch, health_digest, &[], NOW)
        .unwrap_or_else(|error| {
            panic!(
                "health-only batch at {health_sequence} failed: {error:?}; files={:?}",
                file_sizes(&path)
            )
        });
    assert_eq!(health_ack.gateway_id, GATEWAY);
    assert_eq!(health_ack.stream_id, STREAM);
    assert_eq!(health_ack.sequence, health_sequence);
    assert_eq!(
        health_ack.quality_protocol_version,
        netqmon_protocol::quality::VERSION
    );
    assert_eq!(health_ack.license_filtered, 0);
    assert_within_cap(&store, &path, "after health-only commit");
    let health_receipt: (Vec<u8>, i64) = store
        .connection()
        .query_row(
            "SELECT digest,license_filtered FROM quality_receipts
             WHERE gateway_id=? AND stream_id=? AND sequence=?",
            params![GATEWAY, STREAM, health_sequence.to_be_bytes()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("health receipt");
    assert_eq!(health_receipt, (health_digest.to_vec(), 0));
    assert_eq!(highwater(&store), health_sequence.to_be_bytes());
    assert_eq!(
        count_rows(&store, "quality_receipts"),
        i64::try_from(health_sequence).expect("health sequence fits i64")
    );
    assert!(
        !store.metric_write_available().expect("metric availability"),
        "health-only commit must not reopen metric writes"
    );
    assert!(
        store
            .control_write_available()
            .expect("control availability"),
        "control reserve must remain available after health commit"
    );

    let before_replay = file_sizes(&path);
    let replay_ack = store
        .ingest(&health_batch, health_digest, &[], NOW + SECOND)
        .expect("replay health-only batch");
    assert_eq!(replay_ack.gateway_id, health_ack.gateway_id);
    assert_eq!(replay_ack.stream_id, health_ack.stream_id);
    assert_eq!(replay_ack.sequence, health_ack.sequence);
    assert_eq!(
        replay_ack.quality_protocol_version,
        health_ack.quality_protocol_version
    );
    assert_eq!(replay_ack.license_filtered, health_ack.license_filtered);
    let after_replay = assert_within_cap(&store, &path, "after health-only replay");
    assert_eq!(
        after_replay, before_replay,
        "health replay must not write new WAL frames"
    );
    assert_eq!(
        count_rows(&store, "quality_receipts"),
        i64::try_from(health_sequence).expect("health sequence fits i64"),
        "health replay must not duplicate receipts"
    );

    let counts_before_skip = deleteable_counts(&store);
    let sizes_before_skip = file_sizes(&path);
    assert!(
        sizes_before_skip.total() >= DETAIL_LIMIT,
        "maintenance skip path requires at least {DETAIL_LIMIT} bytes, got {sizes_before_skip:?}"
    );
    store
        .maintain(FUTURE)
        .expect("maintenance with a pinned reader");
    let counts_after_skip = deleteable_counts(&store);
    let sizes_after_skip = assert_within_cap(&store, &path, "after skipped maintenance");
    assert_eq!(
        counts_after_skip, counts_before_skip,
        "pinned-reader maintenance must skip deletions instead of rewriting pages"
    );
    assert_eq!(
        sizes_after_skip, sizes_before_skip,
        "pinned-reader maintenance must not change main/WAL/SHM sizes"
    );

    reader
        .connection()
        .execute_batch("COMMIT")
        .expect("release read transaction");
    drop(reader);

    store
        .maintain(FUTURE)
        .expect("maintenance after releasing reader");
    let counts_after_release = deleteable_counts(&store);
    assert!(
        counts_after_release[0] + counts_after_release[1]
            < counts_before_skip[0] + counts_before_skip[1],
        "maintenance after release should delete expired buckets or receipts: before={counts_before_skip:?} after={counts_after_release:?}"
    );
    let recovered = assert_within_cap(&store, &path, "after recovery maintenance");
    eprintln!(
        "recovered: main={} wal={} shm={} total={} bytes ({} MiB)",
        recovered.main,
        recovered.wal,
        recovered.shm,
        recovered.total(),
        recovered.total() / MIB
    );
    assert!(
        recovered.total() < SOFT,
        "maintenance after release should restore space below the {SOFT}-byte soft watermark: {recovered:?}"
    );
    assert!(
        store.wal_bytes().expect("wal_bytes") <= 2 * MIB,
        "recovery maintenance should truncate the pinned WAL, got {} bytes",
        store.wal_bytes().unwrap()
    );
    assert!(
        store.metric_write_available().expect("metric availability"),
        "metric writes should recover after releasing the reader and maintaining"
    );
    assert!(
        store
            .control_write_available()
            .expect("control availability"),
        "control writes should remain available after recovery"
    );

    let recovery_sequence = health_sequence + 1;
    let recovery_batch = batch(
        recovery_sequence,
        vec![active_obs("target-recovery", FUTURE, 5)],
    );
    let recovery_ack = store
        .ingest(&recovery_batch, b"wal-recovery-digest", &[true], FUTURE)
        .expect("normal metric ingest after recovery");
    assert_eq!(recovery_ack.sequence, recovery_sequence);
    assert_eq!(recovery_ack.license_filtered, 0);
    assert_within_cap(&store, &path, "after recovery ingest");
    let recovery_rows: Vec<i64> = {
        let mut statement = store
            .connection()
            .prepare(
                "SELECT width_ms FROM quality_bucket
                 WHERE gateway_id=? AND dimension='target' AND deep=0 AND id='target-recovery'
                 ORDER BY width_ms",
            )
            .expect("prepare recovery bucket query");
        let rows = statement
            .query_map(params![GATEWAY], |row| row.get(0))
            .expect("query recovery buckets");
        rows.collect::<Result<Vec<_>, _>>()
            .expect("collect recovery buckets")
    };
    assert_eq!(
        recovery_rows,
        vec![10_000_i64, 60_000, 900_000, 3_600_000],
        "recovered ingest should project all retention levels"
    );
    let recovery_attempts: i64 = store
        .connection()
        .query_row(
            "SELECT json_extract(stats,'$.attempts') FROM quality_bucket
             WHERE gateway_id=? AND dimension='target' AND deep=0 AND width_ms=10000
             AND at_ms=? AND id='target-recovery'",
            params![GATEWAY, FUTURE],
            |row| row.get(0),
        )
        .expect("recovered target attempts");
    assert_eq!(recovery_attempts, 5);
    assert_eq!(highwater(&store), recovery_sequence.to_be_bytes());
    assert!(store.metric_write_available().expect("metric availability"));
    assert!(
        store
            .control_write_available()
            .expect("control availability")
    );
    drop(store);

    let reopened = QualityStore::open(&path).expect("reopen recovered store");
    let quick_check: String = reopened
        .connection()
        .query_row("PRAGMA quick_check", [], |row| row.get(0))
        .expect("quick_check");
    assert_eq!(quick_check, "ok");
    assert_within_cap(&reopened, &path, "after reopen");
    drop(reopened);
    drop(dir);
}
