use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier};
use std::thread;

use netqmon_protocol::v1::quality_observation::Detail;
use netqmon_protocol::v1::{
    ActiveProbeWindow, QualityBatch, QualityHealth, QualityMetrics, QualityObservation,
    TcpQualityWindow,
};
use netqmon_storage::quality::{IngestError, QualityStore};
use rusqlite::params;
use tempfile::TempDir;

const MIB: u64 = 1024 * 1024;
const SECOND: u64 = 1_000;
const BASE: u64 = 1_699_999_200_000;
const GATEWAY: &str = "gw-recovery";
const STREAM: &str = "fedcba9876543210fedcba9876543210";

fn temp_path(name: &str) -> (TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = fs::canonicalize(dir.path()).expect("canonicalize tempdir");
    let path = root.join(name);
    (dir, path)
}

fn sidecar_path(path: &Path, suffix: &str) -> PathBuf {
    let mut os = OsString::from(path.as_os_str());
    os.push(suffix);
    PathBuf::from(os)
}

fn attempt_metrics(attempts: u64) -> QualityMetrics {
    QualityMetrics {
        attempts,
        successes: attempts,
        eligible: attempts,
        observed: attempts,
        latency_count: attempts,
        latency_sum_us: attempts * 1_500,
        latency_min_us: 1_500,
        latency_max_us: 1_500,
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

fn tcp_obs(at_ms: u64, client_id: &str, flow_id: &str, attempts: u64) -> QualityObservation {
    QualityObservation {
        observed_at_ms: at_ms,
        path: "wan".to_owned(),
        family: "ipv4".to_owned(),
        client_id: client_id.to_owned(),
        quality_flow_id: flow_id.to_owned(),
        grant_id: "grant-recovery".to_owned(),
        metrics: Some(attempt_metrics(attempts)),
        detail: Some(Detail::Tcp(TcpQualityWindow {
            direction: "upload".to_owned(),
            deep: true,
            retransmitted: 1,
            segments: 20,
            ..Default::default()
        })),
        ..Default::default()
    }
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

fn health_only_batch(sequence: u64) -> QualityBatch {
    QualityBatch {
        gateway_id: GATEWAY.to_owned(),
        stream_id: STREAM.to_owned(),
        sequence,
        quality_protocol_version: netqmon_protocol::quality::VERSION,
        observations: Vec::new(),
        health: Some(QualityHealth {
            dropped_windows: 2,
            reasons: vec!["pressure".to_owned()],
            sampling_level: Some(1),
        }),
        ..Default::default()
    }
}

fn overview_attempts(store: &QualityStore) -> u64 {
    let filters = HashMap::new();
    store
        .query(GATEWAY, "overview", &filters, false)
        .expect("overview query")["attempts"]
        .as_u64()
        .expect("attempts u64")
}

fn deep_client_attempts(store: &QualityStore, client_id: &str) -> u64 {
    let mut filters = HashMap::new();
    filters.insert("client_id".to_owned(), client_id.to_owned());
    let resp = store
        .query(GATEWAY, "clients", &filters, true)
        .expect("clients query");
    resp["items"]
        .as_array()
        .expect("items array")
        .iter()
        .filter_map(|item| item["attempts"].as_u64())
        .sum()
}

#[test]
fn backup_and_restore_preserves_receipts_highwater_buckets_and_continued_ingest() {
    let (_dir, source) = temp_path("quality.sqlite3");
    let root = source.parent().expect("parent").to_path_buf();
    let backup = root.join("quality.backup.sqlite3");
    let restored = root.join("quality.restored.sqlite3");

    let mut store = QualityStore::open(&source).expect("open source");
    let b1 = batch(1, vec![active_obs("target-a", BASE, 3)]);
    let b2 = batch(2, vec![tcp_obs(BASE + SECOND, "client-1", "flow-1", 4)]);
    store
        .ingest(&b1, b"digest-1", &[true], BASE + SECOND)
        .expect("ingest b1");
    store
        .ingest(&b2, b"digest-2", &[true], BASE + 2 * SECOND)
        .expect("ingest b2");

    // Take an online backup while the live store is open and active.
    QualityStore::backup_existing(&source, &backup).expect("backup_existing");
    // No-clobber: a second backup to the same path must fail.
    assert!(
        QualityStore::backup_existing(&source, &backup).is_err(),
        "backup must refuse overwriting an existing destination"
    );

    drop(store);

    // Restore by copying the verified backup into a fresh location and reopening.
    fs::copy(&backup, &restored).expect("copy backup to restored path");
    let mut restored_store = QualityStore::open(&restored).expect("open restored store");
    let quick_check: String = restored_store
        .connection()
        .query_row("PRAGMA quick_check", [], |row| row.get(0))
        .expect("quick_check");
    assert_eq!(quick_check, "ok");

    let highwater: Vec<u8> = restored_store
        .connection()
        .query_row("SELECT highwater FROM quality_streams", [], |row| {
            row.get(0)
        })
        .expect("read highwater");
    assert_eq!(highwater, 2u64.to_be_bytes());
    assert_eq!(overview_attempts(&restored_store), 3);
    assert_eq!(deep_client_attempts(&restored_store, "client-1"), 4);

    // Idempotent replay of seq 1 with identical digest must not double-count.
    let replay_ack = restored_store
        .ingest(&b1, b"digest-1", &[true], BASE + 3 * SECOND)
        .expect("idempotent replay");
    assert_eq!(replay_ack.sequence, 1);
    assert_eq!(overview_attempts(&restored_store), 3);
    assert_eq!(deep_client_attempts(&restored_store, "client-1"), 4);

    // Conflicting digest for seq 1 must be rejected.
    assert!(matches!(
        restored_store
            .ingest(&b1, b"digest-1-conflict", &[true], BASE + 3 * SECOND)
            .unwrap_err(),
        IngestError::Conflict
    ));

    // Continued ingest on the restored store advances highwater and totals cleanly.
    let b3 = batch(3, vec![active_obs("target-a", BASE + 10 * SECOND, 5)]);
    let ack3 = restored_store
        .ingest(&b3, b"digest-3", &[true], BASE + 10 * SECOND)
        .expect("ingest b3 after restore");
    assert_eq!(ack3.sequence, 3);
    assert_eq!(overview_attempts(&restored_store), 8);
    assert_eq!(deep_client_attempts(&restored_store, "client-1"), 4);
}

#[test]
fn corrupted_and_truncated_database_files_fail_closed_without_panic() {
    let (_dir, corrupt_path) = temp_path("corrupt.sqlite3");
    let root = corrupt_path.parent().expect("parent").to_path_buf();
    let mut garbage = vec![0xDEu8; 8192];
    garbage[..24].copy_from_slice(b"NOT A VALID SQLITE FILE!");
    fs::write(&corrupt_path, &garbage).expect("write corrupt file");

    assert!(
        QualityStore::open(&corrupt_path).is_err(),
        "corrupted header must fail closed"
    );
    let backup_dest = root.join("corrupt.backup.sqlite3");
    assert!(
        QualityStore::backup_existing(&corrupt_path, &backup_dest).is_err(),
        "backup of corrupted file must fail"
    );
    assert!(
        !backup_dest.exists(),
        "failed backup must not leave a destination file behind"
    );

    // Create a valid database, commit data, checkpoint, close, then truncate tail.
    let truncated_path = root.join("truncated.sqlite3");
    {
        let mut store = QualityStore::open(&truncated_path).expect("open valid store");
        let b1 = batch(1, vec![active_obs("target-a", BASE, 2)]);
        store
            .ingest(&b1, b"digest-trunc", &[true], BASE + SECOND)
            .expect("ingest");
        store
            .connection()
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .expect("checkpoint");
    }
    let file = OpenOptions::new()
        .write(true)
        .open(&truncated_path)
        .expect("open for truncate");
    file.set_len(512).expect("truncate to 512 bytes");
    drop(file);

    assert!(
        QualityStore::open(&truncated_path).is_err(),
        "truncated database must fail closed"
    );
}

#[test]
fn stale_and_corrupted_wal_shm_sidecars_are_handled_safely() {
    let (_dir, path) = temp_path("sidecar.sqlite3");
    {
        let mut store = QualityStore::open(&path).expect("open store");
        let b1 = batch(1, vec![active_obs("target-a", BASE, 4)]);
        store
            .ingest(&b1, b"digest-sidecar-1", &[true], BASE + SECOND)
            .expect("ingest b1");
        store
            .connection()
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .expect("checkpoint truncate");
    }

    // Case 1: Orphaned zeroed -shm sidecar alongside a clean main DB.
    let shm_path = sidecar_path(&path, "-shm");
    fs::write(&shm_path, vec![0u8; 32 * 1024]).expect("plant stale shm");
    {
        let mut store = QualityStore::open(&path).expect("reopen with stale shm");
        let qc: String = store
            .connection()
            .query_row("PRAGMA quick_check", [], |row| row.get(0))
            .expect("quick_check");
        assert_eq!(qc, "ok");
        assert_eq!(overview_attempts(&store), 4);
        let b2 = batch(2, vec![active_obs("target-a", BASE + SECOND, 3)]);
        store
            .ingest(&b2, b"digest-sidecar-2", &[true], BASE + 2 * SECOND)
            .expect("ingest after stale shm recovery");
        assert_eq!(overview_attempts(&store), 7);
        store
            .connection()
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .expect("checkpoint");
    }

    // Case 2: Stale/garbage -wal sidecar (mismatched header/salt).
    // SQLite must either ignore the invalid WAL frames cleanly (preserving all committed
    // data with quick_check == ok) or fail closed without panicking or corrupting data.
    let wal_path = sidecar_path(&path, "-wal");
    let mut wal_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&wal_path)
        .expect("create garbage wal");
    wal_file
        .write_all(&vec![0xAAu8; 8192])
        .expect("write garbage wal");
    drop(wal_file);

    match QualityStore::open(&path) {
        Ok(store) => {
            let qc: String = store
                .connection()
                .query_row("PRAGMA quick_check", [], |row| row.get(0))
                .expect("quick_check");
            assert_eq!(qc, "ok");
            assert_eq!(
                overview_attempts(&store),
                7,
                "committed data must survive invalid WAL sidecar"
            );
        }
        Err(_) => {
            // Failing closed without panicking is also acceptable; verify main DB is intact
            // once the bogus sidecar is removed.
            let _ = fs::remove_file(&wal_path);
            let store = QualityStore::open(&path).expect("reopen after removing bogus wal");
            assert_eq!(overview_attempts(&store), 7);
        }
    }
}

#[test]
fn concurrent_readers_and_writer_respect_busy_timeout_and_isolation() {
    let (_dir, path) = temp_path("concurrent.sqlite3");
    let mut writer = QualityStore::open(&path).expect("open writer");
    writer
        .ingest(
            &batch(1, vec![active_obs("target-c", BASE, 1)]),
            b"conc-1",
            &[true],
            BASE + SECOND,
        )
        .expect("seed");

    let reader_count = 6;
    let barrier = Arc::new(Barrier::new(reader_count + 1));
    let mut handles = Vec::with_capacity(reader_count);

    for _ in 0..reader_count {
        let reader = writer.reader().expect("open reader").expect("file reader");
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            let filters = HashMap::new();
            let mut last = 0u64;
            for _ in 0..40 {
                let overview = reader
                    .query(GATEWAY, "overview", &filters, false)
                    .expect("concurrent reader query must not fail with SQLITE_BUSY");
                let attempts = overview["attempts"].as_u64().expect("attempts");
                assert!(
                    attempts >= last,
                    "reader observed non-monotonic attempts: {attempts} < {last}"
                );
                last = attempts;
                let _ = reader
                    .query(GATEWAY, "series", &filters, false)
                    .expect("concurrent series query");
            }
            last
        }));
    }

    barrier.wait();
    for seq in 2..=40u64 {
        let obs = vec![active_obs("target-c", BASE + seq * SECOND, 2)];
        writer
            .ingest(
                &batch(seq, obs),
                format!("conc-{seq}").as_bytes(),
                &[true],
                BASE + seq * SECOND,
            )
            .expect("concurrent writer ingest");
        if seq % 10 == 0 {
            writer
                .maintain(BASE + seq * SECOND)
                .expect("concurrent maintain");
        }
    }

    for handle in handles {
        handle.join().expect("reader thread joined cleanly");
    }
    assert_eq!(overview_attempts(&writer), 1 + 39 * 2);
}

#[test]
fn pressure_thresholds_control_reserve_and_recovery_hysteresis() {
    let (_dir, path) = temp_path("hysteresis.sqlite3");
    let mut store = QualityStore::open(&path).expect("open store");
    let now = BASE + SECOND;

    // Below 192 MiB: both metrics and detail writes are enabled.
    store
        .ingest(
            &batch(1, vec![tcp_obs(now, "client-1", "flow-1", 2)]),
            b"hyst-1",
            &[true],
            now,
        )
        .expect("normal ingest");
    assert!(store.metric_write_available().unwrap());
    assert!(store.control_write_available().unwrap());

    // Simulate physical pressure at 248 MiB via an auxiliary -wal growth is tested in
    // quality_wal.rs; here we exercise the exact boundary transitions via file length:
    // 248 MiB -> metrics rejected, health-only control reserve allowed (< 252 MiB).
    OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(248 * MIB)
        .unwrap();
    assert!(!store.metric_write_available().unwrap());
    assert!(store.control_write_available().unwrap());
    assert!(matches!(
        store
            .ingest(
                &batch(2, vec![active_obs("target-blocked", now, 1)]),
                b"hyst-2",
                &[true],
                now
            )
            .unwrap_err(),
        IngestError::Pressure
    ));
    let health_ack = store
        .ingest(&health_only_batch(2), b"hyst-health-2", &[], now)
        .expect("health-only batch must succeed within 248..252 MiB control reserve");
    assert_eq!(health_ack.sequence, 2);

    // At 252 MiB -> even control reserve is exhausted.
    OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(252 * MIB)
        .unwrap();
    assert!(!store.control_write_available().unwrap());
    assert!(matches!(
        store
            .ingest(&health_only_batch(3), b"hyst-health-3", &[], now)
            .unwrap_err(),
        IngestError::Pressure
    ));

    // Recover physical size below 192 MiB (using a fresh valid file size via backup+reopen
    // to verify clean recovery back to full metric + detail admission).
    let (recover_dir, recovered_path) = temp_path("recovered.sqlite3");
    store
        .backup(&recovered_path)
        .expect("backup succeeds even after pressure");
    drop(store);
    let mut recovered = QualityStore::open(&recovered_path).expect("open recovered");
    assert!(recovered.metric_write_available().unwrap());
    assert!(recovered.control_write_available().unwrap());
    let ack3 = recovered
        .ingest(
            &batch(3, vec![tcp_obs(now + 60_000, "client-2", "flow-2", 5)]),
            b"hyst-3",
            &[true],
            now + 60_000,
        )
        .expect("metrics and detail resume after recovery");
    assert_eq!(ack3.sequence, 3);
    let detail_count: i64 = recovered
        .connection()
        .query_row(
            "SELECT count(*) FROM quality_bucket WHERE dimension='client' AND id='client-2'",
            params![],
            |row| row.get(0),
        )
        .expect("detail bucket count");
    assert!(
        detail_count > 0,
        "detail projections must resume after recovery"
    );
    assert_eq!(
        recovered
            .connection()
            .query_row("PRAGMA quick_check", [], |r| r.get::<_, String>(0))
            .unwrap(),
        "ok"
    );
    drop(recover_dir);
}
