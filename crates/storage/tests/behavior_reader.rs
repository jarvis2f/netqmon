use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arrow_array::{RecordBatch, StringArray};
use netqmon_protocol::v1::{Direction, FlowDelta, FlowLifecycle, FlowScope, TelemetryBatch};
use netqmon_storage::behavior::reader::{
    ColdEnablement, FrozenBehaviorReader, FrozenSnapshotInventory, SnapshotInconsistent, WindowRead,
};
use netqmon_storage::behavior::{
    BehaviorBudget, BehaviorCompleteness, BehaviorReasonCode as Reason, BehaviorScope,
    BehaviorWindow,
};
use netqmon_storage::engine::{DeviceId, GatewayId, TimeWindow, TrafficEngine, TrafficRetention};
use netqmon_storage::{FlowAttribution, PersistDisposition};
use parquet::arrow::{ArrowWriter, arrow_reader::ParquetRecordBatchReaderBuilder};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

const M: i64 = 60_000;
const T: i64 = 864_000_000;
const POLICY: TrafficRetention = TrafficRetention {
    minute_days: 1,
    hour_days: 2,
    day_days: 3,
};

fn flow(at: i64, port: u32, dir: Direction, bytes: u64) -> FlowDelta {
    FlowDelta {
        ip_version: 4,
        protocol: 6,
        client_ip: vec![192, 0, 2, 1],
        client_port: port,
        remote_ip: vec![198, 51, 100, 1],
        remote_port: 443,
        direction: dir as i32,
        scope: FlowScope::Internet as i32,
        lifecycle: FlowLifecycle::Active as i32,
        first_seen_unix_ms: T.unsigned_abs(),
        last_seen_unix_ms: at.unsigned_abs(),
        upload_bytes: if dir == Direction::Download { 0 } else { bytes },
        download_bytes: if dir == Direction::Download { bytes } else { 0 },
        packets: 1,
        ..Default::default()
    }
}

fn append(
    engine: &mut TrafficEngine,
    gateway: &str,
    sequence: u64,
    flows: Vec<FlowDelta>,
) -> PersistDisposition {
    let sent_at = flows.iter().map(|f| f.last_seen_unix_ms).max().unwrap();
    engine
        .append_batch(
            &TelemetryBatch {
                gateway_id: gateway.into(),
                boot_id: "boot".into(),
                sequence,
                sent_at,
                flows,
                ..Default::default()
            },
            &[],
            sent_at,
        )
        .unwrap()
}

fn setup() -> (TempDir, TrafficEngine) {
    let dir = tempfile::tempdir().unwrap();
    let mut engine = TrafficEngine::open(dir.path()).unwrap();
    engine
        .maintain_traffic((T - M).unsigned_abs(), POLICY)
        .unwrap();
    (dir, engine)
}

fn checkpoint(engine: &mut TrafficEngine, now: i64) {
    engine.maintain_traffic(now.unsigned_abs(), POLICY).unwrap();
}

fn split() -> TempDir {
    let (dir, mut engine) = setup();
    append(
        &mut engine,
        "gw:a",
        0,
        vec![
            flow(T + M - 1, 1, Direction::Upload, 11),
            flow(T + M, 2, Direction::Download, 13),
        ],
    );
    checkpoint(&mut engine, T + 2 * M);
    dir
}

fn capture(root: &Path) -> FrozenSnapshotInventory {
    let inv = FrozenSnapshotInventory::capture(root, ColdEnablement::default()).unwrap();
    serde_json::from_slice(&serde_json::to_vec(&inv).unwrap()).unwrap()
}

fn reader(root: &Path) -> FrozenBehaviorReader {
    FrozenBehaviorReader::open(root, &capture(root)).unwrap()
}

fn budget() -> BehaviorBudget {
    BehaviorBudget {
        max_wall_time_ms: 60_000,
        ..Default::default()
    }
}

fn read(r: &FrozenBehaviorReader, from: i64, to: i64) -> WindowRead {
    r.read_window(BehaviorWindow::new(from, to).unwrap(), budget())
        .unwrap()
}

fn reasons(result: &WindowRead, codes: &[Reason]) {
    assert_eq!(
        result.coverage.reason_codes,
        codes.iter().copied().collect::<BTreeSet<_>>()
    );
    assert_eq!(
        result.coverage.completeness,
        if codes.is_empty() {
            BehaviorCompleteness::Complete
        } else {
            BehaviorCompleteness::Partial
        }
    );
}

fn inconsistent<R>(result: Result<R, SnapshotInconsistent>) {
    let Err(error) = result else {
        panic!("accepted inconsistent snapshot")
    };
    assert_eq!(error.completeness, BehaviorCompleteness::Unavailable);
    assert_eq!(error.reason_codes, [Reason::SnapshotInconsistent]);
}

fn rejected(root: &Path) {
    inconsistent(FrozenSnapshotInventory::capture(
        root,
        ColdEnablement::default(),
    ));
}

type Ledger = BTreeMap<(GatewayId, DeviceId, i64, BehaviorScope, i32), (u64, u64)>;

fn reconcile(engine: &TrafficEngine, result: &WindowRead) {
    let mut expected = Ledger::new();
    let mut actual = Ledger::new();
    for fact in engine
        .query_window(TimeWindow {
            from_ms: result.coverage.effective_from_ms,
            to_ms: result.coverage.effective_to_ms,
        })
        .unwrap()
    {
        let v = expected
            .entry((
                fact.gateway_id,
                fact.device_id,
                fact.bucket_start_ms,
                fact.scope.into(),
                fact.direction as i32,
            ))
            .or_default();
        v.0 += fact.upload_bytes;
        v.1 += fact.download_bytes;
    }
    for row in &result.records {
        let v = actual
            .entry((
                row.gateway_id,
                row.device_id,
                row.window_minute_ms,
                row.scope,
                row.direction as i32,
            ))
            .or_default();
        v.0 += row.upload_bytes;
        v.1 += row.download_bytes;
    }
    assert_eq!(actual, expected);
}

#[test]
fn cooling_is_strict_and_windows_are_half_open() {
    let dir = split();
    let reader = reader(dir.path());
    let all = read(&reader, T, T + 2 * M);
    reasons(&all, &[]);
    assert_eq!((all.stats.hot_rows, all.stats.cold_rows_matched), (1, 1));
    let left = read(&reader, T, T + M);
    assert_eq!(left.records.len(), 1);
    assert_eq!(
        (left.records[0].upload_bytes, left.stats.cold_rows_decoded),
        (11, 1)
    );
    let right = read(&reader, T + M, T + 2 * M);
    assert_eq!(right.records.len(), 1);
    assert_eq!(
        (right.records[0].download_bytes, right.parts_skipped),
        (13, 1)
    );
    assert_eq!(right.read_amplification, None);
    assert_eq!(read(&reader, T, T + 2 * M).records, all.records);
}

#[test]
fn directed_scope_minute_ledgers_match_rollups() {
    let (dir, mut engine) = setup();
    for gateway in ["gw:a", "gw:b"] {
        let mut flows = Vec::new();
        for scope in [
            FlowScope::Internet,
            FlowScope::Internal,
            FlowScope::Tunnel,
            FlowScope::Unknown,
            FlowScope::Unspecified,
        ] {
            for at in [T + 1, T + M] {
                for (dir, bytes) in [
                    (Direction::Upload, 7),
                    (Direction::Download, 11),
                    (Direction::Unspecified, 13),
                ] {
                    let mut delta = flow(at, scope as u32, dir, bytes);
                    delta.scope = scope as i32;
                    if scope == FlowScope::Unspecified {
                        delta.ip_version = 6;
                        delta.client_ip = "::ffff:192.0.2.1"
                            .parse::<std::net::Ipv6Addr>()
                            .unwrap()
                            .octets()
                            .to_vec();
                        delta.remote_ip = "2001:db8::1"
                            .parse::<std::net::Ipv6Addr>()
                            .unwrap()
                            .octets()
                            .to_vec();
                    }
                    if dir == Direction::Unspecified {
                        delta.download_bytes = 2;
                    }
                    flows.push(delta);
                }
            }
        }
        append(&mut engine, gateway, 0, flows);
    }
    checkpoint(&mut engine, T + 2 * M);
    let result = read(&reader(dir.path()), T, T + 2 * M);
    reasons(&result, &[]);
    assert_eq!(result.records.len(), 60);
    assert_eq!(
        result
            .records
            .iter()
            .map(|r| r.scope)
            .collect::<BTreeSet<_>>()
            .len(),
        5
    );
    assert_eq!(
        result
            .records
            .iter()
            .map(|r| &r.session_id)
            .collect::<BTreeSet<_>>()
            .len(),
        30
    );
    assert!(
        result
            .records
            .iter()
            .all(|r| r.device_id == DeviceId::UNIDENTIFIED
                && r.client_ip.get().is_ipv4()
                && r.is_unknown)
    );
    assert_eq!(totals(&result), (400, 260));
    reconcile(&engine, &result);
}

fn totals(out: &WindowRead) -> (u64, u64) {
    out.records.iter().fold((0, 0), |(up, down), r| {
        (up + r.upload_bytes, down + r.download_bytes)
    })
}

#[test]
fn old_session_late_increment_and_duplicate_are_additive_once() {
    let (dir, mut engine) = setup();
    let send = |e: &mut TrafficEngine, seq, at, bytes| {
        append(e, "gw", seq, vec![flow(at, 5, Direction::Upload, bytes)])
    };
    send(&mut engine, 0, T, 100);
    send(&mut engine, 1, T + 5 * M, 17);
    checkpoint(&mut engine, T + 6 * M + 1);
    send(&mut engine, 2, T + 5 * M + 2, 3);
    assert!(matches!(
        send(&mut engine, 2, T + 5 * M + 2, 3),
        PersistDisposition::Duplicate
    ));
    send(&mut engine, 3, T + 6 * M, 90);
    // Another coolable slice forces publication with the late increment still hot.
    append(
        &mut engine,
        "gw",
        4,
        vec![flow(T + 1, 6, Direction::Upload, 1)],
    );
    checkpoint(&mut engine, T + 6 * M + 2);
    let out = read(&reader(dir.path()), T + 5 * M, T + 6 * M);
    reasons(&out, &[]);
    assert_eq!(totals(&out), (20, 0));
    assert_eq!(out.stats.cold_rows_matched, 1);
    assert_eq!(out.records.len(), 2);
    reconcile(&engine, &out);
}

#[test]
fn cpart_amplification() {
    // Isolate writer settings from parallel tests. The busy single part must
    // exceed both the default hot contribution cap and the COW threshold.
    if std::env::var_os("NQM_READER_BENCH_CHILD").is_none() {
        assert!(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "cpart_amplification", "--nocapture"])
                .env("NQM_READER_BENCH_CHILD", "1")
                .env("NETQMON_HOT_CONTRIB_MAX_BYTES", "33554432")
                .status()
                .unwrap()
                .success()
        );
        return;
    }
    for (name, ports) in [("sparse", 1), ("regular", 100), ("busy", 300)] {
        let (dir, mut engine) = setup();
        let mut input = Sha256::new();
        for minute in 0..65 {
            let mut deltas = Vec::new();
            for port in 0..ports {
                for (d, b) in [
                    (Direction::Upload, 1),
                    (Direction::Download, 2),
                    (Direction::Unspecified, 3),
                ] {
                    let delta = flow(T + minute * M + 1, port, d, b);
                    input.update(format!("{minute},{port},{},{b}\n", d as i32));
                    deltas.push(delta);
                }
            }
            append(&mut engine, "gw", minute.unsigned_abs(), deltas);
        }
        checkpoint(&mut engine, T + 66 * M);
        let r = reader(dir.path());
        println!("{name} input={}", hex(&input.finalize()));
        let wide = BehaviorBudget {
            max_rows: 100_000,
            max_memory_bytes: 128 << 20,
            ..budget()
        };
        for (first, end) in [(50, 60), (55, 60), (30, 60), (55, 65)] {
            let window = BehaviorWindow::new(T + first * M, T + end * M).unwrap();
            let out = r.read_window(window, wide).unwrap();
            reasons(&out, &[]);
            let stats = &out.stats;
            let minutes = if end == 65 { 65 } else { 60 };
            let rows = u64::from(ports) * 3;
            let matched = rows * (end - first).unsigned_abs();
            assert_eq!(stats.hot_rows, 0);
            assert_eq!(stats.cold_rows_decoded, rows * minutes);
            assert_eq!(stats.cold_rows_matched, matched);
            assert_eq!(
                stats.cold_row_groups_read,
                (rows * 60).div_ceil(16_384) + u64::from(end == 65)
            );
            assert_eq!(stats.lock_hold_us, 0);
            assert_eq!(totals(&out), (matched / 3 * 4, matched / 3 * 2));
            reconcile(&engine, &out);
            println!(
                "{name} {first}..{end} {}",
                serde_json::to_string(&out).unwrap()
            );
        }
        if ports == 300 {
            let limited = read(&r, T + 50 * M, T + 60 * M);
            reasons(&limited, &[Reason::BudgetRowsExceeded]);
            assert_eq!(limited.stats.cold_rows_decoded, 49_152);
            println!("limited {}", serde_json::to_string(&limited).unwrap());
            // A genuine large COW replacement leaves the old part in the
            // manifest. Only this full directed lifetime should be suppressed.
            let target = flow(T + 64 * M + 1, 0, Direction::Upload, 1);
            engine
                .reclassify_flow(
                    "gw",
                    &target,
                    &FlowAttribution {
                        application_id: "fixture-app".into(),
                        application_confidence: 1.0,
                        ..Default::default()
                    },
                    (T + 66 * M).unsigned_abs(),
                )
                .unwrap();
            rejected(dir.path());
            append(
                &mut engine,
                "gw",
                65,
                vec![flow(T + 64 * M + 2, 301, Direction::Download, 1)],
            );
            checkpoint(&mut engine, T + 67 * M);
            let updated = reader(dir.path())
                .read_window(BehaviorWindow::new(T, T + 60 * M).unwrap(), wide)
                .unwrap();
            reasons(&updated, &[]);
            assert_eq!(updated.stats.cold_rows_decoded, 54_060);
            assert_eq!(updated.stats.cold_rows_matched, 54_000);
            assert_eq!(updated.records.iter().filter(|r| !r.is_unknown).count(), 60);
            reconcile(&engine, &updated);
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for b in bytes {
        write!(out, "{b:02x}").unwrap();
    }
    out
}

fn json_file(path: &Path) -> Value {
    serde_json::from_reader(File::open(path).unwrap()).unwrap()
}

fn edit(path: &Path, update: impl FnOnce(&mut Value)) {
    let mut value = json_file(path);
    update(&mut value);
    fs::write(path, serde_json::to_vec(&value).unwrap()).unwrap();
}

fn contrib_head(root: &Path) -> PathBuf {
    root.join("contrib-archive/manifest-1.json")
}

fn projection_file(root: &Path) -> PathBuf {
    root.join(format!("projection-{}.json.zst", capture(root).checkpoint))
}

fn change_projection(path: &Path, update: impl FnOnce(&mut Value)) {
    let mut data: Value =
        serde_json::from_reader(zstd::Decoder::new(File::open(path).unwrap()).unwrap()).unwrap();
    update(&mut data);
    let bytes = serde_json::to_vec(&data).unwrap();
    fs::write(path, zstd::encode_all(bytes.as_slice(), 1).unwrap()).unwrap();
}

#[test]
fn retention_loss_and_unknown_history_use_effective_bounds() {
    let dir = split();
    let root = dir.path();
    let out = read(&reader(root), 0, T + 2 * M);
    reasons(
        &out,
        &[Reason::RetentionClipped, Reason::HistoryUnconfirmed],
    );
    assert_eq!(out.coverage.retained_from_ms, Some(T - 3 * 86_400_000));
    edit(&contrib_head(root), |m| {
        m["state"]["retained_from_ms"] = json!(T + M);
    });
    let marker = root.join("session-detail-loss.json");
    edit(&marker, |m| {
        m["rows"] = json!(1);
        m["bytes"] = json!(99);
        m["first_ms"] = json!(T);
        m["last_ms"] = json!(T + M - 1);
    });
    let r = reader(root);
    let out = read(&r, T, T + 2 * M);
    reasons(&out, &[Reason::RetentionClipped]);
    assert_eq!(out.coverage.effective_from_ms, T + M);
    assert_eq!(totals(&out), (0, 13));
    let empty = read(&r, T, T + M);
    assert!(empty.records.is_empty());
    reasons(&empty, &[Reason::RetentionClipped]);
    edit(&marker, |m| m["last_ms"] = json!(T + M));
    let loss = read(&reader(root), T, T + 2 * M);
    reasons(
        &loss,
        &[Reason::RetentionClipped, Reason::DetailLossOverlap],
    );
    assert!(loss.coverage.detail_loss.overlaps_window);
    edit(&marker, |m| m["state"] = json!("dirty"));
    reasons(
        &read(&reader(root), T + M, T + 2 * M),
        &[Reason::HistoryUnconfirmed],
    );
    fs::write(&marker, b"{").unwrap();
    reasons(
        &read(&reader(root), T + M, T + 2 * M),
        &[Reason::HistoryUnconfirmed],
    );
    fs::remove_file(marker).unwrap();
    reasons(
        &read(&reader(root), T + M, T + 2 * M),
        &[Reason::HistoryUnconfirmed],
    );
}

#[test]
fn hot_drops_and_missing_dictionary_cannot_become_complete_empty() {
    let dir = split();
    let path = projection_file(dir.path());
    change_projection(&path, |p| {
        for session in p[5].as_array_mut().unwrap() {
            session["dropped_contributions"] = json!(1);
        }
    });
    reasons(
        &read(&reader(dir.path()), T, T + 2 * M),
        &[Reason::DroppedContributions],
    );
    change_projection(&path, |p| {
        for session in p[5].as_array_mut().unwrap() {
            session["dropped_contributions"] = json!(0);
            if let Some(slice) = session["contributions"].as_array_mut().unwrap().first_mut() {
                slice[0]["application_id"] = json!(u64::MAX);
            }
        }
    });
    let out = read(&reader(dir.path()), T + M, T + 2 * M);
    reasons(&out, &[Reason::MissingDictionaryEntry]);
    assert!(out.records.is_empty() && out.coverage.scan_partial);
}

fn rewrite_column(root: &Path, manifest: &Path, name: &str, column: arrow_array::ArrayRef) {
    let info = json_file(manifest);
    let part = manifest
        .parent()
        .unwrap()
        .join(info["entries"][0]["filename"].as_str().unwrap());
    assert!(part.starts_with(root));
    let batch = ParquetRecordBatchReaderBuilder::try_new(File::open(&part).unwrap())
        .unwrap()
        .build()
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    assert_eq!(batch.num_rows(), 1);
    let mut arrays = batch.columns().to_vec();
    arrays[batch.schema().index_of(name).unwrap()] = column;
    let updated = RecordBatch::try_new(batch.schema(), arrays).unwrap();
    let mut out =
        ArrowWriter::try_new(File::create(&part).unwrap(), updated.schema(), None).unwrap();
    out.write(&updated).unwrap();
    out.close().unwrap();
    let bytes = fs::read(&part).unwrap();
    edit(manifest, |m| {
        m["entries"][0]["sha256"] = json!(hex(&Sha256::digest(&bytes)));
        m["entries"][0]["size_bytes"] = json!(bytes.len());
    });
}

#[test]
fn invalid_cold_session_id_is_partial_even_with_valid_part_hash() {
    let dir = split();
    rewrite_column(
        dir.path(),
        &contrib_head(dir.path()),
        "session_id",
        Arc::new(StringArray::from(vec!["broken"])),
    );
    let out = read(&reader(dir.path()), T, T + 2 * M);
    reasons(&out, &[Reason::ParseSessionIdFailed]);
    assert_eq!(out.stats.cold_rows_decoded, 1);
    assert_eq!(out.stats.cold_rows_matched, 0);
    assert_eq!(out.read_amplification, None);
    assert_eq!(totals(&out), (0, 13));
}

#[test]
fn cold_drop_evidence_is_independent_of_tuple_recovery() {
    let (dir, mut engine) = setup();
    let mut ended = flow(T, 8, Direction::Upload, 42);
    ended.lifecycle = FlowLifecycle::Ended as i32;
    append(&mut engine, "gw", 0, vec![ended]);
    checkpoint(&mut engine, T + 3 * M);
    let root = dir.path();
    let before = capture(root);
    assert_eq!(before.session_generation, Some(1));
    rewrite_column(
        root,
        &root.join("sessions-archive/manifest-1.json"),
        "dropped_contributions",
        Arc::new(arrow_array::UInt64Array::from(vec![1])),
    );
    let mut inv = capture(root);
    assert_eq!(inv.session_drops.as_ref().unwrap().dropped_contributions, 1);
    let out = read(&reader(root), T, T + M);
    reasons(&out, &[Reason::DroppedContributions]);
    assert_eq!(totals(&out), (42, 0));
    inv.session_drops = None;
    let r = FrozenBehaviorReader::open(root, &inv).unwrap();
    reasons(
        &read(&r, T, T + M),
        &[Reason::HistoryUnconfirmed, Reason::DroppedContributions],
    );
}

#[test]
fn budgets_charge_rejected_hot_rows_and_whole_cold_groups() {
    let dir = split();
    let r = reader(dir.path());
    let window = BehaviorWindow::new(T, T + M).unwrap();
    for (limit, reason) in [
        (
            BehaviorBudget {
                max_rows: 1,
                ..budget()
            },
            Reason::BudgetRowsExceeded,
        ),
        (
            BehaviorBudget {
                max_memory_bytes: 1,
                ..budget()
            },
            Reason::BudgetMemoryExceeded,
        ),
        (
            BehaviorBudget {
                max_wall_time_ms: 0,
                ..budget()
            },
            Reason::BudgetTimeExceeded,
        ),
    ] {
        let result = r.read_window(window, limit).unwrap();
        reasons(&result, &[reason]);
        assert!(result.coverage.scan_partial && result.records.is_empty());
        assert_eq!(result.stats.cold_rows_decoded, 0);
        assert_eq!(result.stats.budget_hits, BTreeSet::from([reason]));
    }
    let exact = r
        .read_window(
            window,
            BehaviorBudget {
                max_rows: 2,
                ..budget()
            },
        )
        .unwrap();
    reasons(&exact, &[]);
    assert_eq!(
        (exact.stats.hot_rows, exact.stats.cold_rows_decoded),
        (1, 1)
    );
}

#[cfg(unix)]
#[test]
fn held_locks_and_read_only_tree_remain_unchanged() {
    use std::os::unix::fs::PermissionsExt;
    fn chmod(path: &Path, writable: bool) {
        let mode = match (path.is_dir(), writable) {
            (true, true) => 0o755,
            (true, false) => 0o555,
            (false, true) => 0o644,
            (false, false) => 0o444,
        };
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        if path.is_dir() {
            for child in fs::read_dir(path).unwrap() {
                chmod(&child.unwrap().path(), writable);
            }
        }
    }
    let dir = split();
    let root = dir.path();
    let locks = [
        ".traffic-writer.lock",
        "traffic-archive/.archive.lock",
        "contrib-archive/.contrib.lock",
        "sessions-archive/.sessions.lock",
    ]
    .map(|name| {
        let file = File::open(root.join(name)).unwrap();
        fs2::FileExt::try_lock_exclusive(&file).unwrap();
        file
    });
    let before = capture(root);
    chmod(root, false);
    let out = read(
        &FrozenBehaviorReader::open(root, &before).unwrap(),
        T,
        T + 2 * M,
    );
    reasons(&out, &[]);
    assert_eq!(totals(&out), (11, 13));
    assert_eq!(capture(root), before);
    chmod(root, true);
    drop(locks);
}

#[cfg(unix)]
#[test]
fn rejects_links_escapes_and_changed_head_before_publication() {
    let dir = split();
    let root = dir.path();
    let mut inv = capture(root);
    let r = FrozenBehaviorReader::open(root, &inv).unwrap();
    inv.files.insert(
        "../outside".into(),
        inv.files.values().next().unwrap().clone(),
    );
    inconsistent(FrozenBehaviorReader::open(root, &inv));
    let link = root.join("alias");
    std::os::unix::fs::symlink(root.join("ingest-seal.json"), &link).unwrap();
    rejected(root);
    fs::remove_file(link).unwrap();
    edit(&contrib_head(root), |m| {
        m["state"]["checkpoint"] = json!(9999);
    });
    inconsistent(r.read_window(BehaviorWindow::new(T, T + M).unwrap(), budget()));
    rejected(root);
}

#[test]
fn torn_or_unsupported_checkpoint_and_unsealed_bytes_are_rejected() {
    let dir = split();
    let root = dir.path();
    let path = projection_file(root);
    let projection = fs::read(&path).unwrap();
    change_projection(&path, |p| p[0] = json!(99));
    rejected(root);
    fs::write(&path, &projection[..projection.len() - 1]).unwrap();
    rejected(root);
    fs::write(&path, projection).unwrap();
    for name in [
        "journal-0.log",
        "ingest-batches.log",
        "ingest-checkpoint.json",
    ] {
        let path = root.join(name);
        let mut bytes = fs::read(&path).unwrap();
        let original = bytes.clone();
        bytes[0] ^= 1;
        fs::write(&path, &bytes).unwrap();
        rejected(root);
        fs::write(&path, [original.as_slice(), b"x"].concat()).unwrap();
        rejected(root);
        fs::write(&path, original).unwrap();
    }
    edit(&root.join("ingest-seal.json"), |s| s["version"] = json!(99));
    rejected(root);
}

#[test]
fn corrupt_part_missing_file_and_inventory_mismatch_are_rejected() {
    let dir = split();
    let root = dir.path();
    let mut inv = capture(root);
    inv.contribution_generation = None;
    inconsistent(FrozenBehaviorReader::open(root, &inv));
    let inv = capture(root);
    let path = root.join(
        inv.files
            .keys()
            .find(|p| p.extension().is_some_and(|ext| ext == "parquet"))
            .unwrap(),
    );
    let mut data = fs::read(&path).unwrap();
    data[0] ^= 1;
    fs::write(&path, &data).unwrap();
    inconsistent(FrozenBehaviorReader::open(root, &inv));
    rejected(root);
    fs::remove_file(path).unwrap();
    rejected(root);
}

#[test]
fn acknowledged_tail_requires_recovery() {
    let (dir, mut engine) = setup();
    append(&mut engine, "gw", 0, vec![flow(T, 1, Direction::Upload, 1)]);
    checkpoint(&mut engine, T + 2 * M);
    let before = capture(dir.path());
    append(
        &mut engine,
        "gw",
        1,
        vec![flow(T + 2 * M, 2, Direction::Download, 2)],
    );
    inconsistent(FrozenBehaviorReader::open(dir.path(), &before));
    rejected(dir.path());
}

#[test]
fn hot_only_checkpoint_and_compacted_traffic_generation() {
    let (dir, mut engine) = setup();
    append(
        &mut engine,
        "gw",
        0,
        vec![flow(T, 5, Direction::Upload, 99)],
    );
    checkpoint(&mut engine, T + M);
    let root = dir.path();
    let inv = capture(root);
    assert_eq!(inv.contribution_generation, None);
    let next = inv.traffic_generation + 1;
    let archive = root.join("traffic-archive");
    // Compaction advances only the traffic manifest. It does not rewrite
    // projection-<checkpoint> or change the seal.
    let mut manifest =
        json_file(&archive.join(format!("manifest-{}.json", inv.traffic_generation)));
    manifest["generation"] = json!(next);
    fs::write(
        archive.join(format!("manifest-{next}.json")),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    inconsistent(FrozenBehaviorReader::open(root, &inv));
    let out = read(&reader(root), T, T + M);
    reasons(&out, &[]);
    assert_eq!((out.stats.hot_rows, out.stats.cold_rows_decoded), (1, 0));
    assert_eq!(totals(&out), (99, 0));
}

#[cfg(feature = "test-support")]
#[test]
fn rotated_dictionary_and_new_segment_are_both_verified() {
    let (dir, mut engine) = setup();
    append(&mut engine, "gw", 0, vec![flow(T, 1, Direction::Upload, 7)]);
    engine.test_force_rotate_once();
    checkpoint(&mut engine, T + 2 * M);
    let root = dir.path();
    assert_eq!(totals(&read(&reader(root), T, T + M)), (7, 0));
    append(
        &mut engine,
        "gw:next",
        0,
        vec![flow(T + 2 * M, 2, Direction::Download, 19)],
    );
    checkpoint(&mut engine, T + 4 * M);
    let out = read(&reader(root), T, T + 3 * M);
    reasons(&out, &[]);
    assert_eq!(totals(&out), (7, 19));
    reconcile(&engine, &out);
    let base = root.join("ingest-base-1.json");
    edit(&base, |m| m["through"] = json!(9999));
    rejected(root);
}

#[test]
fn sessions_retained_floor_marks_older_window_unconfirmed() {
    let (dir, mut engine) = setup();
    let mut ended = flow(T, 8, Direction::Upload, 42);
    ended.lifecycle = FlowLifecycle::Ended as i32;
    append(&mut engine, "gw", 0, vec![ended]);
    append(
        &mut engine,
        "gw",
        1,
        vec![flow(T + M, 9, Direction::Upload, 24)],
    );
    checkpoint(&mut engine, T + 3 * M);
    let root = dir.path();
    let session_manifest = root.join("sessions-archive/manifest-1.json");
    assert!(session_manifest.exists());

    // Advance sessions_retained_from_ms past T while contrib retention stays at T.
    edit(&session_manifest, |m| {
        m["state"]["sessions_retained_from_ms"] = json!(T + M);
    });

    let r = reader(root);
    let older = read(&r, T, T + M);
    reasons(&older, &[Reason::HistoryUnconfirmed]);
    assert!(older.coverage.history_unconfirmed);
    assert_eq!(totals(&older), (42, 0));

    let newer = read(&r, T + M, T + 2 * M);
    reasons(&newer, &[]);
    assert!(!newer.coverage.history_unconfirmed);
    assert_eq!(totals(&newer), (24, 0));
}

#[test]
fn cold_session_drops_survive_hot_restart_reset() {
    let (dir, mut engine) = setup();
    let mut first_flow = flow(T, 11, Direction::Upload, 55);
    first_flow.lifecycle = FlowLifecycle::Ended as i32;
    append(&mut engine, "gw", 0, vec![first_flow]);
    checkpoint(&mut engine, T + 3 * M);
    // Reopen engine (simulates restart where hot Session::dropped_contributions resets to 0)
    // and add a late active increment for the same session so it is resident in BOTH hot
    // projection (with dropped_contributions: 0) and cold sessions-archive.
    drop(engine);
    let mut reopened = TrafficEngine::open(dir.path()).unwrap();
    append(
        &mut reopened,
        "gw",
        1,
        vec![flow(T + 3 * M, 11, Direction::Upload, 15)],
    );
    checkpoint(&mut reopened, T + 5 * M);
    drop(reopened);

    let root = dir.path();
    let session_head = root.join("sessions-archive").join(format!(
        "manifest-{}.json",
        capture(root).session_generation.unwrap()
    ));
    rewrite_column(
        root,
        &session_head,
        "dropped_contributions",
        Arc::new(arrow_array::UInt64Array::from(vec![2])),
    );
    let inv = capture(root);
    assert_eq!(inv.session_drops.as_ref().unwrap().dropped_contributions, 2);
    let out = read(&reader(root), T, T + M);
    reasons(&out, &[Reason::DroppedContributions]);
    assert_eq!(totals(&out), (55, 0));
}
