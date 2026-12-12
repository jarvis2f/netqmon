//! Crash-injection coverage for the session archive path (P0/B1).
//!
//! The child process performs one maintenance tick and aborts at a named point
//! (`NQM_TEST_CRASH_AT`). The parent then reopens the same directory and checks
//! that no session is duplicated, lost silently, or rolled back.
//!
//! Run with: cargo test --release -p netqmon-storage --lib -- --ignored
//!           --exact engine::tests::crash_suite::crash_recovery --nocapture

use super::*;
use std::process::Command;
use std::time::Instant;

const MINUTE: u64 = 60_000;

fn bench_dir() -> std::path::PathBuf {
    std::env::var("NQM_BENCH_DIR").map_or_else(
        |_| tempfile::tempdir().unwrap().keep(),
        std::path::PathBuf::from,
    )
}

fn flow(at: u64, port: u32, bytes: u64) -> FlowDelta {
    FlowDelta {
        ip_version: 4,
        protocol: 17,
        client_ip: vec![192, 168, 2, 136],
        client_port: port,
        remote_ip: vec![198, 51, 100, 65],
        remote_port: 65,
        scope: FlowScope::Internet as i32,
        direction: Direction::Download as i32,
        lifecycle: FlowLifecycle::Active as i32,
        first_seen_unix_ms: at,
        last_seen_unix_ms: at + 1_000,
        upload_bytes: 0,
        download_bytes: bytes,
        packets: 20,
        client_mac: vec![0x7c, 0x01, 0x3e, 0x7f, 0xbe, 0x20],
        ..FlowDelta::default()
    }
}

fn batch(at: u64, sequence: u64, flows: Vec<FlowDelta>) -> TelemetryBatch {
    TelemetryBatch {
        gateway_id: "crash".to_owned(),
        boot_id: "boot".to_owned(),
        sequence,
        sent_at: at,
        flows,
        device_observations: vec![netqmon_protocol::v1::DeviceObservation {
            mac: vec![0x7c, 0x01, 0x3e, 0x7f, 0xbe, 0x20],
            ip: vec![192, 168, 2, 136],
            hostname: "crash".to_owned(),
            last_seen_unix_ms: at,
            ..netqmon_protocol::v1::DeviceObservation::default()
        }],
        ..TelemetryBatch::default()
    }
}

fn cold_rows(engine: &TrafficEngine) -> u64 {
    engine
        .session_archive
        .as_ref()
        .and_then(|archive| archive.pin_for_query().ok().flatten())
        .map_or(0, |pin| pin.manifest.total_rows)
}

fn session_bytes(engine: &TrafficEngine, from: u64, to: u64) -> u64 {
    let query = crate::query::QueryEngine::new(crate::query::QueryLimits::default()).unwrap();
    engine
        .session_page(
            &query.session_scan_budget(),
            Some((from, to)),
            None,
            false,
            10_000,
        )
        .unwrap()
        .iter()
        .map(|record| record.fact.upload_bytes + record.fact.download_bytes)
        .sum()
}

#[test]
#[ignore = "child process for crash_recovery: aborts at NQM_TEST_CRASH_AT"]
fn crash_child() {
    let dir = bench_dir();
    let mode = std::env::var("NQM_CRASH_MODE").unwrap_or_else(|_| "fresh".into());
    let at = 1_000 * 3_600_000;
    let mut engine = TrafficEngine::open(&dir).unwrap();
    engine.set_test_hot_session_evict_enabled(true);
    engine.projection.as_mut().unwrap().max_sessions = 0;
    if mode == "revision" {
        // The session is already archived; the child only appends a delta.
        let mut late = flow(at, 40_000, 100_000);
        late.last_seen_unix_ms = at + 32 * MINUTE;
        engine
            .append_batch(
                &batch(at + 32 * MINUTE, 2, vec![late]),
                &[],
                at + 32 * MINUTE,
            )
            .unwrap();
    } else {
        engine
            .append_batch(&batch(at, 1, vec![flow(at, 40_000, 20_000)]), &[], at)
            .unwrap();
    }
    {
        let projection = engine.projection().unwrap();
        for session in projection.sessions.values() {
            let id = session.cursor_id.clone().unwrap_or_default();
            let archived = engine
                .session_archive
                .as_ref()
                .and_then(|archive| archive.lookup_session(&id).ok().flatten());
            eprintln!(
                "CHILD mode={mode} rev={} hot_bytes={} id={id} archived_rev={:?}",
                session.fact.revision,
                session.fact.upload_bytes + session.fact.download_bytes,
                archived.map(|row| row.revision)
            );
        }
    }
    engine
        .maintain_retention(at + 31 * MINUTE, POLICY, 0)
        .unwrap();
    println!("CHILD_COMPLETED");
}

fn run_child(point: &str, dir: &std::path::Path, mode: &str) -> std::process::ExitStatus {
    let exe = std::env::current_exe().unwrap();
    Command::new(exe)
        .args([
            "--ignored",
            "--exact",
            "engine::tests::crash_suite::crash_child",
            "--nocapture",
        ])
        .env("NQM_TEST_CRASH_AT", point)
        .env("NQM_BENCH_DIR", dir)
        .env("NQM_CRASH_MODE", mode)
        .status()
        .unwrap()
}

#[test]
#[ignore = "operator crash-injection suite: run with --ignored --nocapture"]
fn crash_recovery() {
    let base = bench_dir();
    std::fs::create_dir_all(&base).unwrap();
    let at = 1_000 * 3_600_000;

    for point in ["archive_before_manifest", "after_archive", "after_evict"] {
        let dir = base.join(point);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let started = Instant::now();
        let status = run_child(point, &dir, "fresh");
        assert!(
            !status.success(),
            "{point}: child must abort at the injection point"
        );

        let mut engine = TrafficEngine::open(&dir).unwrap();
        let cold = cold_rows(&engine);
        let hot = engine.projection().unwrap().sessions.len() as u64;
        let bytes = session_bytes(&engine, at, at + 40 * MINUTE);
        let rollup = {
            let query =
                crate::query::QueryEngine::new(crate::query::QueryLimits::default()).unwrap();
            let plan = crate::query::QueryPlan {
                window: crate::query::TimeWindow {
                    from_ms: i64::try_from(at).unwrap(),
                    to_ms: i64::try_from(at + 40 * MINUTE).unwrap(),
                },
                tier: None,
                dimension: crate::query::Dimension::Device,
                limit: 10,
                offset: 0,
            };
            query
                .execute_rollup(&engine, plan, crate::query::RollupProjection::default())
                .unwrap()
                .rows
                .iter()
                .map(|row| row.traffic.upload_bytes + row.traffic.download_bytes)
                .sum::<u64>()
        };
        assert_eq!(bytes, 20_000, "{point}: one session row with its bytes");
        assert_eq!(rollup, 20_000, "{point}: rollup must not duplicate bytes");
        match point {
            "archive_before_manifest" => {
                assert_eq!(cold, 0, "{point}: manifest was not published");
                assert_eq!(hot, 1, "{point}: the session is still hot");
            }
            "after_archive" => {
                assert_eq!(cold, 1, "{point}: the cold row is durable");
                assert_eq!(hot, 1, "{point}: eviction had not run");
            }
            "after_evict" => {
                assert_eq!(cold, 1, "{point}: the cold row is durable");
                // The in-memory eviction is not checkpointed yet, so the hot
                // projection may legitimately restore the same session. Queries
                // deduplicate hot-first; bytes are asserted above.
                assert!(hot <= 1, "{point}: at most one hot record");
            }
            _ => unreachable!(),
        }

        engine
            .maintain_retention(at + 32 * MINUTE, POLICY, 0)
            .unwrap();
        assert_eq!(cold_rows(&engine), 1, "{point}: retry keeps one cold row");
        assert_eq!(
            engine.projection().unwrap().sessions.len(),
            0,
            "{point}: retry leaves no hot session"
        );
        assert_eq!(session_bytes(&engine, at, at + 40 * MINUTE), 20_000);
        drop(engine);

        let engine = TrafficEngine::open(&dir).unwrap();
        assert_eq!(cold_rows(&engine), 1, "{point}: reopen keeps one row");
        assert_eq!(session_bytes(&engine, at, at + 40 * MINUTE), 20_000);
        println!(
            "CRASH {point} ok reopen_ms={:.1}",
            started.elapsed().as_secs_f64() * 1e3
        );
    }

    // Revision update interrupted before the manifest publication.
    let dir = base.join("revision");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut engine = TrafficEngine::open(&dir).unwrap();
    engine.set_test_hot_session_evict_enabled(true);
    engine.projection.as_mut().unwrap().max_sessions = 0;
    engine
        .append_batch(&batch(at, 1, vec![flow(at, 40_000, 20_000)]), &[], at)
        .unwrap();
    engine
        .maintain_retention(at + 31 * MINUTE, POLICY, 0)
        .unwrap();
    assert_eq!(cold_rows(&engine), 1);
    drop(engine);

    let status = run_child("archive_before_manifest", &dir, "revision");
    assert!(!status.success(), "revision child must abort");
    let mut engine = TrafficEngine::open(&dir).unwrap();
    assert_eq!(
        cold_rows(&engine),
        1,
        "old revision is still the durable row"
    );
    assert_eq!(
        session_bytes(&engine, at, at + 40 * MINUTE),
        120_000,
        "recall keeps the old and the late bytes"
    );
    engine
        .maintain_retention(at + 33 * MINUTE, POLICY, 0)
        .unwrap();
    assert_eq!(cold_rows(&engine), 1, "revision update must not duplicate");
    assert_eq!(session_bytes(&engine, at, at + 40 * MINUTE), 120_000);
    drop(engine);
    let engine = TrafficEngine::open(&dir).unwrap();
    assert_eq!(session_bytes(&engine, at, at + 40 * MINUTE), 120_000);
    println!("CRASH revision ok");
}
