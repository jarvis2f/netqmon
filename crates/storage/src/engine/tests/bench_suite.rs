//! Operator benchmark harness for the session archive/eviction path.
//!
//! Driven by environment variables so the same file compiles on both the
//! pre-fix and post-fix trees:
//!   NQM_BENCH_SCENARIO  stale_open | batch_latency | active_cap | recall |
//!                       high_contrib | archive_fail | detail_dropped
//!   NQM_BENCH_DIR       data directory (defaults to a temp dir)
//!   NQM_BENCH_SESSIONS  session count (default 2000)
//!   NQM_BENCH_ROUNDS    rounds / batches (default 5 / 50)
//! archive_fail expects its data directory on a small filesystem; the harness
//! fills it until ENOSPC and deletes the filler before the recovery tick.
//!
//! Run with: cargo test --release -p netqmon-storage --lib -- --ignored
//!           --exact engine::tests::bench_suite::bench_scenario --nocapture
//!
//! Metrics are printed as one `RESULT {json}` line plus human-readable lines.

use super::*;
use serde_json::json;
use std::time::{Duration, Instant};

const MINUTE: u64 = 60_000;

fn env_u64(key: &str, default: u64) -> u64 {
    std::env::var(key)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

fn proc_kb(key: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|text| {
            text.lines()
                .find(|line| line.starts_with(key))
                .and_then(|line| line.split_whitespace().nth(1).map(str::to_owned))
        })
        .and_then(|value| value.parse().ok())
        .unwrap_or(0)
}

fn io_write_bytes() -> u64 {
    std::fs::read_to_string("/proc/self/io")
        .ok()
        .and_then(|text| {
            text.lines()
                .find(|line| line.starts_with("write_bytes:"))
                .and_then(|line| line.split_whitespace().nth(1).map(str::to_owned))
        })
        .and_then(|value| value.parse().ok())
        .unwrap_or(0)
}

fn cpu_ticks() -> u64 {
    let text = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let Some((_, rest)) = text.rsplit_once(") ") else {
        return 0;
    };
    // After the comm field, utime is field 14 and stime 15 (1-based).
    let fields: Vec<&str> = rest.split_whitespace().collect();
    let utime = fields
        .get(11)
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let stime = fields
        .get(12)
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    utime + stime
}

fn dir_bytes(path: &std::path::Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    entries
        .flatten()
        .map(|entry| {
            let Ok(meta) = entry.metadata() else { return 0 };
            if meta.is_dir() {
                dir_bytes(&entry.path())
            } else {
                meta.len()
            }
        })
        .sum()
}

fn cold_rows(engine: &TrafficEngine) -> u64 {
    engine
        .session_archive
        .as_ref()
        .and_then(|archive| archive.pin_for_query().ok().flatten())
        .map_or(0, |pin| pin.manifest.total_rows)
}

fn probabilities(samples: &mut [Duration]) -> (f64, f64, f64) {
    samples.sort_unstable();
    let at = |q: f64| {
        if samples.is_empty() {
            return 0.0;
        }
        let idx = ((samples.len() as f64 - 1.0) * q).round() as usize;
        samples[idx].as_secs_f64() * 1e3
    };
    (at(0.5), at(0.95), at(0.99))
}

fn download_flow(at: u64, port: u32, bytes: u64, lifecycle: FlowLifecycle) -> FlowDelta {
    FlowDelta {
        ip_version: 4,
        protocol: 17,
        client_ip: vec![192, 168, 2, 136],
        client_port: port,
        remote_ip: vec![198, 51, 100, u8::try_from(port % 200).unwrap()],
        remote_port: 65,
        scope: FlowScope::Internet as i32,
        direction: Direction::Download as i32,
        lifecycle: lifecycle as i32,
        first_seen_unix_ms: at,
        last_seen_unix_ms: at + 1_000,
        upload_bytes: 0,
        download_bytes: bytes,
        packets: 20,
        client_mac: vec![0x7c, 0x01, 0x3e, 0x7f, 0xbe, 0x20],
        ..FlowDelta::default()
    }
}

fn batch_of(at: u64, sequence: u64, flows: Vec<FlowDelta>) -> TelemetryBatch {
    TelemetryBatch {
        gateway_id: "bench".to_owned(),
        boot_id: "boot".to_owned(),
        sequence,
        sent_at: at,
        flows,
        device_observations: vec![netqmon_protocol::v1::DeviceObservation {
            mac: vec![0x7c, 0x01, 0x3e, 0x7f, 0xbe, 0x20],
            ip: vec![192, 168, 2, 136],
            hostname: "bench".to_owned(),
            last_seen_unix_ms: at,
            ..netqmon_protocol::v1::DeviceObservation::default()
        }],
        ..TelemetryBatch::default()
    }
}

fn session_sum(engine: &TrafficEngine, from: u64, to: u64) -> u64 {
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

fn rollup_sum(engine: &TrafficEngine, from: u64, to: u64) -> u64 {
    let query = crate::query::QueryEngine::new(crate::query::QueryLimits::default()).unwrap();
    let plan = crate::query::QueryPlan {
        window: crate::query::TimeWindow {
            from_ms: i64::try_from(from).unwrap(),
            to_ms: i64::try_from(to).unwrap(),
        },
        tier: None,
        dimension: crate::query::Dimension::Device,
        limit: 100,
        offset: 0,
    };
    query
        .execute_rollup(engine, plan, crate::query::RollupProjection::default())
        .unwrap()
        .rows
        .iter()
        .map(|row| row.traffic.upload_bytes + row.traffic.download_bytes)
        .sum()
}

#[test]
#[ignore = "operator benchmark: driven by NQM_BENCH_* environment variables"]
fn bench_scenario() {
    let scenario = std::env::var("NQM_BENCH_SCENARIO").unwrap_or_else(|_| "stale_open".into());
    let sessions = env_u64("NQM_BENCH_SESSIONS", 2_000) as u32;
    let rounds = env_u64("NQM_BENCH_ROUNDS", 5) as usize;
    let at = NOW;
    let dir = std::env::var("NQM_BENCH_DIR").map_or_else(
        |_| tempfile::tempdir().unwrap().keep(),
        std::path::PathBuf::from,
    );
    std::fs::create_dir_all(&dir).unwrap();
    let mut report = json!({ "scenario": scenario, "sessions": sessions, "rounds": rounds });

    let cpu0 = cpu_ticks();
    let io0 = io_write_bytes();
    let rss0 = proc_kb("VmRSS:");
    let mut append_ms = Vec::new();
    let mut tick_ms = Vec::new();

    let mut engine = TrafficEngine::open(&dir).unwrap();
    match scenario.as_str() {
        "batch_latency" => {
            for round in 0..rounds {
                let ts = at + round as u64 * 1_000;
                let flows = (0..sessions)
                    .map(|index| {
                        download_flow(ts, 20_000 + index % 30_000, 20_000, FlowLifecycle::Ended)
                    })
                    .collect();
                let started = Instant::now();
                engine
                    .append_batch(&batch_of(ts, round as u64 + 1, flows), &[], ts)
                    .unwrap();
                append_ms.push(started.elapsed());
            }
        }
        "active_cap" => {
            engine.set_test_hot_session_evict_enabled(true);
            engine.projection.as_mut().unwrap().max_sessions = 100;
            for round in 0..rounds {
                let ts = at + round as u64 * MINUTE;
                let flows = (0..sessions)
                    .map(|index| {
                        let mut flow =
                            download_flow(at, 20_000 + index, 20_000, FlowLifecycle::Active);
                        flow.last_seen_unix_ms = ts;
                        flow
                    })
                    .collect();
                let started = Instant::now();
                engine
                    .append_batch(&batch_of(ts, round as u64 + 1, flows), &[], ts)
                    .unwrap();
                append_ms.push(started.elapsed());
                let started = Instant::now();
                engine.maintain_retention(ts, POLICY, 0).unwrap();
                tick_ms.push(started.elapsed());
            }
        }
        "recall" => {
            engine.set_test_hot_session_evict_enabled(true);
            engine
                .append_batch(
                    &batch_of(
                        at,
                        1,
                        vec![download_flow(at, 40_000, 1_000_000, FlowLifecycle::Active)],
                    ),
                    &[],
                    at,
                )
                .unwrap();
            engine.projection.as_mut().unwrap().max_sessions = 0;
            for round in 0..rounds {
                let ts = at + (round as u64 + 1) * 31 * MINUTE;
                let started = Instant::now();
                engine.maintain_retention(ts, POLICY, 0).unwrap();
                tick_ms.push(started.elapsed());
                let mut late = download_flow(at, 40_000, 100_000, FlowLifecycle::Active);
                late.last_seen_unix_ms = ts + 1_000;
                engine
                    .append_batch(
                        &batch_of(ts + 1_000, round as u64 + 2, vec![late]),
                        &[],
                        ts + 1_000,
                    )
                    .unwrap();
            }
        }
        "high_contrib" => {
            engine.set_test_hot_session_evict_enabled(true);
            let clients = sessions.clamp(1, 64);
            for minute in 0..rounds as u64 {
                let ts = at + minute * MINUTE;
                let flows = (0..clients)
                    .map(|index| {
                        let mut flow =
                            download_flow(at, 20_000 + index, 1_000, FlowLifecycle::Active);
                        flow.last_seen_unix_ms = ts;
                        flow
                    })
                    .collect();
                engine
                    .append_batch(&batch_of(ts, minute + 1, flows), &[], ts)
                    .unwrap();
                if minute % 30 == 29 {
                    let started = Instant::now();
                    engine.maintain_retention(ts, POLICY, 0).unwrap();
                    tick_ms.push(started.elapsed());
                }
            }
        }
        "archive_fail" => {
            engine.set_test_hot_session_evict_enabled(true);
            let flows = (0..sessions)
                .map(|index| download_flow(at, 20_000 + index, 20_000, FlowLifecycle::Active))
                .collect();
            engine
                .append_batch(&batch_of(at, 1, flows), &[], at)
                .unwrap();
            engine.projection.as_mut().unwrap().max_sessions = 0;
            // Fill the (small) filesystem until writes fail, so the next
            // maintenance tick cannot persist the archive.
            let filler = dir.join("filler.bin");
            {
                use std::io::Write as _;
                let mut file = std::fs::File::create(&filler).unwrap();
                let chunk = vec![0u8; 1024 * 1024];
                loop {
                    match file.write_all(&chunk) {
                        Ok(()) => {}
                        Err(error) if error.kind() == std::io::ErrorKind::StorageFull => break,
                        Err(error) => panic!("filler write failed: {error}"),
                    }
                }
            }
            let started = Instant::now();
            let first = engine.maintain_retention(at + 31 * MINUTE, POLICY, 0);
            tick_ms.push(started.elapsed());
            let hot_after_failure = engine.projection().unwrap().sessions.len() as u64;
            let cold_after_failure = cold_rows(&engine);
            std::fs::remove_file(&filler).unwrap();
            let recovered = engine
                .maintain_retention(at + 32 * MINUTE, POLICY, 0)
                .is_ok();
            report["error"] = json!(first.err().map(|error| error.to_string()));
            report["hot_after_failure"] = json!(hot_after_failure);
            report["cold_after_failure"] = json!(cold_after_failure);
            report["recovered"] = json!(recovered);
        }
        "detail_dropped" => {
            engine.session_archive = None;
            engine.set_test_hot_session_evict_enabled(true);
            let flows = (0..sessions)
                .map(|index| download_flow(at, 20_000 + index, 20_000, FlowLifecycle::Active))
                .collect();
            engine
                .append_batch(&batch_of(at, 1, flows), &[], at)
                .unwrap();
            engine.projection.as_mut().unwrap().max_sessions = 0;
            let started = Instant::now();
            let outcome = engine.maintain_retention(at + 31 * MINUTE, POLICY, 0);
            tick_ms.push(started.elapsed());
            let hot = engine.projection().unwrap().sessions.len() as u64;
            report["maintenance_ok"] = json!(outcome.is_ok());
            report["hot_after_ceiling"] = json!(hot);
            report["cold_rows"] = json!(cold_rows(&engine));
            report["session_bytes"] = json!(session_sum(&engine, at, at + 2 * 31 * MINUTE));
            report["rollup_bytes"] = json!(rollup_sum(&engine, at, at + 2 * 31 * MINUTE));
            // Restart and send a late delta for a dropped session.
            drop(engine);
            let mut engine = TrafficEngine::open(&dir).unwrap();
            let mut late = download_flow(at, 20_000, 100_000, FlowLifecycle::Active);
            late.last_seen_unix_ms = at + 32 * MINUTE;
            engine
                .append_batch(
                    &batch_of(at + 32 * MINUTE, 2, vec![late]),
                    &[],
                    at + 32 * MINUTE,
                )
                .unwrap();
            engine
                .maintain_retention(at + 33 * MINUTE, POLICY, 0)
                .unwrap();
            report["session_bytes_after_late"] = json!(session_sum(&engine, at, at + 33 * MINUTE));
            report["rollup_bytes_after_late"] = json!(rollup_sum(&engine, at, at + 33 * MINUTE));
            report["hot_after_late"] = json!(engine.projection().unwrap().sessions.len() as u64);
            finish(&dir, report, cpu0, io0, rss0, &mut append_ms, &mut tick_ms);
            return;
        }
        _ => {
            engine.set_test_hot_session_evict_enabled(true);
            let flows = (0..sessions)
                .map(|index| download_flow(at, 20_000 + index, 20_000, FlowLifecycle::Active))
                .collect();
            let started = Instant::now();
            engine
                .append_batch(&batch_of(at, 1, flows), &[], at)
                .unwrap();
            append_ms.push(started.elapsed());
            for round in 0..rounds {
                let ts = at + (round as u64 + 1) * 31 * MINUTE;
                let started = Instant::now();
                engine.maintain_retention(ts, POLICY, 0).unwrap();
                tick_ms.push(started.elapsed());
            }
        }
    }

    report["hot_sessions"] = json!(engine.projection().unwrap().sessions.len() as u64);
    report["cold_rows"] = json!(cold_rows(&engine));
    report["session_bytes"] = json!(session_sum(&engine, at, at + 12 * 60 * MINUTE));
    report["rollup_bytes"] = json!(rollup_sum(&engine, at, at + 12 * 60 * MINUTE));
    drop(engine);

    // Cold start on the populated directory (journal replay + projection).
    let started = Instant::now();
    let engine = TrafficEngine::open(&dir).unwrap();
    report["reopen_ms"] = json!(started.elapsed().as_secs_f64() * 1e3);
    report["hot_after_reopen"] = json!(engine.projection().unwrap().sessions.len() as u64);
    report["cold_rows_after_reopen"] = json!(cold_rows(&engine));
    drop(engine);

    finish(&dir, report, cpu0, io0, rss0, &mut append_ms, &mut tick_ms);
}

fn finish(
    dir: &std::path::Path,
    mut report: serde_json::Value,
    cpu0: u64,
    io0: u64,
    rss0: u64,
    append_ms: &mut Vec<Duration>,
    tick_ms: &mut Vec<Duration>,
) -> serde_json::Value {
    let (a50, a95, a99) = probabilities(append_ms);
    let (t50, t95, t99) = probabilities(tick_ms);
    report["append_ms_p50"] = json!(a50);
    report["append_ms_p95"] = json!(a95);
    report["append_ms_p99"] = json!(a99);
    report["tick_ms_p50"] = json!(t50);
    report["tick_ms_p95"] = json!(t95);
    report["tick_ms_p99"] = json!(t99);
    report["cpu_seconds"] = json!((cpu_ticks().saturating_sub(cpu0)) as f64 / 100.0);
    report["write_bytes"] = json!(io_write_bytes().saturating_sub(io0));
    report["rss_start_kb"] = json!(rss0);
    report["rss_kb"] = json!(proc_kb("VmRSS:"));
    report["rss_peak_kb"] = json!(proc_kb("VmHWM:"));
    report["dir_bytes"] = json!(dir_bytes(dir));
    println!("RESULT {}", serde_json::to_string(&report).unwrap());
    report
}
