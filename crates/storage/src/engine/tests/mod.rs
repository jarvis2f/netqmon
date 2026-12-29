use std::fs;

use super::*;

const HOUR: u64 = 3_600_000;
const DAY: u64 = 24 * HOUR;
const BASE: u64 = 10 * DAY;
const NOW: u64 = BASE + 3 * DAY;
const ALL: TimeWindow = TimeWindow {
    from_ms: 0,
    to_ms: i64::MAX,
};
const POLICY: TrafficRetention = TrafficRetention {
    minute_days: 1,
    hour_days: 2,
    day_days: 3,
};

fn batch(sequence: u64, at: u64, bytes: u64) -> TelemetryBatch {
    TelemetryBatch {
        gateway_id: "gateway".to_owned(),
        boot_id: "boot".to_owned(),
        sequence,
        sent_at: at,
        flows: vec![FlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: vec![10, 0, 0, 2],
            client_port: 12_345,
            remote_ip: vec![192, 0, 2, 1],
            remote_port: 443,
            scope: FlowScope::Internet as i32,
            direction: Direction::Upload as i32,
            lifecycle: FlowLifecycle::Ended as i32,
            first_seen_unix_ms: at,
            last_seen_unix_ms: at + 1,
            upload_bytes: bytes,
            download_bytes: bytes / 2,
            packets: 2,
            ..FlowDelta::default()
        }],
        ..TelemetryBatch::default()
    }
}

fn append(backend: &mut TrafficEngine, sequence: u64, at: u64, bytes: u64) {
    assert_eq!(
        backend
            .append_batch(&batch(sequence, at, bytes), &[], at)
            .unwrap(),
        PersistDisposition::Accepted,
    );
}

fn setup() -> (tempfile::TempDir, TrafficEngine) {
    let dir = tempfile::tempdir().unwrap();
    let backend = TrafficEngine::open(dir.path()).unwrap();
    (dir, backend)
}

fn attributed_app(id: &str, confidence: f64, role: &str) -> FlowAttribution {
    FlowAttribution {
        application_id: id.to_owned(),
        application_confidence: confidence,
        traffic_role: role.to_owned(),
        confidence,
        ..FlowAttribution::default()
    }
}

fn assert_insight_total(backend: &TrafficEngine, expected: [i64; 4]) {
    let counts = backend.projection().unwrap().insights.total_counts();
    assert_eq!(
        [counts.upload, counts.download, counts.packets, counts.flows],
        expected
    );
}

fn window(from: u64, to: u64) -> TimeWindow {
    TimeWindow {
        from_ms: i64::try_from(from).unwrap(),
        to_ms: i64::try_from(to).unwrap(),
    }
}

fn totals(facts: &[TrafficFact]) -> [u64; 4] {
    let mut total = [0; 4];
    for fact in facts {
        total[0] += fact.upload_bytes;
        total[1] += fact.download_bytes;
        total[2] += fact.packets;
        total[3] += fact.flow_count;
    }
    total
}

fn sorted_facts(mut facts: Vec<TrafficFact>) -> Vec<TrafficFact> {
    facts.sort_unstable_by_key(|fact| crate::aggregate::FactAddress::from(fact));
    facts
}

fn totals_by_bucket(
    facts: impl IntoIterator<Item = TrafficFact>,
) -> BTreeMap<(i64, i32), [u64; 4]> {
    let mut buckets = BTreeMap::new();
    for fact in facts {
        let total = buckets
            .entry((fact.bucket_start_ms, fact.bucket_ms))
            .or_insert([0; 4]);
        for (total, count) in total.iter_mut().zip(totals(&[fact])) {
            *total += count;
        }
    }
    buckets
}

fn assert_matches_replay(backend: &TrafficEngine) {
    let traffic = &backend.projection().unwrap().traffic;
    let hot_from = traffic.layout.hot_minute_from();
    assert!(traffic.dirty_archive.range(..hot_from).next().is_none());
    let replayed = TrafficEngine::replay(
        &backend.ingest,
        traffic.layout,
        None,
        traffic.contribution_limit,
    )
    .unwrap();
    let mut expected = replayed
        .traffic
        .aggregate
        .facts(ALL)
        .map(Result::unwrap)
        .filter(|fact| fact.bucket_start_ms >= hot_from)
        .collect::<Vec<_>>();
    if let Some(snapshot) = backend.archive.snapshot().unwrap() {
        let cold = TimeWindow {
            to_ms: hot_from,
            ..ALL
        };
        for tier in [Tier::Day, Tier::Hour, Tier::Minute] {
            expected.extend(backend.archive.query(&snapshot, tier, cold).unwrap());
        }
    }
    assert_eq!(
        totals_by_bucket(backend.query_window(ALL).unwrap()),
        totals_by_bucket(expected)
    );
}

fn traffic_flow(first_seen: u64, last_seen: u64, lifecycle: FlowLifecycle) -> FlowDelta {
    FlowDelta {
        ip_version: 4,
        protocol: 6,
        client_ip: vec![10, 0, 0, 2],
        client_port: 12_345,
        remote_ip: vec![192, 0, 2, 1],
        remote_port: 443,
        scope: FlowScope::Internet as i32,
        direction: Direction::Upload as i32,
        lifecycle: lifecycle as i32,
        first_seen_unix_ms: first_seen,
        last_seen_unix_ms: last_seen,
        upload_bytes: 10,
        download_bytes: 0,
        packets: 1,
        ..FlowDelta::default()
    }
}

fn zero_flow(first_seen: u64, last_seen: u64, lifecycle: FlowLifecycle) -> FlowDelta {
    FlowDelta {
        upload_bytes: 0,
        download_bytes: 0,
        packets: 0,
        ..traffic_flow(first_seen, last_seen, lifecycle)
    }
}

fn append_flow(backend: &mut TrafficEngine, sequence: u64, sent_at: u64, flow: FlowDelta) {
    let input = TelemetryBatch {
        gateway_id: "gateway".into(),
        boot_id: "boot".into(),
        sequence,
        sent_at,
        flows: vec![flow],
        ..TelemetryBatch::default()
    };
    assert_eq!(
        backend.append_batch(&input, &[], sent_at).unwrap(),
        PersistDisposition::Accepted
    );
}

fn assert_acknowledged_batches(engine: &mut TrafficEngine, acknowledged: &[(u64, u64, u64)]) {
    let expected_bytes: u64 = acknowledged.iter().map(|&(_, _, bytes)| bytes).sum();
    let expected_download: u64 = acknowledged.iter().map(|&(_, _, bytes)| bytes / 2).sum();
    let count = acknowledged.len() as u64;
    let expected = [expected_bytes, expected_download, 2 * count, count];
    assert_eq!(totals(&engine.query_window(ALL).unwrap()), expected);
    for &(sequence, at, bytes) in acknowledged {
        assert_eq!(
            engine
                .append_batch(&batch(sequence, at, bytes), &[], at)
                .unwrap(),
            PersistDisposition::Duplicate
        );
    }
    assert_eq!(totals(&engine.query_window(ALL).unwrap()), expected);
}

fn assert_corrupt_archive_file_rejected(root: &Path, path: &Path) {
    let mut contents = fs::read(path).unwrap();
    let offset = contents.len() / 2;
    contents[offset] ^= 1;
    fs::write(path, &contents).unwrap();
    let error = TrafficEngine::open(root)
        .err()
        .expect("accepted a damaged committed file");
    assert_eq!(error.kind(), ErrorKind::InvalidData);
    let message = error.to_string();
    assert!(message.contains("SHA-256 mismatch"), "{message}");
    assert!(
        message.contains(path.file_name().unwrap().to_str().unwrap()),
        "{message}"
    );
    contents[offset] ^= 1;
    fs::write(path, contents).unwrap();
}

fn session_row_at(engine: &TrafficEngine, at: u64) -> crate::cold::session::ColdSessionRow {
    let session = engine
        .projection()
        .unwrap()
        .sessions
        .values()
        .find(|session| session.fact.key.started_at_ms == at)
        .unwrap();
    cold_session_row(session).unwrap()
}

fn record_cursor(engine: &TrafficEngine, record: &OwnedSessionRecord) -> (i64, String) {
    let gw = engine
        .resolve(DictionaryKind::Gateway, record.fact.key.gateway_id.0)
        .expect("gateway must resolve");
    (
        i64::try_from(record.fact.last_seen_at_ms).unwrap(),
        session_id_string(&record.fact.key, gw),
    )
}

mod bench_suite;
mod cold_contrib;
mod cold_sessions_and_budgets;
mod crash_and_retention;
mod crash_suite;
mod insights_and_compaction;
mod lifecycle_and_replay;
mod session_pagination;
mod session_rollup_parity;

fn comparable_record(engine: &TrafficEngine, record: &OwnedSessionRecord) -> serde_json::Value {
    serde_json::json!({
        "cursor": record_cursor(engine, record),
        "fact": record.fact,
        "attribution": record.attribution,
        "path_type": record.path_type,
        "nat": record.nat,
        "source_segment": record.source_segment,
        "destination_segment": record.destination_segment,
    })
}

fn comparable_page(
    engine: &TrafficEngine,
    records: &[OwnedSessionRecord],
) -> Vec<serde_json::Value> {
    records
        .iter()
        .map(|record| comparable_record(engine, record))
        .collect()
}

#[test]
fn cooled_session_pages_match_hot_reference_at_cursor_and_limit_boundaries() {
    let (_hot_dir, mut hot) = setup();
    let (_cold_dir, mut cold) = setup();
    cold.set_test_hot_session_evict_enabled(true);

    for n in 0..8u64 {
        let at = BASE + (n / 2) * HOUR + n * 10;
        let flow = FlowDelta {
            client_port: 20_000 + u32::try_from(n).unwrap(),
            upload_bytes: 100 + n,
            ..traffic_flow(at, at + 100, FlowLifecycle::Ended)
        };
        let batch = TelemetryBatch {
            gateway_id: "gateway".into(),
            boot_id: "fixed".into(),
            sequence: n + 1,
            sent_at: at + 200,
            flows: vec![flow],
            ..TelemetryBatch::default()
        };
        hot.append_batch(&batch, &[], batch.sent_at).unwrap();
        cold.append_batch(&batch, &[], batch.sent_at).unwrap();
    }
    cold.maintain_retention(BASE + 2 * HOUR, POLICY, 0).unwrap();
    assert!(cold.projection().unwrap().sessions.len() < 8);

    let query_engine =
        crate::query::QueryEngine::new(crate::query::QueryLimits::default()).unwrap();
    let budget = query_engine.session_scan_budget();
    let window = Some((0, u64::MAX));

    let expected = hot.session_page(&budget, window, None, false, 100).unwrap();
    assert_eq!(expected.len(), 8);
    for limit in [0usize, 1, 3, 100] {
        let hot_page = hot
            .session_page(&budget, window, None, false, limit)
            .unwrap();
        let cold_page = cold
            .session_page(&budget, window, None, false, limit)
            .unwrap();
        assert_eq!(
            comparable_page(&cold, &cold_page),
            comparable_page(&hot, &hot_page),
            "limit={limit}"
        );
    }

    let cursor = record_cursor(&hot, &expected[3]);
    let hot_tail = hot
        .session_page(&budget, window, Some((cursor.0, &cursor.1)), false, 100)
        .unwrap();
    let cold_tail = cold
        .session_page(&budget, window, Some((cursor.0, &cursor.1)), false, 100)
        .unwrap();
    assert_eq!(
        comparable_page(&cold, &cold_tail),
        comparable_page(&hot, &hot_tail)
    );
    assert_eq!(hot_tail.len(), 4);

    for limit in [1usize, 5] {
        let hot_page = hot
            .session_page(&budget, window, None, true, limit)
            .unwrap();
        let cold_page = cold
            .session_page(&budget, window, None, true, limit)
            .unwrap();
        assert_eq!(
            comparable_page(&cold, &cold_page),
            comparable_page(&hot, &hot_page),
            "descending limit={limit}"
        );
    }
}

#[test]
fn cooled_session_window_boundaries_match_hot_reference() {
    let (_hot_dir, mut hot) = setup();
    let (_cold_dir, mut cold) = setup();
    cold.set_test_hot_session_evict_enabled(true);

    for n in 0..6u64 {
        let at = BASE + n * HOUR / 2;
        let flow = FlowDelta {
            client_port: 30_000 + u32::try_from(n).unwrap(),
            ..traffic_flow(at, at + 100, FlowLifecycle::Ended)
        };
        let batch = TelemetryBatch {
            gateway_id: "gateway".into(),
            boot_id: "fixed".into(),
            sequence: n + 1,
            sent_at: at + 200,
            flows: vec![flow],
            ..TelemetryBatch::default()
        };
        hot.append_batch(&batch, &[], batch.sent_at).unwrap();
        cold.append_batch(&batch, &[], batch.sent_at).unwrap();
    }
    cold.maintain_retention(BASE + 2 * HOUR, POLICY, 0).unwrap();

    let query_engine =
        crate::query::QueryEngine::new(crate::query::QueryLimits::default()).unwrap();
    let budget = query_engine.session_scan_budget();
    for (from, to) in [
        (BASE, BASE + 2 * HOUR),
        (BASE + HOUR / 2, BASE + 2 * HOUR),
        (BASE + HOUR / 2 + 100, BASE + 3 * HOUR),
    ] {
        let hot_page = hot
            .session_page(&budget, Some((from, to)), None, false, 100)
            .unwrap();
        let cold_page = cold
            .session_page(&budget, Some((from, to)), None, false, 100)
            .unwrap();
        assert_eq!(
            comparable_page(&cold, &cold_page),
            comparable_page(&hot, &hot_page),
            "window {from}..{to}"
        );
    }
}

#[test]
fn contribution_disk_usage_tolerates_missing_directory_and_vanished_entries() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("contrib-archive");
    assert_eq!(contribution_disk_usage(&archive).unwrap(), (0, 0));

    fs::create_dir_all(&archive).unwrap();
    fs::write(archive.join("cold.parquet"), vec![0u8; 11]).unwrap();
    fs::write(archive.join("staged.tmp"), vec![0u8; 5]).unwrap();
    assert_eq!(contribution_disk_usage(&archive).unwrap(), (11, 5));

    let vanished_path = archive.join("vanished.parquet");
    fs::write(&vanished_path, vec![0u8; 7]).unwrap();
    let vanished = fs::read_dir(&archive)
        .unwrap()
        .map(Result::unwrap)
        .find(|entry| entry.file_name() == "vanished.parquet")
        .unwrap();
    fs::remove_file(&vanished_path).unwrap();
    assert_eq!(contribution_entry_usage(&vanished).unwrap(), None);
    assert_eq!(contribution_disk_usage(&archive).unwrap(), (11, 5));
}

#[test]
fn memsim_override_intervals_control_prune_and_checkpoint() {
    let (_dir, mut backend) = setup();
    backend.set_policy_flow_prune_interval_ms(300_000);
    backend.last_policy_flow_prune_ms = Some(BASE);
    assert!(!backend.policy_flow_prune_due(BASE + 299_999));
    assert!(backend.policy_flow_prune_due(BASE + 300_000));
    backend.set_policy_flow_prune_interval_ms(0);
    assert!(backend.policy_flow_prune_due(BASE + 1));

    backend.set_projection_checkpoint_interval_ms(300_000);
    assert_eq!(backend.projection_checkpoint_interval_ms, 300_000);
    backend.set_projection_checkpoint_interval_ms(0);
    assert_eq!(backend.projection_checkpoint_interval_ms, 0);
}

#[test]
fn compaction_trigger_matches_part_count_safety_limit() {
    assert!(!super::compaction_needs_for_counts(4, 25, 25, 512).any());
    assert!(super::compaction_needs_for_counts(513, 0, 0, 512).any());
    assert!(super::compaction_needs_for_counts(0, 513, 0, 512).any());
    assert!(super::compaction_needs_for_counts(0, 0, 513, 512).any());
    assert!(!super::compaction_needs_for_counts(usize::MAX, usize::MAX, usize::MAX, 0).any());

    // Per-archive view: only the archive over the threshold needs early compaction.
    let needs = super::compaction_needs_for_counts(4, 513, 25, 512);
    assert!(needs.sessions && !needs.traffic && !needs.contrib && needs.any());
    let all = super::compaction_needs_for_counts(600, 600, 600, 512);
    assert_eq!(
        all,
        super::ArchiveCompactionNeeds {
            traffic: true,
            sessions: true,
            contrib: true,
        }
    );
    assert!(!super::compaction_needs_for_counts(4, 513, 25, 0).any());
}

#[test]
fn incremental_policy_flow_prune_removes_released_references() {
    let (_dir, mut backend) = setup();
    backend.set_test_hot_session_evict_enabled(false);
    let mut old = batch(1, BASE, 10);
    old.flows[0].policy_flow_id = "policy-old".into();
    backend.append_batch(&old, &[], BASE).unwrap();
    let old_id = backend
        .ingest
        .dictionary_id(PolicyFlow, "policy-old")
        .unwrap();
    let now = BASE + HOUR;
    backend.maintain_retention(now, POLICY, 7).unwrap();
    assert_eq!(
        backend.ingest.resolve(PolicyFlow, old_id),
        Some("policy-old")
    );

    let newer_at = BASE + 2 * DAY + 5 * 60_000;
    let mut recent = batch(2, newer_at - 120_000, 20);
    recent.flows[0].policy_flow_id = "policy-recent".into();
    backend
        .append_batch(&recent, &[], newer_at - 120_000)
        .unwrap();
    let recent_id = backend
        .ingest
        .dictionary_id(PolicyFlow, "policy-recent")
        .unwrap();
    backend.maintain_retention(newer_at, POLICY, 1).unwrap();
    assert_eq!(backend.ingest.resolve(PolicyFlow, old_id), None);
    assert_eq!(
        backend.ingest.resolve(PolicyFlow, recent_id),
        Some("policy-recent")
    );
    // The second maintenance tick has no released candidates and must keep
    // the referenced PolicyFlow entry.
    backend
        .maintain_retention(newer_at + 5 * 60_000, POLICY, 1)
        .unwrap();
    assert_eq!(
        backend.ingest.resolve(PolicyFlow, recent_id),
        Some("policy-recent")
    );
}

#[test]
fn projection_checkpoint_interval_defers_retention_watermark_ticks() {
    let (_dir, mut backend) = setup();
    backend.set_projection_checkpoint_interval_ms(300_000);
    append(&mut backend, 1, BASE, 10);
    let now = BASE + DAY + HOUR;
    backend.maintain_retention(now, POLICY, 1).unwrap();
    let checkpointed_at = backend.last_projection_checkpoint_ms;
    assert_eq!(checkpointed_at, Some(now));

    append(&mut backend, 2, now - 120_000, 20);
    backend.maintain_retention(now + 60_000, POLICY, 1).unwrap();
    assert_eq!(
        backend.last_projection_checkpoint_ms, checkpointed_at,
        "interval must defer an ordinary retention-watermark tick"
    );
    backend
        .maintain_retention(now + 300_000, POLICY, 1)
        .unwrap();
    assert_eq!(backend.last_projection_checkpoint_ms, Some(now + 300_000));
}
