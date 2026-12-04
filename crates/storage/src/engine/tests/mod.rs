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

mod cold_contrib;
mod cold_sessions_and_budgets;
mod crash_and_retention;
mod insights_and_compaction;
mod lifecycle_and_replay;
mod session_pagination;
