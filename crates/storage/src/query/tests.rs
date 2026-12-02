use netqmon_protocol::v1::{Direction, FlowDelta, FlowLifecycle, FlowScope, TelemetryBatch};

use super::*;
use crate::engine::TrafficRetention;
use crate::fact::TrafficFact;
use crate::manifest::Manifest;
use crate::seal::seal;
use crate::{FlowAttribution, PersistDisposition};

const HOUR: i64 = 3_600_000;
const DAY: i64 = 24 * HOUR;
const POLICY: TrafficRetention = TrafficRetention {
    minute_days: 1,
    hour_days: 2,
    day_days: 0,
};

fn setup() -> (TempDir, TrafficEngine) {
    let dir = tempfile::Builder::new()
        .prefix("netqmon's [data]-")
        .tempdir()
        .unwrap();
    let backend = TrafficEngine::open(dir.path()).unwrap();
    (dir, backend)
}

fn plan(from_ms: i64, to_ms: i64) -> QueryPlan {
    QueryPlan {
        window: TimeWindow { from_ms, to_ms },
        tier: None,
        dimension: Dimension::Total,
        limit: 100,
        offset: 0,
    }
}

fn batch(seq: u64, ms: i64, bytes: u64) -> TelemetryBatch {
    let at = u64::try_from(ms).unwrap();
    TelemetryBatch {
        gateway_id: "gateway".into(),
        boot_id: "boot".into(),
        sequence: seq,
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
            packets: 1,
            ..FlowDelta::default()
        }],
        ..TelemetryBatch::default()
    }
}

fn append(backend: &mut TrafficEngine, seq: u64, ms: i64, bytes: u64) {
    let batch = batch(seq, ms, bytes);
    assert_eq!(
        backend.append_batch(&batch, &[], batch.sent_at).unwrap(),
        PersistDisposition::Accepted
    );
}

fn maintain(backend: &mut TrafficEngine) {
    backend
        .maintain_traffic(u64::try_from(3 * DAY).unwrap(), POLICY)
        .unwrap();
}

fn fact(bucket_start_ms: i64) -> TrafficFact {
    TrafficFact {
        gateway_id: GatewayId(1),
        scope: FlowScope::Internet,
        direction: Direction::Upload,
        protocol: 6,
        ip_version: IpVersion::V4,
        device_id: DeviceId(2),
        application_id: ApplicationId(3),
        category_id: CategoryId(4),
        organization_id: OrganizationId(5),
        protocol_id: ProtocolId(6),
        domain_id: DomainId(7),
        remote_ip_id: RemoteIpId(8),
        upload_bytes: 19,
        download_bytes: 11,
        packets: 2,
        flow_count: 1,
        bucket_ms: Tier::Hour.bucket_ms(),
        bucket_start_ms,
    }
}

#[test]
fn plan_prunes_row_groups_by_window() {
    let dir = tempfile::tempdir().unwrap();
    let live = dir.path().join("netqmon's [1]");
    fs::create_dir(&live).unwrap();
    let mut backend = TrafficEngine::open(&live).unwrap();
    maintain(&mut backend);
    let (archive, state, _) = backend.query_state().unwrap();
    let mut facts = vec![fact(DAY); 65_536];
    facts.push(fact(DAY + HOUR));
    let selected = seal(archive, 2, &facts).unwrap();
    let excluded = seal(archive, 2, &[fact(DAY + 2 * HOUR)]).unwrap();
    let mut manifest = Manifest::new(2, vec![selected.clone(), excluded.clone()]);
    manifest.archive = Some(state);
    manifest::commit(archive, &manifest).unwrap();

    // This sibling matches the archive path if it is interpreted as a glob.
    let decoy = dir.path().join("netqmon's 1/traffic-archive");
    fs::create_dir_all(&decoy).unwrap();
    fs::write(decoy.join(&selected.filename), b"not a published part").unwrap();

    // A pruned part is never opened, but a missing selected part fails closed.
    fs::remove_file(archive.join(excluded.filename)).unwrap();
    let request = plan(DAY + HOUR, DAY + 2 * HOUR);
    let engine = QueryEngine::new(QueryLimits::default()).unwrap();
    #[cfg(unix)]
    {
        manifest::FINGERPRINT_READS.set(0);
        PRUNING_READS.set(0);
    }
    let result = engine.execute(&backend, request).unwrap();
    assert_eq!(result.pruning.selected_parts, 1);
    assert_eq!(result.pruning.pruned_parts, 1);
    assert_eq!(result.pruning.pruned_row_groups, 1);
    assert_eq!(result.scanned_bytes, selected.size_bytes);
    assert_eq!(result.rows[0].upload_bytes, 19);

    #[cfg(unix)]
    {
        let repeated = engine.execute(&backend, request).unwrap();
        assert_eq!(repeated.pruning.pruned_row_groups, 1);
        assert_eq!(manifest::FINGERPRINT_READS.get(), 1);
        assert_eq!(PRUNING_READS.get(), 1);

        let wider = engine.execute(&backend, plan(DAY, DAY + 2 * HOUR)).unwrap();
        assert_eq!(wider.pruning.pruned_row_groups, 0);
        assert_eq!(manifest::FINGERPRINT_READS.get(), 1);
        assert_eq!(PRUNING_READS.get(), 2);
        let repeated = engine.execute(&backend, request).unwrap();
        assert_eq!(repeated.pruning.pruned_row_groups, 1);
        assert_eq!(PRUNING_READS.get(), 2);
    }

    // DuckDB's physical plan carries the range filter in the Parquet operator.
    let db = engine.connect().unwrap();
    db.execute_batch(CREATE_HOT_TABLE).unwrap();
    let path = archive.join(&selected.filename);
    let physical: String = db
        .query_row(
            &format!("EXPLAIN {}", query_sql(request.dimension, true, None, "")),
            params![
                request.limit,
                request.offset,
                Value::List(vec![parquet_file(&path).unwrap()]),
                request.window.from_ms,
                request.window.to_ms
            ],
            |row| row.get(1),
        )
        .unwrap();
    assert!(physical.contains("READ_PARQUET"));
    assert!(physical.contains("Filters:") && physical.contains("bucket_start_ms"));
    fs::remove_file(path).unwrap();
    assert!(matches!(
        engine.execute(&backend, request),
        Err(QueryError::Io(_))
    ));
}

#[cfg(unix)]
#[test]
fn cached_part_rechecks_mtime_size_and_same_size_tampering() {
    use std::fs::{FileTimes, OpenOptions};
    use std::time::SystemTime;

    let (_dir, mut backend) = setup();
    maintain(&mut backend);
    let (archive, state, _) = backend.query_state().unwrap();
    let part = seal(archive, 2, &[fact(DAY)]).unwrap();
    let mut snapshot = Manifest::new(2, vec![part.clone()]);
    snapshot.archive = Some(state);
    manifest::commit(archive, &snapshot).unwrap();
    let path = archive.join(&part.filename);
    let original = fs::read(&path).unwrap();
    let engine = QueryEngine::new(QueryLimits::default()).unwrap();
    let request = plan(DAY, DAY + HOUR);
    manifest::FINGERPRINT_READS.set(0);
    PRUNING_READS.set(0);
    engine.execute(&backend, request).unwrap();
    let file = OpenOptions::new().write(true).open(&path).unwrap();
    file.set_times(FileTimes::new().set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(42)))
        .unwrap();
    engine.execute(&backend, request).unwrap();
    assert_eq!(manifest::FINGERPRINT_READS.get(), 2);
    assert_eq!(PRUNING_READS.get(), 2);

    file.set_len(part.size_bytes + 1).unwrap();
    let error = engine.execute(&backend, request).unwrap_err();
    assert!(error.to_string().contains("size mismatch"));
    assert_eq!(manifest::FINGERPRINT_READS.get(), 2);

    let mut tampered = original;
    tampered[4] ^= 1;
    fs::write(&path, tampered).unwrap();
    let error = engine.execute(&backend, request).unwrap_err();
    assert!(error.to_string().contains("SHA-256 mismatch"));
    assert_eq!(manifest::FINGERPRINT_READS.get(), 3);
    assert_eq!(PRUNING_READS.get(), 2);
}

#[cfg(unix)]
#[test]
fn cached_part_checks_the_current_manifest_digest() {
    let (_dir, mut backend) = setup();
    maintain(&mut backend);
    let (archive, state, _) = backend.query_state().unwrap();
    let part = seal(archive, 2, &[fact(DAY)]).unwrap();
    let mut snapshot = Manifest::new(2, vec![part]);
    snapshot.archive = Some(state);
    manifest::commit(archive, &snapshot).unwrap();

    let engine = QueryEngine::new(QueryLimits::default()).unwrap();
    let request = plan(DAY, DAY + HOUR);
    engine.execute(&backend, request).unwrap();

    snapshot.generation = 3;
    manifest::commit(archive, &snapshot).unwrap();
    manifest::FINGERPRINT_READS.set(0);
    let result = engine.execute(&backend, request).unwrap();
    assert_eq!(result.pruning.generation, Some(3));
    assert_eq!(manifest::FINGERPRINT_READS.get(), 0);

    // Simulate a manifest written outside the publisher, which checks digests.
    snapshot.generation = 4;
    snapshot.entries[0].sha256 = "0".repeat(64);
    fs::write(
        archive.join("manifest-4.json"),
        serde_json::to_vec(&snapshot).unwrap(),
    )
    .unwrap();
    let error = engine.execute(&backend, request).unwrap_err();
    assert!(error.to_string().contains("SHA-256 mismatch"));
    assert_eq!(manifest::FINGERPRINT_READS.get(), 1);
}

#[test]
fn query_merges_hot_and_sealed_without_double_count() {
    let (_dir, mut backend) = setup();
    let sealed = batch(8, DAY, 40);
    append(&mut backend, 8, DAY, 40);
    maintain(&mut backend);
    // An old event arriving after publication must replace the sealed range.
    append(&mut backend, 9, DAY + 60_000, 8);
    append(&mut backend, 10, 2 * DAY, 60);
    assert_eq!(
        backend.append_batch(&sealed, &[], sealed.sent_at).unwrap(),
        PersistDisposition::Duplicate
    );
    backend
        .reclassify_flow(
            "gateway",
            &sealed.flows[0],
            &FlowAttribution {
                application_id: "video".into(),
                application_confidence: 1.0,
                confidence: 1.0,
                ..FlowAttribution::default()
            },
            u64::try_from(2 * DAY).unwrap(),
        )
        .unwrap();
    append(&mut backend, 11, 2 * DAY + 60_000, 20);

    let engine = QueryEngine::new(QueryLimits::default()).unwrap();
    let request = plan(DAY, 3 * DAY);
    let result = engine.execute(&backend, request).unwrap();
    assert_eq!(result.pruning.sealed_through, Some(0));
    assert_eq!(result.pruning.hot_through, Some(4));
    assert_eq!(
        result.rows,
        vec![FactRow {
            key: FactKey::Total,
            upload_bytes: 128,
            download_bytes: 64,
            packets: 4,
            flow_count: 4,
        }]
    );
    let request = QueryPlan {
        dimension: Dimension::ApplicationProtocol,
        limit: 1,
        offset: 1,
        ..request
    };
    let page = engine.execute(&backend, request).unwrap();
    assert_eq!(page.rows.len(), 1);
    let FactKey::ApplicationProtocol(app, _) = page.rows[0].key else {
        panic!("expected application/protocol key");
    };
    assert_eq!(
        backend.resolve(crate::engine::DictionaryKind::Application, app.0),
        Some("video")
    );
    assert_eq!(page.rows[0].upload_bytes, 40);
    assert_eq!(
        engine.execute(&backend, plan(3 * DAY, DAY)).unwrap().rows,
        vec![]
    );
}

#[test]
fn query_respects_memory_limit_and_reports_error() {
    let (_dir, mut backend) = setup();
    append(&mut backend, 1, DAY, 40);
    maintain(&mut backend);
    let engine = QueryEngine::new(QueryLimits {
        memory_limit_bytes: MIB / 2,
        temp_limit_bytes: 0,
        ..QueryLimits::default()
    })
    .unwrap();
    let request = QueryPlan {
        dimension: Dimension::Destination,
        ..plan(DAY, DAY + HOUR)
    };
    let error = engine.execute(&backend, request).unwrap_err();
    assert!(matches!(error, QueryError::ResourceLimit(_)), "{error:?}");
    assert_eq!(fs::read_dir(engine.temp.path()).unwrap().count(), 0);
}

#[test]
fn query_timeout_cancels_and_returns_error() {
    let engine = QueryEngine::new(QueryLimits::default()).unwrap();
    let mut db = engine.connect().unwrap();
    let start = Instant::now();
    let mut interrupted = false;
    let result = with_timeout(&mut db, start + Duration::from_millis(100), |db| {
        let error = db
            .query_row(
                "SELECT sum(hash(a.i, b.i)) FROM range(100000) a(i), range(100000) b(i)",
                [],
                |row| row.get::<_, i128>(0),
            )
            .unwrap_err();
        interrupted = error.to_string().contains("Interrupt");
        Err::<(), _>(error.into())
    });
    assert!(matches!(result, Err(QueryError::TimedOut)));
    assert!(interrupted, "the engine must stop the running query");
    assert!(start.elapsed() < Duration::from_secs(5));
    assert_eq!(
        db.query_row("SELECT 1", [], |row| row.get::<_, i32>(0))
            .unwrap(),
        1
    );
}

#[test]
fn tier_routing_selects_hour_after_minute_expiry() {
    let (_dir, mut backend) = setup();
    append(&mut backend, 1, 0, 20);
    append(&mut backend, 2, DAY, 40);
    append(&mut backend, 3, 2 * DAY, 60);
    let engine = QueryEngine::new(QueryLimits::default()).unwrap();
    let hour = plan(DAY, DAY + HOUR);
    let before = engine.execute(&backend, hour).unwrap();
    assert_eq!(before.pruning.tiers[0].tier, Tier::Minute);
    assert_eq!(before.scanned_bytes, 0);
    maintain(&mut backend);
    let after = engine.execute(&backend, hour).unwrap();
    assert_eq!(after.pruning.tiers[0].tier, Tier::Hour);
    assert!(after.scanned_bytes > 0);
    assert_eq!(after.rows, before.rows);
    let all = engine.execute(&backend, plan(0, 3 * DAY)).unwrap();
    assert_eq!(
        all.pruning
            .tiers
            .iter()
            .map(|slice| slice.tier)
            .collect::<Vec<_>>(),
        [Tier::Day, Tier::Hour, Tier::Minute]
    );
    assert_eq!(all.rows[0].upload_bytes, 120);
    assert!(matches!(
        engine.execute(
            &backend,
            QueryPlan {
                tier: Some(Tier::Minute),
                ..hour
            }
        ),
        Err(QueryError::InvalidPlan(_))
    ));
    assert!(matches!(
        engine.execute(&backend, plan(DAY + 1, DAY + HOUR)),
        Err(QueryError::InvalidPlan(_))
    ));
}

#[test]
fn sql_planner_rejects_unbounded_scan_on_huge_window() {
    let (_dir, mut backend) = setup();
    append(&mut backend, 1, DAY, 40);
    append(&mut backend, 2, DAY + HOUR, 60);
    maintain(&mut backend);
    let engine = QueryEngine::new(QueryLimits {
        scan_rows: 1,
        ..QueryLimits::default()
    })
    .unwrap();
    let error = engine
        .execute(&backend, plan(i64::MIN, i64::MAX))
        .unwrap_err();
    assert!(matches!(error, QueryError::ScanBudget("Parquet rows")));
    let result = engine.execute(&backend, plan(DAY, DAY + HOUR)).unwrap();
    assert_eq!(result.rows[0].upload_bytes, 40);
    assert_eq!(result.pruning.pruned_parts, 1);
}

#[test]
fn distinct_application_clients_deduplicates_across_hot_and_archive() {
    use netqmon_protocol::v1::DeviceObservation;
    use std::collections::HashSet;

    let (_dir, mut backend) = setup();
    let mac1 = vec![2, 0, 0, 0, 0, 1];
    let mac2 = vec![2, 0, 0, 0, 0, 2];
    let make_flow = |port: u32, mac: Vec<u8>| FlowDelta {
        ip_version: 4,
        protocol: 6,
        client_ip: vec![10, 0, 0, 2],
        client_port: port,
        remote_ip: vec![192, 0, 2, 1],
        remote_port: 443,
        scope: FlowScope::Internet as i32,
        direction: Direction::Upload as i32,
        lifecycle: FlowLifecycle::Ended as i32,
        first_seen_unix_ms: u64::try_from(DAY).unwrap(),
        last_seen_unix_ms: u64::try_from(DAY).unwrap(),
        client_mac: mac,
        upload_bytes: 50,
        packets: 1,
        ..FlowDelta::default()
    };
    let b1 = TelemetryBatch {
        gateway_id: "gateway".into(),
        boot_id: "boot".into(),
        sequence: 1,
        sent_at: u64::try_from(DAY).unwrap(),
        device_observations: vec![
            DeviceObservation {
                mac: mac1.clone(),
                ip: vec![10, 0, 0, 2],
                hostname: "d1".into(),
                last_seen_unix_ms: u64::try_from(DAY).unwrap(),
                dhcp: None,
            },
            DeviceObservation {
                mac: mac2.clone(),
                ip: vec![10, 0, 0, 3],
                hostname: "d2".into(),
                last_seen_unix_ms: u64::try_from(DAY).unwrap(),
                dhcp: None,
            },
        ],
        flows: vec![
            make_flow(1001, mac1.clone()),
            make_flow(1002, vec![]), // Unidentified device must be excluded.
        ],
        ..TelemetryBatch::default()
    };
    let app_tls = FlowAttribution {
        application_id: "shared-app".into(),
        protocol_id: "tls".into(),
        ..FlowAttribution::default()
    };
    backend
        .append_batch(&b1, &[app_tls.clone(), app_tls], b1.sent_at)
        .unwrap();
    // Seal DAY into Hour archive tier before writing hot Minute data at 2 * DAY + HOUR.
    backend
        .maintain_traffic(u64::try_from(2 * DAY + 2 * HOUR).unwrap(), POLICY)
        .unwrap();

    let hot_ts = u64::try_from(2 * DAY + HOUR).unwrap();
    let b2 = TelemetryBatch {
        gateway_id: "gateway".into(),
        boot_id: "boot".into(),
        sequence: 2,
        sent_at: hot_ts,
        flows: vec![
            FlowDelta {
                first_seen_unix_ms: hot_ts,
                last_seen_unix_ms: hot_ts,
                ..make_flow(1003, mac1)
            },
            FlowDelta {
                first_seen_unix_ms: hot_ts,
                last_seen_unix_ms: hot_ts,
                ..make_flow(1004, mac2)
            },
        ],
        ..TelemetryBatch::default()
    };
    let app_quic = FlowAttribution {
        application_id: "shared-app".into(),
        protocol_id: "quic".into(),
        ..FlowAttribution::default()
    };
    backend
        .append_batch(&b2, &[app_quic.clone(), app_quic], hot_ts)
        .unwrap();

    let engine = QueryEngine::new(QueryLimits::default()).unwrap();
    let all = engine
        .execute_distinct_application_clients(
            &backend,
            TimeWindow {
                from_ms: 0,
                to_ms: i64::MAX,
            },
        )
        .unwrap();
    let app_id = ApplicationId(
        backend
            .dictionary_id(crate::engine::DictionaryKind::Application, "shared-app")
            .unwrap(),
    );
    let unique_devices: HashSet<_> = all
        .into_iter()
        .filter(|(app, _, _)| *app == app_id)
        .map(|(_, _, dev)| dev)
        .collect();
    assert_eq!(unique_devices.len(), 2);
}

#[test]
fn hot_table_reuses_batches_across_queries_windows_and_dimensions() {
    let (_dir, mut backend) = setup();
    append(&mut backend, 1, DAY, 40);
    append(&mut backend, 2, DAY + HOUR, 60);

    let engine = QueryEngine::new(QueryLimits::default()).unwrap();
    let request = plan(DAY, DAY + HOUR);
    let projection = RollupProjection::default();
    for _ in 0..2 {
        let result = engine
            .execute_rollup(&backend, request, projection)
            .unwrap();
        assert_eq!(result.rows[0].traffic.upload_bytes, 40);
        assert_eq!(engine.state.lock().unwrap().hot_append_batches, 1);
    }

    let request = QueryPlan {
        dimension: Dimension::TransportProtocol,
        ..plan(DAY + HOUR, 2 * DAY)
    };
    let result = engine.execute(&backend, request).unwrap();
    assert_eq!(result.rows[0].key, FactKey::TransportProtocol(6));
    assert_eq!(result.rows[0].upload_bytes, 60);
    assert_eq!(engine.state.lock().unwrap().hot_append_batches, 1);
    let filtered = RollupProjection {
        scope: Some(FlowScope::Unspecified),
        ..projection
    };
    assert!(
        engine
            .execute_rollup(&backend, request, filtered)
            .unwrap()
            .rows
            .is_empty()
    );
    assert_eq!(engine.state.lock().unwrap().hot_append_batches, 1);
}

#[test]
fn hot_table_rebuilds_after_append_evidence_and_maintenance() {
    let (_dir, mut backend) = setup();
    let original = batch(1, DAY, 40);
    append(&mut backend, 1, DAY, 40);
    let engine = QueryEngine::new(QueryLimits::default()).unwrap();
    let request = QueryPlan {
        dimension: Dimension::Application,
        ..plan(DAY, 3 * DAY)
    };
    let query = |backend: &TrafficEngine, expected_batches| {
        let (rows, _, _) = engine
            .execute_with(
                backend,
                request,
                false,
                None,
                |db, sources, paths, deadline, _| run_query(db, request, sources, paths, deadline),
            )
            .unwrap();
        assert_eq!(
            engine.state.lock().unwrap().hot_append_batches,
            expected_batches
        );
        rows
    };
    let first = query(&backend, 1);
    assert_eq!(first[0].upload_bytes, 40);
    let revision = backend.query_state().unwrap().2.revision();

    append(&mut backend, 2, 2 * DAY + HOUR, 60);
    let appended = query(&backend, 2);
    assert_eq!(appended[0].upload_bytes, 100);
    let appended_revision = backend.query_state().unwrap().2.revision();
    assert_ne!(appended_revision, revision);

    backend
        .reclassify_flow(
            "gateway",
            &original.flows[0],
            &FlowAttribution {
                application_id: "video".into(),
                application_confidence: 1.0,
                confidence: 1.0,
                ..FlowAttribution::default()
            },
            original.sent_at + 1,
        )
        .unwrap();
    assert_ne!(
        backend.query_state().unwrap().2.revision(),
        appended_revision
    );
    let revised = query(&backend, 3);
    assert_eq!(revised.len(), 2);
    assert_eq!(revised[1].upload_bytes, 40);
    let FactKey::Application(video) = revised[1].key else {
        panic!("expected application key");
    };
    assert_eq!(
        backend.resolve(DictionaryKind::Application, video.0),
        Some("video")
    );

    let before_maintenance = backend.query_state().unwrap().2.revision();
    maintain(&mut backend);
    assert_ne!(
        backend.query_state().unwrap().2.revision(),
        before_maintenance
    );
    assert_eq!(query(&backend, 4), revised);
}

#[test]
fn hot_table_appends_one_batch_per_chunk_and_skips_batches_on_hit() {
    let mut hot = HotAggregator::default();
    for id in 0..=HOT_BATCH_ROWS as u64 {
        let mut fact = fact(DAY);
        fact.bucket_ms = Tier::Minute.bucket_ms();
        fact.remote_ip_id = RemoteIpId(id);
        hot.apply_fact(&fact).unwrap();
    }
    let mut db = Connection::open_in_memory().unwrap();
    let mut table = HotTable::default();
    let window = Some(plan(DAY, 2 * DAY).window);
    let deadline = Instant::now() + Duration::from_secs(5);

    assert_eq!(table.prepare(&mut db, &hot, window, deadline).unwrap(), 2);
    let rows: usize = db
        .query_row("SELECT COUNT(*) FROM hot_traffic", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, HOT_BATCH_ROWS + 1);
    assert_eq!(table.prepare(&mut db, &hot, window, deadline).unwrap(), 0);
}

#[test]
fn hot_table_distinguishes_backends_with_the_same_local_revision() {
    let (_first_dir, mut first) = setup();
    let (_second_dir, mut second) = setup();
    append(&mut first, 1, DAY, 40);
    append(&mut second, 1, DAY, 60);
    assert_eq!(
        first.query_state().unwrap().2.revision().1,
        second.query_state().unwrap().2.revision().1,
    );

    let engine = QueryEngine::new(QueryLimits::default()).unwrap();
    let request = plan(DAY, 2 * DAY);
    assert_eq!(
        engine.execute(&first, request).unwrap().rows[0].upload_bytes,
        40
    );
    assert_eq!(
        engine.execute(&second, request).unwrap().rows[0].upload_bytes,
        60
    );
    assert_eq!(engine.state.lock().unwrap().hot_append_batches, 2);
}

#[test]
fn hot_table_reports_counter_overflow_only_in_the_requested_window() {
    let mut hot = HotAggregator::default();
    let mut overflowing = fact(DAY);
    overflowing.bucket_ms = Tier::Minute.bucket_ms();
    overflowing.upload_bytes = u64::MAX;
    hot.apply_fact(&overflowing).unwrap();
    hot.apply_fact(&overflowing).unwrap();

    let mut valid = fact(DAY + HOUR);
    valid.bucket_ms = Tier::Minute.bucket_ms();
    hot.apply_fact(&valid).unwrap();

    let mut db = Connection::open_in_memory().unwrap();
    let mut table = HotTable::default();
    let deadline = Instant::now() + Duration::from_secs(5);
    let valid_window = Some(plan(DAY + HOUR, 2 * DAY).window);
    assert_eq!(
        table
            .prepare(&mut db, &hot, valid_window, deadline)
            .unwrap(),
        1
    );

    let overflowing_window = Some(plan(DAY, DAY + HOUR).window);
    let error = table
        .prepare(&mut db, &hot, overflowing_window, deadline)
        .unwrap_err();
    assert!(error.to_string().contains("CounterOverflow"));
}

fn assert_rollup_matches_detail(
    backend: &TrafficEngine,
    engine: &QueryEngine,
    request: QueryPlan,
    projection: RollupProjection,
) {
    let mut grouped = engine
        .execute_rollup(backend, request, projection)
        .unwrap()
        .rows;
    let ((mut detail, _), _, _) = engine
        .execute_with(
            backend,
            request,
            true,
            None,
            |db, sources, paths, deadline, _| {
                run_rollup(
                    db,
                    RollupQuery {
                        plan: request,
                        projection,
                        page_backend: None,
                    },
                    sources,
                    paths,
                    deadline,
                    sources.hot,
                )
            },
        )
        .unwrap();
    // Rollups have no SQL ordering contract. Compare every field in key order.
    let key = |row: &RollupRow| (row.traffic.key, row.category, row.chart_start_ms);
    grouped.sort_unstable_by_key(key);
    detail.sort_unstable_by_key(key);
    assert_eq!(grouped, detail);
}

#[test]
fn preaggregated_applications_match_detail_before_and_after_correction() {
    let (_dir, mut backend) = setup();
    let original = batch(1, DAY, 40);
    append(&mut backend, 1, DAY, 40);
    append(&mut backend, 2, DAY + HOUR, 60);
    append(&mut backend, 3, 2 * DAY + HOUR, 80);
    let engine = QueryEngine::new(QueryLimits::default()).unwrap();
    let projection = RollupProjection {
        application_category: true,
        scope: Some(FlowScope::Internet),
        direction: Some(Direction::Upload),
        ..RollupProjection::default()
    };
    let request = QueryPlan {
        dimension: Dimension::ApplicationProtocol,
        ..plan(DAY + 1, 3 * DAY)
    };
    let first = engine
        .execute_rollup(&backend, request, projection)
        .unwrap();
    assert_eq!(engine.state.lock().unwrap().hot_append_batches, 0);
    assert_eq!(first.rows.len(), 1);
    let FactKey::ApplicationProtocol(app, _) = first.rows[0].traffic.key else {
        panic!("expected application/protocol key");
    };
    assert_eq!(
        backend.resolve(DictionaryKind::Application, app.0),
        Some("unknown")
    );
    assert_rollup_matches_detail(&backend, &engine, request, projection);
    assert_rollup_matches_detail(
        &backend,
        &engine,
        request,
        RollupProjection {
            scope: Some(FlowScope::Unspecified),
            ..projection
        },
    );
    backend
        .reclassify_flow(
            "gateway",
            &original.flows[0],
            &FlowAttribution {
                application_id: "video".into(),
                application_confidence: 1.0,
                confidence: 1.0,
                ..FlowAttribution::default()
            },
            original.sent_at + 1,
        )
        .unwrap();
    assert_rollup_matches_detail(&backend, &engine, request, projection);
    maintain(&mut backend);
    assert_rollup_matches_detail(&backend, &engine, request, projection);
    let page = QueryPlan {
        dimension: Dimension::Application,
        limit: 1,
        offset: 1,
        ..plan(DAY, 3 * DAY)
    };
    let (detail, _, _) = engine
        .execute_with(
            &backend,
            page,
            false,
            None,
            |db, sources, paths, deadline, _| run_query(db, page, sources, paths, deadline),
        )
        .unwrap();
    assert_eq!(engine.execute(&backend, page).unwrap().rows, detail);
}

#[test]
fn preaggregated_chart_matches_detail_across_tiers_and_empty_windows() {
    let (_dir, mut backend) = setup();
    append(&mut backend, 1, DAY, 40);
    append(&mut backend, 2, 2 * DAY, 60);
    append(&mut backend, 3, 2 * DAY + 60_000, 80);
    maintain(&mut backend);
    let engine = QueryEngine::new(QueryLimits::default()).unwrap();
    let projection = RollupProjection {
        chart_bucket_ms: Some(5 * HOUR),
        scope: Some(FlowScope::Internet),
        direction: Some(Direction::Upload),
        ..RollupProjection::default()
    };
    for dimension in [
        Dimension::Total,
        Dimension::ApplicationProtocol,
        Dimension::Destination,
    ] {
        for (from, to) in [
            (DAY + 1, 2 * DAY + 1),
            (2 * DAY, 2 * DAY + 60_000),
            (3 * DAY, 4 * DAY),
        ] {
            assert_rollup_matches_detail(
                &backend,
                &engine,
                QueryPlan {
                    dimension,
                    ..plan(from, to)
                },
                projection,
            );
        }
    }
    assert_rollup_matches_detail(
        &backend,
        &engine,
        plan(DAY, 3 * DAY),
        RollupProjection {
            direction: Some(Direction::Download),
            ..projection
        },
    );
}

#[test]
fn preaggregation_reduces_100000_hot_rows_and_caps_high_cardinality() {
    let mut hot = HotAggregator::default();
    for id in 0..100_000 {
        let mut fact = fact(DAY + (id % 100) as i64 * 60_000);
        fact.bucket_ms = Tier::Minute.bucket_ms();
        fact.remote_ip_id = RemoteIpId(id);
        fact.application_id = ApplicationId(id % 50);
        hot.apply_fact(&fact).unwrap();
    }
    let window = plan(DAY, 2 * DAY).window;
    let deadline = Instant::now() + Duration::from_secs(10);
    assert_eq!(hot.fact_count(), 100_000);
    for (dimension, width, expected) in [
        (Dimension::Application, None, 50),
        (Dimension::Total, Some(60_000), 100),
    ] {
        let projection = RollupProjection {
            chart_bucket_ms: width,
            ..RollupProjection::default()
        };
        let (groups, scanned) = group_hot(&hot, window, dimension, projection, &[], deadline)
            .unwrap()
            .unwrap();
        assert_eq!((scanned, groups.len()), (100_000, expected));
    }
    let projection = RollupProjection {
        chart_bucket_ms: Some(60_000),
        ..RollupProjection::default()
    };
    assert!(
        group_hot(
            &hot,
            window,
            Dimension::Destination,
            projection,
            &[],
            deadline
        )
        .unwrap()
        .is_none()
    );
}

#[test]
fn query_limits_apply_environment_overrides() {
    let limits = QueryLimits::from_lookup(|key| match key {
        "NETQMON_QUERY_TIMEOUT_MS" => Some("9000".to_owned()),
        "NETQMON_QUERY_SCAN_ROWS" => Some("123".to_owned()),
        "NETQMON_QUERY_HOT_SCAN_ROWS" => Some("456".to_owned()),
        "NETQMON_QUERY_SCAN_BYTES" => Some("789".to_owned()),
        _ => None,
    });
    assert_eq!(limits.timeout, std::time::Duration::from_millis(9000));
    assert_eq!(limits.scan_rows, 123);
    assert_eq!(limits.hot_scan_rows, 456);
    assert_eq!(limits.scan_bytes, 789);
}

#[test]
fn query_limits_ignore_invalid_environment_values() {
    let defaults = QueryLimits::default();
    let limits = QueryLimits::from_lookup(|key| match key {
        "NETQMON_QUERY_TIMEOUT_MS" => Some("zero".to_owned()),
        "NETQMON_QUERY_SCAN_ROWS" => Some("-1".to_owned()),
        "NETQMON_QUERY_HOT_SCAN_ROWS" => Some("0".to_owned()),
        _ => None,
    });
    assert_eq!(limits.timeout, defaults.timeout);
    assert_eq!(limits.scan_rows, defaults.scan_rows);
    assert_eq!(limits.hot_scan_rows, defaults.hot_scan_rows);
    assert_eq!(limits.scan_bytes, defaults.scan_bytes);
}
