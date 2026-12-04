use super::*;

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
    rust_exec::RUST_DECODED_ROW_GROUPS.set(0);
    let result = engine.execute(&backend, request).unwrap();
    assert_eq!(rust_exec::RUST_DECODED_ROW_GROUPS.get(), 1);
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

    fs::remove_file(archive.join(&selected.filename)).unwrap();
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
    // Keep the sealed DAY session hot after maintain(3 * DAY) so the late
    // `reclassify_flow` on `&sealed.flows[0]` still hits the hot projection.
    backend.set_test_hot_session_evict_enabled(false);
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
fn query_merges_hot_and_sealed_after_reclassifying_a_cold_session() {
    let (_dir, mut backend) = setup();
    backend.set_test_hot_session_evict_enabled(true);
    let sealed = batch(8, DAY, 40);
    append(&mut backend, 8, DAY, 40);
    maintain(&mut backend);
    append(&mut backend, 9, DAY + 60_000, 8);
    append(&mut backend, 10, 2 * DAY, 60);
    assert_eq!(
        backend.append_batch(&sealed, &[], sealed.sent_at).unwrap(),
        PersistDisposition::Duplicate
    );
    // Since P2B-9d, late evidence recalls the evicted session and advances the journal.
    backend
        .reclassify_flow(
            "gateway",
            &sealed.flows[0],
            &FlowAttribution {
                application_id: "youtube".into(),
                application_confidence: 1.0,
                confidence: 1.0,
                ..FlowAttribution::default()
            },
            u64::try_from(2 * DAY).unwrap(),
        )
        .unwrap();
    append(&mut backend, 11, 2 * DAY + 60_000, 20);

    let engine = QueryEngine::new(QueryLimits::default()).unwrap();
    let result = engine.execute(&backend, plan(DAY, 3 * DAY)).unwrap();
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
    let by_application = engine
        .execute(
            &backend,
            QueryPlan {
                dimension: Dimension::Application,
                ..plan(DAY, 3 * DAY)
            },
        )
        .unwrap();
    let youtube = backend
        .dictionary_id(crate::engine::DictionaryKind::Application, "youtube")
        .unwrap();
    assert!(by_application.rows.iter().any(|row| {
        row.key == FactKey::Application(ApplicationId(youtube)) && row.upload_bytes == 40
    }));
}

#[test]
fn query_respects_memory_limit_and_reports_error() {
    let (_dir, mut backend) = setup();
    append(&mut backend, 1, DAY, 40);
    let engine = QueryEngine::new(QueryLimits {
        memory_limit_bytes: 1,
        ..QueryLimits::default()
    })
    .unwrap();
    let request = QueryPlan {
        dimension: Dimension::Destination,
        ..plan(DAY, DAY + HOUR)
    };
    let error = engine.execute(&backend, request).unwrap_err();
    assert!(matches!(error, QueryError::ResourceLimit(_)), "{error:?}");
    assert!(
        engine
            .execute(&backend, plan(DAY + HOUR, 2 * DAY))
            .unwrap()
            .rows
            .is_empty()
    );
}

#[test]
fn query_timeout_returns_error_and_executor_can_be_reused() {
    let (_dir, mut backend) = setup();
    append(&mut backend, 1, DAY, 40);
    let engine = QueryEngine::new(QueryLimits::default()).unwrap();
    let request = plan(DAY, DAY + HOUR);
    let result = engine.prepare_and_run(&backend, request, false, |parts, _, input, _| {
        rust_exec::execute_query(parts, request, input, Instant::now())
    });
    assert!(matches!(result, Err(QueryError::TimedOut)));
    assert_eq!(
        engine.execute(&backend, request).unwrap().rows[0].upload_bytes,
        40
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
fn query_routes_across_day_hour_cold_minute_and_hot_minute_boundaries() {
    let (_dir, mut backend) = setup();
    let minute = i64::from(Tier::Minute.bucket_ms());
    let hot_from = 3 * DAY - 2 * HOUR;
    for (index, (at, bytes)) in [
        (0, 10),
        (DAY, 20),
        (2 * DAY, 30),
        (hot_from - minute, 40),
        (hot_from, 50),
        (hot_from + minute, 60),
    ]
    .into_iter()
    .enumerate()
    {
        append(&mut backend, index as u64 + 1, at, bytes);
    }
    maintain(&mut backend);
    let engine = QueryEngine::new(QueryLimits::default()).unwrap();
    let all = engine
        .execute(&backend, plan(0, hot_from + minute))
        .unwrap();
    assert_eq!(all.rows[0].upload_bytes, 150);
    assert_eq!(
        all.pruning
            .tiers
            .iter()
            .map(|slice| slice.tier)
            .collect::<Vec<_>>(),
        [Tier::Day, Tier::Hour, Tier::Minute]
    );
    assert_eq!(chart_bucket_ms(minute, &all.pruning.tiers), DAY);

    let cold = engine
        .execute(&backend, plan(hot_from - minute, hot_from))
        .unwrap();
    assert_eq!(cold.rows[0].upload_bytes, 40);
    assert!(cold.pruning.selected_parts > 0);
    let hot = engine
        .execute(&backend, plan(hot_from, hot_from + minute))
        .unwrap();
    assert_eq!(hot.rows[0].upload_bytes, 50);
    assert_eq!(hot.pruning.selected_parts, 0);
    let overlap = engine
        .execute(&backend, plan(hot_from - minute, hot_from + minute))
        .unwrap();
    assert_eq!(overlap.rows[0].upload_bytes, 90);
    assert_eq!(overlap.pruning.tiers.len(), 1);
    assert_eq!(overlap.pruning.tiers[0].tier, Tier::Minute);
    assert_eq!(chart_bucket_ms(minute, &overlap.pruning.tiers), minute);
}

#[test]
fn query_planner_rejects_unbounded_scan_on_huge_window() {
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
fn repeated_hot_queries_respect_windows_dimensions_and_filters() {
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
    }

    let request = QueryPlan {
        dimension: Dimension::TransportProtocol,
        ..plan(DAY + HOUR, 2 * DAY)
    };
    let result = engine.execute(&backend, request).unwrap();
    assert_eq!(result.rows[0].key, FactKey::TransportProtocol(6));
    assert_eq!(result.rows[0].upload_bytes, 60);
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
}

#[test]
fn hot_query_reflects_append_evidence_and_maintenance() {
    let (_dir, mut backend) = setup();
    let original = batch(1, DAY, 40);
    append(&mut backend, 1, DAY, 40);
    let engine = QueryEngine::new(QueryLimits::default()).unwrap();
    let request = QueryPlan {
        dimension: Dimension::Application,
        ..plan(DAY, 3 * DAY)
    };
    let query = |backend: &TrafficEngine| engine.execute(backend, request).unwrap().rows;
    let first = query(&backend);
    assert_eq!(first[0].upload_bytes, 40);
    let revision = backend.query_state().unwrap().2.revision();

    append(&mut backend, 2, 2 * DAY + HOUR, 60);
    let appended = query(&backend);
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
    let revised = query(&backend);
    assert_eq!(revised.len(), 2);
    assert_eq!(revised[1].upload_bytes, 40);
    let FactKey::Application(video) = revised[1].key else {
        panic!("expected application key");
    };
    assert_eq!(
        backend.resolve(DictionaryKind::Application, video.0),
        Some("video")
    );

    // Sealing moves the older bucket to Parquet while preserving the query result.
    let before_maintenance = backend.query_state().unwrap().2.revision();
    maintain(&mut backend);
    assert_ne!(
        backend.query_state().unwrap().2.revision(),
        before_maintenance
    );
    assert_eq!(query(&backend), revised);
}

#[test]
fn repeated_hot_queries_count_every_fact_in_large_windows() {
    let mut hot = HotAggregator::default();
    let fact_count = 2_049;
    for id in 0..fact_count {
        let mut fact = fact(DAY);
        fact.bucket_ms = Tier::Minute.bucket_ms();
        fact.remote_ip_id = RemoteIpId(id);
        hot.apply_fact(&fact).unwrap();
    }
    let mut cache = PartCache::default();
    let request = plan(DAY, 2 * DAY);
    for _ in 0..2 {
        let rows = query_hot(&mut cache, &hot, request).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].upload_bytes, 19 * fact_count);
        assert_eq!(rows[0].flow_count, fact_count);
    }
}

#[test]
fn hot_query_distinguishes_backends_with_the_same_local_revision() {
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
}

#[test]
fn hot_query_reports_counter_overflow_only_in_the_requested_window() {
    let mut hot = HotAggregator::default();
    let mut overflowing = fact(DAY);
    overflowing.bucket_ms = Tier::Minute.bucket_ms();
    overflowing.upload_bytes = u64::MAX;
    hot.apply_fact(&overflowing).unwrap();
    hot.apply_fact(&overflowing).unwrap();

    let mut valid = fact(DAY + HOUR);
    valid.bucket_ms = Tier::Minute.bucket_ms();
    hot.apply_fact(&valid).unwrap();

    let mut cache = PartCache::default();
    let valid_window = plan(DAY + HOUR, 2 * DAY);
    assert_eq!(
        query_hot(&mut cache, &hot, valid_window).unwrap()[0].upload_bytes,
        19
    );

    let overflowing_window = plan(DAY, DAY + HOUR);
    let error = query_hot(&mut cache, &hot, overflowing_window).unwrap_err();
    assert!(error.to_string().contains("CounterOverflow"));
}

#[test]
fn hot_query_observes_updates_and_unloads_without_double_counting() {
    let mut hot = HotAggregator::default();
    for b in 0..10 {
        for id in 1..=600 {
            let mut f = fact(DAY + b * 60_000);
            f.bucket_ms = Tier::Minute.bucket_ms();
            f.remote_ip_id = RemoteIpId(id);
            f.upload_bytes = 10;
            hot.apply_fact(&f).unwrap();
        }
    }

    let mut cache = PartCache::default();
    let window_a = plan(DAY, DAY + 300_000);
    let window_b = plan(DAY + 300_000, DAY + 600_000);
    for request in [window_a, window_b, window_a] {
        let rows = query_hot(&mut cache, &hot, request).unwrap();
        assert_eq!(rows[0].upload_bytes, 30_000);
        assert_eq!(rows[0].flow_count, 3_000);
    }

    let mut update = fact(DAY);
    update.bucket_ms = Tier::Minute.bucket_ms();
    update.remote_ip_id = RemoteIpId(1);
    update.upload_bytes = 25;
    hot.apply_fact(&update).unwrap();

    let rows = query_hot(&mut cache, &hot, window_a).unwrap();
    assert_eq!(rows[0].upload_bytes, 30_025);
    assert_eq!(rows[0].flow_count, 3_001);
    assert_eq!(
        query_hot(&mut cache, &hot, window_b).unwrap()[0].upload_bytes,
        30_000
    );

    hot.unload_before(DAY + 300_000);
    assert!(query_hot(&mut cache, &hot, window_a).unwrap().is_empty());
    assert_eq!(
        query_hot(&mut cache, &hot, window_b).unwrap()[0].upload_bytes,
        30_000
    );
}

#[test]
fn hot_queries_observe_mutations_and_unloaded_overflow_across_caches() {
    let mut hot = HotAggregator::default();
    let mut overflowing = fact(DAY);
    overflowing.bucket_ms = Tier::Minute.bucket_ms();
    overflowing.upload_bytes = u64::MAX;
    hot.apply_fact(&overflowing).unwrap();
    hot.apply_fact(&overflowing).unwrap();

    let mut valid = fact(DAY + HOUR);
    valid.bucket_ms = Tier::Minute.bucket_ms();
    valid.upload_bytes = 42;
    hot.apply_fact(&valid).unwrap();

    let mut caches = [PartCache::default(), PartCache::default()];
    let valid_window = plan(DAY + HOUR, 2 * DAY);
    let overflow_window = plan(DAY, DAY + HOUR);
    for cache in &mut caches {
        assert_eq!(
            query_hot(cache, &hot, valid_window).unwrap()[0].upload_bytes,
            42
        );
    }

    let stale_rev = hot.revision().1;
    let mut extra = fact(DAY + 2 * HOUR);
    extra.bucket_ms = Tier::Minute.bucket_ms();
    extra.upload_bytes = 77;
    hot.apply_fact(&extra).unwrap();
    assert!(!hot.clear_dirty_if_revision(stale_rev));
    assert!(hot.dirty_buckets().contains(&(DAY + 2 * HOUR)));
    let current_rev = hot.revision().1;
    assert!(hot.clear_dirty_if_revision(current_rev));
    assert_eq!(hot.dirty_since_revision(), current_rev);

    for cache in &mut caches {
        assert_eq!(
            query_hot(cache, &hot, valid_window).unwrap()[0].upload_bytes,
            119
        );
        assert!(
            query_hot(cache, &hot, overflow_window)
                .unwrap_err()
                .to_string()
                .contains("CounterOverflow")
        );
    }
    hot.unload_before(DAY + HOUR);
    for cache in &mut caches {
        assert!(query_hot(cache, &hot, overflow_window).unwrap().is_empty());
    }
}

#[test]
fn application_rollup_reflects_correction_before_and_after_sealing() {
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
    let query = |backend: &TrafficEngine| {
        engine
            .execute_rollup(backend, request, projection)
            .unwrap()
            .rows
    };
    let first = query(&backend);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].traffic.upload_bytes, 180);
    assert!(first[0].category.is_some());
    let FactKey::ApplicationProtocol(app, _) = first[0].traffic.key else {
        panic!("expected application/protocol key");
    };
    assert_eq!(
        backend.resolve(DictionaryKind::Application, app.0),
        Some("unknown")
    );
    let excluded = engine
        .execute_rollup(
            &backend,
            request,
            RollupProjection {
                scope: Some(FlowScope::Unspecified),
                ..projection
            },
        )
        .unwrap();
    assert!(excluded.rows.is_empty());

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
    let mut revised = query(&backend);
    revised.sort_unstable_by_key(|row| row.traffic.key);
    assert_eq!(revised.len(), 2);
    assert_eq!(revised[0].traffic.key, first[0].traffic.key);
    assert_eq!(revised[0].traffic.upload_bytes, 140);
    let FactKey::ApplicationProtocol(video, _) = revised[1].traffic.key else {
        panic!("expected application/protocol key");
    };
    assert_eq!(
        backend.resolve(DictionaryKind::Application, video.0),
        Some("video")
    );
    assert_eq!(revised[1].traffic.upload_bytes, 40);
    maintain(&mut backend);
    let mut sealed = query(&backend);
    sealed.sort_unstable_by_key(|row| row.traffic.key);
    assert_eq!(sealed, revised);

    let page = engine
        .execute(
            &backend,
            QueryPlan {
                dimension: Dimension::Application,
                limit: 1,
                offset: 1,
                ..plan(DAY, 3 * DAY)
            },
        )
        .unwrap();
    assert_eq!(page.rows.len(), 1);
    assert_eq!(page.rows[0].key, FactKey::Application(video));
    assert_eq!(page.rows[0].upload_bytes, 40);
}

#[test]
fn rollup_chart_counts_overlapping_buckets_across_tiers() {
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
        for (from, to, expected) in [
            (DAY + 1, 2 * DAY + 1, vec![(20 * HOUR, 40), (2 * DAY, 60)]),
            (2 * DAY, 2 * DAY + 60_000, vec![(45 * HOUR, 60)]),
            (3 * DAY, 4 * DAY, vec![]),
        ] {
            let mut rows: Vec<_> = engine
                .execute_rollup(
                    &backend,
                    QueryPlan {
                        dimension,
                        ..plan(from, to)
                    },
                    projection,
                )
                .unwrap()
                .rows
                .into_iter()
                .map(|row| (row.chart_start_ms, row.traffic.upload_bytes))
                .collect();
            rows.sort_unstable();
            assert_eq!(rows, expected);
        }
    }
    let excluded = engine
        .execute_rollup(
            &backend,
            plan(DAY, 3 * DAY),
            RollupProjection {
                direction: Some(Direction::Download),
                ..projection
            },
        )
        .unwrap();
    assert!(excluded.rows.is_empty());
}

#[test]
fn rust_rollup_groups_100000_hot_rows_and_groups() {
    let mut hot = HotAggregator::default();
    for id in 0..100_000 {
        let mut fact = fact(DAY + (id % 100) as i64 * 60_000);
        fact.bucket_ms = Tier::Minute.bucket_ms();
        fact.remote_ip_id = RemoteIpId(id);
        fact.application_id = ApplicationId(id % 50);
        hot.apply_fact(&fact).unwrap();
    }
    assert_eq!(hot.fact_count(), 100_000);
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut cache = PartCache::default();
    for (dimension, width, expected) in [
        (Dimension::Application, None, 50),
        (Dimension::Total, Some(60_000), 100),
        (Dimension::Destination, Some(60_000), 100_000),
    ] {
        let plan = QueryPlan {
            dimension,
            limit: 4096,
            ..plan(DAY, 2 * DAY)
        };
        let projection = RollupProjection {
            chart_bucket_ms: width,
            ..RollupProjection::default()
        };
        let result = rust_exec::execute_rollup(
            &mut cache,
            plan,
            projection,
            &[],
            hot_query_input(&hot, plan.window),
            deadline,
        );
        let rows = result.unwrap();
        assert_eq!(rows.len(), expected);
        assert_eq!(
            rows.iter().map(|row| row.traffic.flow_count).sum::<u64>(),
            100_000
        );
    }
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

#[test]
fn query_entry_points_agree_on_hot_and_archived_traffic() {
    let (_dir, mut backend) = setup();
    let minute = i64::from(Tier::Minute.bucket_ms());
    let hot_from = 3 * DAY - 2 * HOUR;
    append(&mut backend, 1, DAY, 40);
    append(&mut backend, 2, hot_from, 60);
    append(&mut backend, 3, hot_from + minute, 80);
    maintain(&mut backend);

    let engine = QueryEngine::new(QueryLimits::default()).unwrap();
    let res = engine
        .execute(&backend, plan(DAY, hot_from + 2 * minute))
        .unwrap();
    assert_eq!(res.rows[0].upload_bytes, 180);
    let rollup = engine
        .execute_rollup(
            &backend,
            plan(DAY, hot_from + 2 * minute),
            RollupProjection::default(),
        )
        .unwrap();
    assert_eq!(rollup.rows[0].traffic.upload_bytes, 180);
    let page = engine
        .execute_rollup_page(
            &backend,
            QueryPlan {
                dimension: Dimension::Destination,
                ..plan(DAY, hot_from + 2 * minute)
            },
            RollupProjection::default(),
        )
        .unwrap();
    assert_eq!(page.total, 1);
    assert_eq!(page.rows[0].traffic.upload_bytes, 180);
}
