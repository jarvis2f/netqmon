use super::*;

#[test]
fn incremental_retention_matches_replay_across_three_hour_boundaries() {
    let (_dir, mut backend) = setup();
    // Start just before midnight so that the second advance also promotes
    // existing hour data into the day tier.
    for index in 0..6 {
        append(
            &mut backend,
            index + 1,
            BASE + DAY - 2 * HOUR + index * HOUR,
            10 + index,
        );
    }
    for index in 0..4 {
        append(
            &mut backend,
            index + 7,
            BASE + 2 * DAY - 2 * HOUR + index * HOUR,
            20 + index,
        );
    }
    let first_boundary = BASE + 3 * DAY - HOUR;
    for offset in 0..3 {
        backend
            .maintain_traffic(first_boundary + offset * HOUR, POLICY)
            .unwrap();
        assert_matches_replay(&backend);
        if offset == 0 {
            // The third hour is on the next day. Its part will have to
            // split on the next advance, preserving the still-hourly rows.
            // One pass merges every eligible run, so a second pass has no work.
            assert!(backend.compact_archive().unwrap());
            assert!(!backend.compact_archive().unwrap());
            assert_matches_replay(&backend);
        }
    }
}

#[test]
fn incremental_retention_unloads_sealed_facts_from_the_same_aggregate() {
    let (dir, mut backend) = setup();
    for index in 0..4 {
        append(&mut backend, index + 1, BASE + DAY + index * HOUR, 10);
    }
    let aggregate = |backend: &TrafficEngine| {
        let aggregate = &backend.projection().unwrap().traffic.aggregate;
        (aggregate.revision().0, aggregate.fact_count())
    };
    let (id, before) = aggregate(&backend);
    assert_eq!(before, 4);
    for index in 1..=3 {
        backend
            .maintain_traffic(BASE + 2 * DAY + index * HOUR, POLICY)
            .unwrap();
        assert_eq!(aggregate(&backend).0, id);
    }
    drop(backend);
    let reopened = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(aggregate(&reopened).1, 0);
    assert_eq!(reopened.query_window(ALL).unwrap().len(), 4);
}

#[test]
fn incremental_retention_preserves_session_dictionary_and_evidence_after_reopen() {
    let (dir, mut backend) = setup();
    backend.set_test_hot_session_evict_enabled(false);
    let mut input = batch(1, BASE, 10);
    let first = input.flows[0].clone();
    input.flows.push(FlowDelta {
        last_seen_unix_ms: BASE + DAY + 1,
        ..first.clone()
    });
    input.flows.push(FlowDelta {
        last_seen_unix_ms: BASE + 2 * DAY + 1,
        ..first.clone()
    });
    backend.append_batch(&input, &[], BASE).unwrap();
    backend.maintain_traffic(NOW, POLICY).unwrap();
    assert_matches_replay(&backend);

    let attribution = FlowAttribution {
        application_id: "youtube".into(),
        application_confidence: 0.99,
        confidence: 0.99,
        ..FlowAttribution::default()
    };
    backend
        .reclassify_flow(&input.gateway_id, &first, &attribution, NOW)
        .unwrap();
    let record = backend.session_records().unwrap().next().unwrap();
    let before = (record.fact.clone(), record.attribution.clone());
    let application = backend.dictionary_id(Application, "youtube").unwrap();
    let facts = sorted_facts(backend.query_window(ALL).unwrap());
    assert_eq!(totals(&facts), [30, 15, 6, 3]);
    assert_eq!(facts.len(), 3);
    assert!(
        facts
            .iter()
            .all(|fact| backend.resolve(Application, fact.application_id.0) == Some("youtube"))
    );
    drop(backend);

    let mut reopened = TrafficEngine::open(dir.path()).unwrap();
    let record = reopened.session_records().unwrap().next().unwrap();
    assert_eq!((record.fact.clone(), record.attribution.clone()), before);
    assert_eq!(reopened.resolve(Application, application), Some("youtube"));
    assert_eq!(sorted_facts(reopened.query_window(ALL).unwrap()), facts);
    assert_eq!(
        reopened.append_batch(&input, &[], NOW).unwrap(),
        PersistDisposition::Duplicate
    );
}

#[test]
fn late_traffic_rewrites_dirty_bucket_without_losing_compacted_neighbor() {
    let (dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 10);
    append(&mut backend, 2, BASE + HOUR, 20);
    let now = BASE + DAY + 2 * HOUR;
    backend.maintain_traffic(now, POLICY).unwrap();
    assert!(backend.compact_archive().unwrap());
    assert_matches_replay(&backend);
    let generation = backend.archive.snapshot().unwrap().unwrap().generation();

    append(&mut backend, 3, BASE, 30);
    assert_eq!(
        backend.archive.snapshot().unwrap().unwrap().generation(),
        generation
    );
    assert_eq!(backend.dirty_archive().unwrap().len(), 1);
    let facts = sorted_facts(backend.query_window(ALL).unwrap());
    assert_eq!(
        facts.iter().map(|f| f.upload_bytes).collect::<Vec<_>>(),
        [40, 20]
    );
    assert_eq!(totals(&facts), [60, 30, 6, 3]);
    drop(backend);
    let reopened = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(sorted_facts(reopened.query_window(ALL).unwrap()), facts);
}

#[test]
fn cold_minute_preserves_thirty_days_of_minute_precision() {
    let (dir, mut backend) = setup();
    let now = 40 * DAY;
    let points = [
        now - 30 * DAY,
        now - 7 * DAY,
        now - DAY,
        now - 2 * HOUR - 60_000,
        now - 2 * HOUR,
        now - 60_000,
    ];
    for (index, at) in points.into_iter().enumerate() {
        append(&mut backend, index as u64 + 1, at, 10);
    }
    assert_eq!(
        backend.projection().unwrap().traffic.aggregate.fact_count(),
        6
    );
    backend
        .maintain_traffic(
            now,
            TrafficRetention {
                minute_days: 30,
                hour_days: 60,
                day_days: 90,
            },
        )
        .unwrap();
    let traffic = &backend.projection().unwrap().traffic;
    assert_eq!(traffic.layout.hot_minute_from(), (now - 2 * HOUR) as i64);
    assert_eq!(traffic.aggregate.fact_count(), 2);
    let snapshot = backend.archive.snapshot().unwrap().unwrap();
    let cold = backend.archive.query(&snapshot, Tier::Minute, ALL).unwrap();
    assert_eq!(cold.len(), 4);
    assert_matches_replay(&backend);
    drop(snapshot);
    drop(backend);

    let reopened = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(
        reopened
            .projection()
            .unwrap()
            .traffic
            .aggregate
            .fact_count(),
        2
    );
    for days in [1, 7, 30] {
        let from = now - days * DAY;
        let facts = reopened.query_window(window(from, now)).unwrap();
        let actual = facts
            .iter()
            .map(|fact| (fact.bucket_start_ms as u64, fact.bucket_ms))
            .collect::<Vec<_>>();
        let expected = points
            .into_iter()
            .filter(|&point| point >= from)
            .map(|point| (point, Tier::Minute.bucket_ms()))
            .collect::<Vec<_>>();
        assert_eq!(actual, expected);
        let count = expected.len() as u64;
        assert_eq!(totals(&facts), [10 * count, 5 * count, 2 * count, count]);
    }
}

#[test]
fn dirty_cold_minute_replaces_only_its_bucket_and_preserves_the_pinned_generation() {
    let (_dir, mut backend) = setup();
    let minute = i64::from(Tier::Minute.bucket_ms()) as u64;
    let now = BASE + 6 * HOUR;
    append(&mut backend, 1, BASE, 10);
    append(&mut backend, 2, BASE + minute, 20);
    backend.maintain_traffic(now, POLICY).unwrap();
    assert!(backend.compact_archive().unwrap());
    let pin = backend.archive.snapshot().unwrap().unwrap();
    assert_eq!(pin.entries_for_query().unwrap().len(), 1);

    append(&mut backend, 3, BASE, 30);
    let traffic = &backend.projection().unwrap().traffic;
    assert_eq!(traffic.dirty_archive, BTreeSet::from([BASE as i64]));
    assert_eq!(traffic.aggregate.fact_count(), 1);
    let updated = backend.query_window(ALL).unwrap();
    assert_eq!(totals(&updated), [60, 30, 6, 3]);
    assert_eq!(
        updated.iter().map(|f| f.upload_bytes).collect::<Vec<_>>(),
        [40, 20]
    );

    backend.maintain_traffic(now + HOUR, POLICY).unwrap();
    let current = backend.archive.snapshot().unwrap().unwrap();
    assert!(current.generation() > pin.generation());
    assert_eq!(
        backend.archive.query(&current, Tier::Minute, ALL).unwrap(),
        updated
    );
    assert_eq!(
        backend.projection().unwrap().traffic.aggregate.fact_count(),
        0
    );
    let pinned = backend.archive.query(&pin, Tier::Minute, ALL).unwrap();
    assert_eq!(
        pinned.iter().map(|f| f.upload_bytes).collect::<Vec<_>>(),
        [10, 20]
    );
}

#[test]
fn disabling_cold_minute_rehydrates_the_archive_on_open() {
    const CHILD_DIR: &str = "NETQMON_COLD_MINUTE_TEST_CHILD_DIR";
    if let Some(path) = std::env::var_os(CHILD_DIR) {
        for _ in 0..2 {
            let backend = TrafficEngine::open(Path::new(&path)).unwrap();
            let traffic = &backend.projection().unwrap().traffic;
            assert_eq!(
                traffic.layout.hot_minute_from(),
                traffic.layout.minute_from()
            );
            assert_eq!(traffic.aggregate.fact_count(), 3);
            let snapshot = backend.archive.snapshot().unwrap().unwrap();
            assert!(
                backend
                    .archive
                    .query(&snapshot, Tier::Minute, ALL)
                    .unwrap()
                    .is_empty()
            );
            assert_eq!(totals(&backend.query_window(ALL).unwrap()), [100, 50, 8, 4]);
        }
        return;
    }

    let (dir, mut backend) = setup();
    let now = BASE + 6 * HOUR;
    append(&mut backend, 1, BASE, 10);
    append(&mut backend, 2, BASE + HOUR, 20);
    append(&mut backend, 3, now - HOUR, 30);
    backend.maintain_traffic(now, POLICY).unwrap();
    assert_eq!(
        backend.projection().unwrap().traffic.aggregate.fact_count(),
        1
    );
    append(&mut backend, 4, BASE, 40);
    drop(backend);

    let test = format!(
        "{}::disabling_cold_minute_rehydrates_the_archive_on_open",
        module_path!().split_once("::").unwrap().1
    );
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &test])
        .env(CHILD_DIR, dir.path())
        .env("NETQMON_COLD_MINUTE", "false")
        .output()
        .unwrap();
    assert!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn failed_retention_publish_recovers_previous_layout_and_can_retry() {
    let (dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 10);
    let before = backend.query_window(ALL).unwrap();
    let blocker = backend.archive.directory().join("manifest-1.json.tmp");
    fs::create_dir(&blocker).unwrap();
    assert!(backend.maintain_traffic(NOW, POLICY).is_err());
    assert!(backend.test_has_projection());
    assert_eq!(backend.query_window(ALL).unwrap(), before);
    assert!(backend.archive.snapshot().unwrap().is_none());
    assert!(dir.path().join("projection-1.json.zst").is_file());
    fs::remove_dir(blocker).unwrap();
    drop(backend);

    let mut reopened = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(reopened.query_window(ALL).unwrap(), before);
    reopened.maintain_traffic(NOW, POLICY).unwrap();
    assert_eq!(
        reopened
            .projection()
            .unwrap()
            .traffic
            .aggregate
            .fact_count(),
        0
    );
    assert_matches_replay(&reopened);
}

#[test]
fn checkpoint_rotation_reclaims_bounded_segments_and_recovers_reference_state() {
    let (dir, mut backend) = setup();
    let (_reference_dir, mut reference) = setup();
    for round in 0..4 {
        let at = BASE + round * HOUR;
        append(&mut backend, round + 1, at, 10 + round);
        append(&mut reference, round + 1, at, 10 + round);
        let mut projection = backend.projection.take().unwrap();
        let layout = projection.traffic.layout;
        let cool_before = projection.cool_cutoff_from_latest();
        TrafficEngine::publish_checkpoint(
            &backend.archive,
            &backend.contrib_archive,
            &backend.ingest,
            &mut projection,
            layout,
            cool_before,
        )
        .unwrap();
        TrafficEngine::rotate(
            &backend.archive,
            &backend.contrib_archive,
            backend.session_archive.as_ref(),
            &mut backend.ingest,
            &projection,
        )
        .unwrap();
        backend.projection = Some(projection);
        backend.maintain_traffic(0, POLICY).unwrap();

        let logs: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(Result::unwrap)
            .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "log"))
            .collect();
        assert_eq!(logs.len(), 2);
        assert_eq!(
            logs.iter()
                .map(|entry| entry.metadata().unwrap().len())
                .sum::<u64>(),
            0
        );
        drop(backend);
        backend = TrafficEngine::open(dir.path()).unwrap();
        assert_eq!(
            sorted_facts(backend.query_window(ALL).unwrap()),
            sorted_facts(reference.query_window(ALL).unwrap())
        );
        let sessions = |backend: &TrafficEngine| {
            let mut sessions: Vec<_> = backend.sessions().unwrap().cloned().collect();
            sessions.sort_by_key(|session| session.key.started_at_ms);
            sessions
        };
        assert_eq!(sessions(&backend), sessions(&reference));
        assert_eq!(
            backend.dictionary_id(RemoteIp, "192.0.2.1"),
            reference.dictionary_id(RemoteIp, "192.0.2.1")
        );
        assert_eq!(
            backend
                .append_batch(&batch(round + 1, at, 10 + round), &[], at)
                .unwrap(),
            PersistDisposition::Duplicate
        );
    }
}

#[test]
fn manifest_publication_before_ingest_switch_recovers_and_repairs_tail() {
    use std::io::Write;
    let (dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 10);
    let expected = backend.query_window(ALL).unwrap();
    let mut projection = backend.projection.take().unwrap();
    let layout = projection.traffic.layout;
    TrafficEngine::publish_checkpoint(
        &backend.archive,
        &backend.contrib_archive,
        &backend.ingest,
        &mut projection,
        layout,
        None,
    )
    .unwrap();
    backend.projection = Some(projection);
    drop(backend);
    let journal = dir.path().join("journal-0.log");
    let len = fs::metadata(&journal).unwrap().len();
    fs::OpenOptions::new()
        .append(true)
        .open(&journal)
        .unwrap()
        .write_all(&[1, 2, 3])
        .unwrap();
    let mut backend = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(fs::metadata(journal).unwrap().len(), len);
    assert_eq!(backend.query_window(ALL).unwrap(), expected);
    assert_eq!(
        backend
            .append_batch(&batch(1, BASE, 10), &[], BASE)
            .unwrap(),
        PersistDisposition::Duplicate
    );
}

#[test]
fn rotation_defers_journal_reclamation_until_query_pin_drops() {
    let (dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 10);
    backend.maintain_traffic(NOW, POLICY).unwrap();
    let pin = crate::manifest::pin_for_query(backend.archive.directory())
        .unwrap()
        .unwrap();
    let projection = backend.projection.take().unwrap();
    TrafficEngine::rotate(
        &backend.archive,
        &backend.contrib_archive,
        backend.session_archive.as_ref(),
        &mut backend.ingest,
        &projection,
    )
    .unwrap();
    backend.projection = Some(projection);
    let retired = dir.path().join("journal-0.log");
    backend.maintain_traffic(NOW, POLICY).unwrap();
    assert!(retired.exists());
    assert!(dir.path().join("journal-0-0.log").exists());
    append(&mut backend, 2, NOW, 20);
    let mut reader = crate::journal::JournalReader::open(dir.path()).unwrap();
    assert_eq!(reader.read_next().unwrap().unwrap().seq, 0);
    assert_eq!(reader.read_next().unwrap().unwrap().seq, 1);
    assert!(reader.read_next().unwrap().is_none());
    drop(pin);
    backend.maintain_traffic(NOW, POLICY).unwrap();
    assert!(!retired.exists());
}

#[test]
fn session_retention_evicts_ended_sessions_and_preserves_recent_evidence() {
    let (dir, mut backend) = setup();
    let mut old = batch(1, BASE, 10);
    old.flows[0].policy_flow_id = "expired-policy".to_owned();
    backend.append_batch(&old, &[], BASE).unwrap();
    let now = BASE + 2 * DAY;
    let recent = batch(2, now - 1_000, 20);
    backend.append_batch(&recent, &[], now - 1_000).unwrap();
    backend.maintain_retention(now, POLICY, 1).unwrap();
    assert_eq!(backend.sessions().unwrap().count(), 1);
    assert_eq!(
        backend
            .projection()
            .unwrap()
            .sessions_by_remote_ip
            .values()
            .next()
            .unwrap()
            .len(),
        1
    );
    assert!(
        backend
            .dictionary_id(PolicyFlow, "expired-policy")
            .is_none()
    );
    let attribution = FlowAttribution {
        application_id: "youtube".into(),
        application_confidence: 0.99,
        confidence: 0.99,
        ..FlowAttribution::default()
    };
    backend
        .reclassify_flow("gateway", &recent.flows[0], &attribution, now)
        .unwrap();
    let facts = backend.query_window(ALL).unwrap();
    let youtube = ApplicationId(backend.dictionary_id(Application, "youtube").unwrap());
    assert_eq!(
        facts
            .iter()
            .filter(|fact| fact.application_id == youtube)
            .map(|fact| fact.upload_bytes)
            .sum::<u64>(),
        20
    );
    drop(backend);
    let backend = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(backend.sessions().unwrap().count(), 1);
    assert_eq!(
        backend
            .session_records()
            .unwrap()
            .next()
            .unwrap()
            .attribution
            .application_id,
        "youtube"
    );
}

#[test]
fn oversized_batch_rotates_at_the_committed_batch_boundary() {
    let (dir, mut backend) = setup();
    backend.set_test_hot_session_max_bytes(u64::MAX);
    append(&mut backend, 1, BASE, 10);
    assert!(backend.archive.snapshot().unwrap().is_none());
    let mut input = batch(2, BASE + HOUR, 10);
    input.flows[0].source_segment = "x".repeat(16 * 1024 * 1024);
    backend.append_batch(&input, &[], BASE).unwrap();
    assert!(!dir.path().join("journal-0.log").exists());
    assert_eq!(
        fs::metadata(dir.path().join("journal-2.log"))
            .unwrap()
            .len(),
        0
    );
    assert_eq!(backend.archive.snapshot().unwrap().unwrap().generation(), 1);
    assert!(dir.path().join("projection-1.json.zst").is_file());
    assert!(!dir.path().join("projection-2.json.zst").exists());
    drop(backend);
    let backend = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(
        backend
            .session_records()
            .unwrap()
            .find(|record| !record.source_segment.is_empty())
            .unwrap()
            .source_segment
            .len(),
        input.flows[0].source_segment.len()
    );
}

#[test]
fn reopen_finishes_interrupted_rotation_without_a_second_checkpoint() {
    let (dir, mut backend) = setup();
    backend.set_test_hot_session_max_bytes(u64::MAX);
    let blocker = dir.path().join("ingest-base-1.json.tmp");
    fs::create_dir(&blocker).unwrap();
    let mut input = batch(1, BASE, 10);
    input.flows[0].source_segment = "x".repeat(16 * 1024 * 1024);
    assert!(backend.append_batch(&input, &[], BASE).is_err());
    assert!(dir.path().join("journal-0.log").exists());
    assert_eq!(backend.archive.snapshot().unwrap().unwrap().generation(), 1);
    drop(backend);
    fs::remove_dir(blocker).unwrap();

    let backend = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(backend.archive.snapshot().unwrap().unwrap().generation(), 1);
    assert_eq!(backend.ingest.base_through(), Some(0));
    assert!(!dir.path().join("journal-0.log").exists());
    assert_eq!(totals(&backend.query_window(ALL).unwrap()), [10, 5, 2, 1]);
}

#[test]
fn manifest_without_a_projection_checkpoint_recovers_from_full_journal() {
    let (dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 10);
    let expected = backend.query_window(ALL).unwrap();
    let state = backend
        .projection()
        .unwrap()
        .traffic
        .archive_state(TierLayout::default(), backend.ingest.acknowledged_through());
    backend
        .archive
        .publish(state, std::iter::empty(), &BTreeSet::new())
        .unwrap();
    assert!(
        backend
            .archive
            .snapshot()
            .unwrap()
            .unwrap()
            .checkpoint()
            .is_none()
    );
    drop(backend);
    let backend = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(backend.query_window(ALL).unwrap(), expected);
    assert_eq!(backend.sessions().unwrap().count(), 1);
}

#[test]
fn zero_traffic_lifecycle_without_a_match_creates_no_session() {
    let (dir, mut backend) = setup();
    append_flow(
        &mut backend,
        1,
        BASE,
        zero_flow(BASE, BASE + 1, FlowLifecycle::Ended),
    );
    let projection = backend.projection().unwrap();
    assert_eq!(projection.sessions.len(), 0);
    assert_eq!(projection.ambiguous_legacy_lifecycle_dropped, 1);

    backend.set_test_hot_session_evict_enabled(true);
    append_flow(
        &mut backend,
        2,
        BASE,
        traffic_flow(BASE, BASE + 1, FlowLifecycle::Ended),
    );
    let old = session_row_at(&backend, BASE);
    let now = BASE + HOUR;
    backend.maintain_traffic(now, POLICY).unwrap();
    assert_eq!(backend.sessions().unwrap().count(), 0);

    append_flow(
        &mut backend,
        3,
        now,
        zero_flow(BASE, now, FlowLifecycle::Ended),
    );
    let updated = session_row_at(&backend, BASE);
    assert_eq!(updated.session_id, old.session_id);
    assert_eq!(updated.ended_at_ms, Some(now as i64));
    assert_eq!(updated.revision, old.revision + 1);
    assert_eq!(updated.upload_bytes, old.upload_bytes);
    assert_eq!(
        backend
            .projection()
            .unwrap()
            .ambiguous_legacy_lifecycle_dropped,
        1
    );

    // The checkpoint before COW preserves the hot session if the eviction
    // checkpoint fails after the newer cold row has already been published.
    let blocker = backend.archive.directory().join("manifest-3.json.tmp");
    fs::create_dir(&blocker).unwrap();
    assert!(backend.maintain_traffic(now, POLICY).is_err());
    assert_eq!(
        backend
            .session_archive
            .as_ref()
            .unwrap()
            .lookup_session(&old.session_id)
            .unwrap(),
        Some(updated.clone())
    );
    fs::remove_dir(blocker).unwrap();
    drop(backend);
    let mut backend = TrafficEngine::open(dir.path()).unwrap();
    backend.set_test_hot_session_evict_enabled(true);
    assert_eq!(session_row_at(&backend, BASE), updated);
    backend.maintain_traffic(now, POLICY).unwrap();
    assert_eq!(backend.sessions().unwrap().count(), 0);
    assert_eq!(
        backend
            .session_by_id(&old.session_id)
            .unwrap()
            .unwrap()
            .fact
            .revision,
        updated.revision
    );
}

#[test]
fn zero_traffic_lifecycle_matches_by_policy_flow() {
    let (_dir, mut backend) = setup();
    let mut established = traffic_flow(BASE, BASE + 100, FlowLifecycle::Active);
    established.policy_flow_id = "policy-1".into();
    append_flow(&mut backend, 1, BASE + 100, established);

    // The broken agent emits a fresh first_seen on lifecycles, which misses L1.
    let mut ended = zero_flow(BASE + 5_000, BASE + 5_100, FlowLifecycle::Ended);
    ended.policy_flow_id = "policy-1".into();
    append_flow(&mut backend, 2, BASE + 5_100, ended);

    let projection = backend.projection().unwrap();
    assert_eq!(projection.sessions.len(), 1);
    let fact = &projection.sessions.values().next().unwrap().fact;
    assert_eq!(fact.key.started_at_ms, BASE);
    assert_eq!(fact.ended_at_ms, Some(BASE + 5_100));
    assert_eq!(projection.ambiguous_legacy_lifecycle_dropped, 0);
}

#[test]
fn zero_traffic_lifecycle_matches_a_unique_legacy_tuple() {
    let (_dir, mut backend) = setup();
    append_flow(
        &mut backend,
        1,
        BASE,
        traffic_flow(BASE, BASE + 100, FlowLifecycle::Active),
    );
    append_flow(
        &mut backend,
        2,
        BASE + 5_000,
        zero_flow(BASE + 5_000, BASE + 5_100, FlowLifecycle::Ended),
    );

    let projection = backend.projection().unwrap();
    assert_eq!(projection.sessions.len(), 1);
    let fact = &projection.sessions.values().next().unwrap().fact;
    assert_eq!(fact.ended_at_ms, Some(BASE + 5_100));
    assert_eq!(projection.ambiguous_legacy_lifecycle_dropped, 0);
}

#[test]
fn zero_traffic_lifecycle_with_multiple_legacy_candidates_is_dropped() {
    let (_dir, mut backend) = setup();
    append_flow(
        &mut backend,
        1,
        BASE,
        traffic_flow(BASE, BASE + 100, FlowLifecycle::Active),
    );
    append_flow(
        &mut backend,
        2,
        BASE + 100,
        traffic_flow(BASE + 100, BASE + 200, FlowLifecycle::Active),
    );
    append_flow(
        &mut backend,
        3,
        BASE + 5_000,
        zero_flow(BASE + 5_000, BASE + 5_100, FlowLifecycle::Ended),
    );

    let projection = backend.projection().unwrap();
    assert_eq!(projection.sessions.len(), 2);
    assert!(
        projection
            .sessions
            .values()
            .all(|session| session.fact.ended_at_ms.is_none())
    );
    assert_eq!(projection.ambiguous_legacy_lifecycle_dropped, 1);
}

#[test]
fn maintenance_evicts_stale_open_sessions_without_faking_an_end() {
    let (_dir, mut backend) = setup();
    append_flow(
        &mut backend,
        1,
        BASE,
        traffic_flow(BASE, BASE + 1, FlowLifecycle::Active),
    );
    backend.projection.as_mut().unwrap().stale_open_grace_ms = 1_000;

    backend.maintain_traffic(BASE + HOUR, POLICY).unwrap();
    assert_eq!(backend.projection().unwrap().sessions.len(), 0);
}

#[test]
fn hard_cap_evicts_the_least_recently_seen_ended_sessions() {
    let (_dir, mut backend) = setup();
    backend.set_test_hot_session_evict_enabled(false);
    for index in 0..3u64 {
        let at = BASE + index * 1_000;
        append_flow(
            &mut backend,
            index + 1,
            at,
            traffic_flow(at, at + 1, FlowLifecycle::Ended),
        );
    }
    backend.projection.as_mut().unwrap().max_sessions = 2;

    backend.maintain_traffic(BASE + HOUR, POLICY).unwrap();
    let projection = backend.projection().unwrap();
    assert_eq!(projection.sessions.len(), 2);
    assert!(
        projection
            .sessions
            .values()
            .all(|session| session.fact.key.started_at_ms != BASE)
    );
}

#[test]
fn open_prunes_a_ghost_only_after_replaying_tail_evidence() {
    let (dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 10);

    // Simulate a legacy projection checkpoint that still holds a zero-traffic
    // ghost created by the old unconditional insert.
    let ghost_flow = zero_flow(BASE + 1_000, BASE + 1_001, FlowLifecycle::Active);
    let gateway_id = GatewayId(backend.dictionary_id(Gateway, "gateway").unwrap());
    let ghost_key = Flow::new(&ghost_flow, &FlowAttribution::default())
        .unwrap()
        .key(gateway_id, BASE + 1_000)
        .unwrap();
    let mut projection = backend.projection.take().unwrap();
    projection
        .sessions
        .insert(ghost_key, Session::new(ghost_key));
    projection
        .sessions_by_remote_ip
        .entry(ghost_key.remote_ip)
        .or_default()
        .push(ghost_key);
    let layout = projection.traffic.layout;
    TrafficEngine::publish_checkpoint(
        &backend.archive,
        &backend.contrib_archive,
        &backend.ingest,
        &mut projection,
        layout,
        None,
    )
    .unwrap();
    backend.projection = Some(projection);

    // Tail evidence reclassifies the ghost, so replay must still resolve it
    // before pruning runs.
    let attribution = FlowAttribution {
        application_id: "ghost-app".into(),
        application_confidence: 0.9,
        confidence: 0.9,
        ..FlowAttribution::default()
    };
    backend
        .reclassify_flow("gateway", &ghost_flow, &attribution, BASE + 2_000)
        .unwrap();
    drop(backend);

    let backend = TrafficEngine::open(dir.path()).unwrap();
    let projection = backend.projection().unwrap();
    assert_eq!(projection.sessions.len(), 1);
    assert!(!projection.sessions.contains_key(&ghost_key));
    assert_eq!(backend.sessions().unwrap().count(), 1);
}

#[test]
fn contrib_cooling_archives_older_than_60s_keeps_recent_and_preserves_totals() {
    let (dir, mut backend) = setup();
    let mut f1 = traffic_flow(BASE + 1_000, BASE + 1_000, FlowLifecycle::Active);
    f1.upload_bytes = 100;
    f1.download_bytes = 50;
    f1.packets = 2;
    let mut f2 = traffic_flow(BASE + 1_000, BASE + 61_000, FlowLifecycle::Active);
    f2.upload_bytes = 200;
    f2.download_bytes = 100;
    f2.packets = 3;
    let mut f3 = traffic_flow(BASE + 1_000, BASE + 140_000, FlowLifecycle::Active);
    f3.upload_bytes = 300;
    f3.download_bytes = 150;
    f3.packets = 4;

    append_flow(&mut backend, 1, BASE + 1_000, f1);
    append_flow(&mut backend, 2, BASE + 61_000, f2);
    append_flow(&mut backend, 3, BASE + 140_000, f3);

    let before_query = totals(&backend.query_window(ALL).unwrap());
    assert_eq!(before_query, [600, 300, 9, 3]);

    // Cutoff = BASE + 130_000: t1 and t2 are < cutoff; t3 is >= cutoff.
    backend
        .maintain_retention(BASE + 190_000, POLICY, 1)
        .unwrap();

    let projection = backend.projection().unwrap();
    assert_eq!(projection.sessions.len(), 1);
    let session = projection.sessions.values().next().unwrap();
    // Long-lived active flow stays open and keeps cumulative session totals.
    assert!(session.fact.ended_at_ms.is_none());
    assert_eq!(session.fact.upload_bytes, 600);
    assert_eq!(session.fact.download_bytes, 300);
    assert_eq!(session.fact.packets, 9);
    // Only <60s entry (t3) remains hot.
    assert_eq!(session.contributions.0.len(), 1);
    let hot_entry = session.contributions.0.values().next().unwrap();
    assert_eq!(hot_entry.total.max_event_at_ms, (BASE + 140_000) as i64);
    assert_eq!(hot_entry.total.upload_bytes, 300);

    // Query totals remain unchanged.
    assert_eq!(totals(&backend.query_window(ALL).unwrap()), before_query);

    // contrib-archive contains cpart + cidx with the 2 cooled rows indexed by session_id.
    let sid = session.cursor_id.as_deref().unwrap().to_owned();
    let pulled = backend
        .contrib_archive
        .pull_session_contributions(&sid, None)
        .unwrap();
    assert_eq!(pulled.len(), 2);
    assert_eq!(pulled[0].max_event_at_ms, (BASE + 1_000) as i64);
    assert_eq!(pulled[0].upload_bytes, 100);
    assert_eq!(pulled[1].max_event_at_ms, (BASE + 61_000) as i64);
    assert_eq!(pulled[1].upload_bytes, 200);
    let contrib_snap = backend.contrib_archive.pin_for_query().unwrap().unwrap();
    assert_eq!(contrib_snap.manifest.total_rows, 2);
    assert!(
        dir.path()
            .join("contrib-archive")
            .join(&contrib_snap.manifest.entries[0].filename)
            .is_file()
    );
    assert!(
        dir.path()
            .join("contrib-archive")
            .join(&contrib_snap.manifest.entries[0].index_filename)
            .is_file()
    );
    drop(contrib_snap);

    // Exact boundary: max_event_at_ms == now - 60_000 stays hot; 1ms later cools it.
    backend
        .maintain_retention(BASE + 200_000, POLICY, 1)
        .unwrap();
    assert_eq!(
        backend
            .projection()
            .unwrap()
            .sessions
            .values()
            .next()
            .unwrap()
            .contributions
            .0
            .len(),
        1
    );
    backend
        .maintain_retention(BASE + 200_001, POLICY, 1)
        .unwrap();
    assert_eq!(
        backend
            .projection()
            .unwrap()
            .sessions
            .values()
            .next()
            .unwrap()
            .contributions
            .0
            .len(),
        0
    );
    let pulled_all = backend
        .contrib_archive
        .pull_session_contributions(&sid, None)
        .unwrap();
    assert_eq!(pulled_all.len(), 3);
    assert_eq!(pulled_all.iter().map(|r| r.upload_bytes).sum::<u64>(), 600);
}

#[test]
fn contrib_cooling_is_idempotent_across_repeated_maintain_and_checkpoint_reopen() {
    let (dir, mut backend) = setup();
    let mut f1 = traffic_flow(BASE + 1_000, BASE + 1_000, FlowLifecycle::Active);
    f1.upload_bytes = 100;
    let mut f2 = traffic_flow(BASE + 1_000, BASE + 61_000, FlowLifecycle::Active);
    f2.upload_bytes = 200;
    let mut f3 = traffic_flow(BASE + 1_000, BASE + 200_000, FlowLifecycle::Ended);
    f3.upload_bytes = 300;
    append_flow(&mut backend, 1, BASE + 1_000, f1);
    append_flow(&mut backend, 2, BASE + 61_000, f2);

    backend
        .maintain_retention(BASE + 150_000, POLICY, 1)
        .unwrap();
    let gen_after_first = backend
        .contrib_archive
        .pin_for_query()
        .unwrap()
        .unwrap()
        .generation();
    assert_eq!(gen_after_first, 1);

    // Repeated maintain at the same timestamp is completely idempotent.
    backend
        .maintain_retention(BASE + 150_000, POLICY, 1)
        .unwrap();
    backend
        .maintain_retention(BASE + 150_000, POLICY, 1)
        .unwrap();
    let snap = backend.contrib_archive.pin_for_query().unwrap().unwrap();
    assert_eq!(snap.generation(), 1);
    assert_eq!(snap.manifest.total_rows, 2);
    drop(snap);

    // Append tail delta after checkpoint, reopen, verify totals and no duplicate cooling.
    append_flow(&mut backend, 3, BASE + 200_000, f3);
    let expected_totals = totals(&backend.query_window(ALL).unwrap());
    assert_eq!(expected_totals, [600, 0, 3, 3]);
    drop(backend);

    let mut reopened = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(
        totals(&reopened.query_window(ALL).unwrap()),
        expected_totals
    );
    let hot_contribs: usize = reopened
        .projection()
        .unwrap()
        .sessions
        .values()
        .map(|s| s.contributions.0.len())
        .sum();
    // Only the post-checkpoint tail delta (BASE + 200_000) is hot.
    assert_eq!(hot_contribs, 1);
    let sid = reopened
        .projection()
        .unwrap()
        .sessions
        .values()
        .next()
        .unwrap()
        .cursor_id
        .as_deref()
        .unwrap()
        .to_owned();

    // Maintaining at BASE + 270_000 cools ONLY the tail delta, yielding 3 total cold rows.
    reopened
        .maintain_retention(BASE + 270_000, POLICY, 1)
        .unwrap();
    let snap = reopened.contrib_archive.pin_for_query().unwrap().unwrap();
    assert_eq!(snap.manifest.total_rows, 3);
    drop(snap);
    let cold_rows = reopened
        .contrib_archive
        .pull_session_contributions(&sid, None)
        .unwrap();
    assert_eq!(cold_rows.len(), 3);
    assert_eq!(cold_rows.iter().map(|r| r.upload_bytes).sum::<u64>(), 600);
}

#[test]
fn contrib_cooling_manifest_failure_preserves_hot_data_and_rolls_back_on_reopen() {
    // Part A: contrib-archive manifest failure preserves hot contributions in memory and on reopen.
    {
        let (dir, mut backend) = setup();
        append(&mut backend, 1, BASE, 100);
        let blocker = backend
            .contrib_archive
            .directory()
            .join("manifest-1.json.tmp");
        fs::create_dir(&blocker).unwrap();

        let mut projection = backend.projection.take().unwrap();
        let layout = projection.traffic.layout;
        assert!(
            TrafficEngine::publish_checkpoint(
                &backend.archive,
                &backend.contrib_archive,
                &backend.ingest,
                &mut projection,
                layout,
                Some((BASE + 120_000) as i64),
            )
            .is_err()
        );
        // Hot contribution must still be present in projection when manifest commit fails.
        assert_eq!(
            projection
                .sessions
                .values()
                .next()
                .unwrap()
                .contributions
                .0
                .len(),
            1
        );
        backend.projection = Some(projection);

        assert!(
            backend
                .maintain_retention(BASE + 120_000, POLICY, 1)
                .is_err()
        );
        fs::remove_dir(&blocker).unwrap();
        drop(backend);

        let mut reopened = TrafficEngine::open(dir.path()).unwrap();
        assert!(reopened.contrib_archive.pin_for_query().unwrap().is_none());
        assert_eq!(
            reopened
                .projection()
                .unwrap()
                .sessions
                .values()
                .next()
                .unwrap()
                .contributions
                .0
                .len(),
            1
        );
        reopened
            .maintain_retention(BASE + 120_000, POLICY, 1)
            .unwrap();
        assert_eq!(
            reopened
                .contrib_archive
                .pin_for_query()
                .unwrap()
                .unwrap()
                .manifest
                .total_rows,
            1
        );
    }

    // Part B: traffic-archive manifest failure after contrib-archive commit rolls back on reopen.
    {
        let (dir, mut backend) = setup();
        append(&mut backend, 1, BASE, 100);
        let blocker = backend.archive.directory().join("manifest-1.json.tmp");
        fs::create_dir(&blocker).unwrap();

        assert!(
            backend
                .maintain_retention(BASE + 120_000, POLICY, 1)
                .is_err()
        );
        // contrib-archive manifest-1 was staged, while traffic-archive manifest-1 failed.
        assert!(backend.contrib_archive.pin_for_query().unwrap().is_some());
        assert!(backend.archive.snapshot().unwrap().is_none());
        fs::remove_dir(&blocker).unwrap();
        drop(backend);

        let mut reopened = TrafficEngine::open(dir.path()).unwrap();
        // Uncommitted contrib manifest rolled back cleanly so journal replay preserves hot data.
        assert!(reopened.contrib_archive.pin_for_query().unwrap().is_none());
        assert_eq!(
            reopened
                .projection()
                .unwrap()
                .sessions
                .values()
                .next()
                .unwrap()
                .contributions
                .0
                .len(),
            1
        );
        reopened
            .maintain_retention(BASE + 120_000, POLICY, 1)
            .unwrap();
        let snap = reopened.contrib_archive.pin_for_query().unwrap().unwrap();
        assert_eq!(snap.manifest.total_rows, 1);
    }
}

#[test]
fn contrib_cooling_on_rotation_preserves_dict_refs_and_recovers() {
    let (dir, mut backend) = setup();
    backend.set_test_hot_session_max_bytes(u64::MAX);
    let b1 = batch(1, BASE, 100);
    let attr = FlowAttribution {
        domain: Some("cool-dict.example".to_owned()),
        application_id: "app-a".to_owned(),
        application_confidence: 0.9,
        confidence: 0.9,
        ..FlowAttribution::default()
    };
    backend.append_batch(&b1, &[attr], BASE).unwrap();

    // Force ingest rotation 1 hour later via oversized segment payload.
    let mut b2 = batch(2, BASE + HOUR, 200);
    b2.flows[0].client_port += 1;
    b2.flows[0].remote_ip = vec![198, 51, 100, 9];
    b2.flows[0].source_segment = "x".repeat(16 * 1024 * 1024);
    backend.append_batch(&b2, &[], BASE + HOUR).unwrap();

    // Session 1's >60s contribution cooled during rotation checkpoint, while session 2 stayed hot.
    let snap = backend.contrib_archive.pin_for_query().unwrap().unwrap();
    assert_eq!(snap.manifest.total_rows, 1);
    drop(snap);

    // Cold contribution's Domain and RemoteIp dictionary entries survived segment rotation.
    assert!(backend.dictionary_id(Domain, "cool-dict.example").is_some());
    assert!(backend.dictionary_id(RemoteIp, "192.0.2.1").is_some());
    drop(backend);

    let reopened = TrafficEngine::open(dir.path()).unwrap();
    assert!(
        reopened
            .dictionary_id(Domain, "cool-dict.example")
            .is_some()
    );
    assert!(reopened.dictionary_id(RemoteIp, "192.0.2.1").is_some());
    assert_eq!(
        totals(&reopened.query_window(ALL).unwrap()),
        [300, 150, 4, 2]
    );
    assert_eq!(
        reopened
            .contrib_archive
            .pin_for_query()
            .unwrap()
            .unwrap()
            .manifest
            .total_rows,
        1
    );
}

#[test]
fn cold_contrib_pullback_conserves_across_minute_hour_day_and_dim_changes() {
    let (dir, mut backend) = setup();
    let started_at = BASE + 3 * HOUR + 1_000;
    let now = BASE + 3 * DAY + 3 * HOUR;
    let mac = vec![2, 0, 0, 0, 0, 9];

    let make_delta = |at: u64, upload: u64, scope: FlowScope, with_mac: bool| {
        let mut f = traffic_flow(started_at, at, FlowLifecycle::Active);
        f.scope = scope as i32;
        f.upload_bytes = upload;
        f.download_bytes = upload / 2;
        f.packets = upload / 100;
        if with_mac {
            f.client_mac = mac.clone();
        }
        f
    };

    let attr_a = attributed_app("app-a", 0.5, "ordinary");
    for (seq, (at, upload)) in [
        (started_at, 100),                        // Cold Day (BASE)
        (BASE + DAY + 3 * HOUR + 1_000, 200),     // Cold Hour
        (BASE + 2 * DAY + 4 * HOUR + 1_000, 300), // Cold Minute
        (now - 10_000, 400),                      // Hot Minute (<60s)
    ]
    .into_iter()
    .enumerate()
    {
        let input = TelemetryBatch {
            gateway_id: "gateway".into(),
            boot_id: "boot".into(),
            sequence: seq as u64 + 1,
            sent_at: at,
            flows: vec![make_delta(at, upload, FlowScope::Internal, false)],
            ..TelemetryBatch::default()
        };
        backend
            .append_batch(&input, std::slice::from_ref(&attr_a), at)
            .unwrap();
    }

    backend.maintain_traffic(now, POLICY).unwrap();
    let sid = backend
        .projection()
        .unwrap()
        .sessions
        .values()
        .next()
        .unwrap()
        .session_id(&backend.ingest)
        .unwrap();
    let cooled = backend
        .contrib_archive
        .pull_session_contributions(&sid, None)
        .unwrap();
    assert_eq!(cooled.len(), 3);
    assert_eq!(
        backend
            .projection()
            .unwrap()
            .sessions
            .values()
            .next()
            .unwrap()
            .contributions
            .0
            .len(),
        1
    );

    // Delta 5 brings device_id + scope change (Internal -> Internet) + app-a -> app-b.
    let attr_b = attributed_app("app-b", 0.7, "ordinary");
    let d5_at = now - 5_000;
    let b5 = TelemetryBatch {
        gateway_id: "gateway".into(),
        boot_id: "boot".into(),
        sequence: 5,
        sent_at: d5_at,
        device_observations: vec![netqmon_protocol::v1::DeviceObservation {
            mac: mac.clone(),
            ip: vec![10, 0, 0, 2],
            hostname: "dev-9".into(),
            last_seen_unix_ms: d5_at,
            dhcp: None,
        }],
        flows: vec![make_delta(d5_at, 500, FlowScope::Internet, true)],
        ..TelemetryBatch::default()
    };
    backend.append_batch(&b5, &[attr_b], d5_at).unwrap();

    // Late Evidence upgrades app-b -> app-c with domain + streaming role.
    let attr_c = FlowAttribution {
        domain: Some("video.example".into()),
        application_id: "app-c".into(),
        category_id: "media".into(),
        traffic_role: "streaming".into(),
        application_confidence: 0.99,
        confidence: 0.99,
        ..FlowAttribution::default()
    };
    let ev_flow = make_delta(d5_at, 0, FlowScope::Internet, true);
    backend
        .reclassify_flow("gateway", &ev_flow, &attr_c, now + 1_000)
        .unwrap();

    let expected_device = backend.device_id("gateway", &mac).unwrap();
    let expected_app = backend.dictionary_id(Application, "app-c").unwrap();
    let expected_domain = backend.dictionary_id(Domain, "video.example").unwrap();

    let verify_state = |engine: &TrafficEngine| {
        let facts = sorted_facts(engine.query_window(ALL).unwrap());
        assert_eq!(totals(&facts), [1_500, 750, 15, 5]);
        assert_eq!(facts.len(), 4);
        assert!(facts.iter().any(|f| f.bucket_ms == Tier::Day.bucket_ms()));
        assert!(facts.iter().any(|f| f.bucket_ms == Tier::Hour.bucket_ms()));
        assert_eq!(
            facts
                .iter()
                .filter(|f| f.bucket_ms == Tier::Minute.bucket_ms())
                .count(),
            2
        );
        for fact in &facts {
            assert_eq!(fact.device_id, expected_device);
            assert_eq!(fact.scope, FlowScope::Internet);
            assert_eq!(fact.application_id.0, expected_app);
            assert_eq!(fact.domain_id.0, expected_domain);
        }
        let cold = engine
            .contrib_archive
            .pull_session_contributions(&sid, None)
            .unwrap();
        assert_eq!(cold.len(), 3);
        for row in &cold {
            assert_eq!(row.device_id, expected_device.0);
            assert_eq!(row.scope, FlowScope::Internet as u8);
            assert_eq!(row.application_id, expected_app);
            assert_eq!(row.domain_id, expected_domain);
            assert_eq!(row.traffic_role, traffic_role_code("streaming"));
            assert_eq!(row.contrib_version, 3);
        }
    };

    verify_state(&backend);
    drop(backend);

    let mut reopened = TrafficEngine::open(dir.path()).unwrap();
    verify_state(&reopened);
    reopened.maintain_traffic(now + 2 * HOUR, POLICY).unwrap();
    assert_matches_replay(&reopened);
}

#[test]
fn cold_contrib_cow_failure_leaves_memory_and_archive_intact_and_recovers_on_reopen() {
    let (dir, mut backend) = setup();
    backend.set_test_hot_session_evict_enabled(false);
    let b = batch(1, BASE, 100);
    backend.append_batch(&b, &[], BASE).unwrap();
    backend
        .maintain_retention(BASE + 120_000, POLICY, 1)
        .unwrap();

    let sid = backend
        .projection()
        .unwrap()
        .sessions
        .values()
        .next()
        .unwrap()
        .session_id(&backend.ingest)
        .unwrap();
    let blocker = backend
        .contrib_archive
        .directory()
        .join("manifest-2.json.tmp");
    fs::create_dir(&blocker).unwrap();

    // Part A: Direct Projection::apply failure must leave memory untouched.
    let youtube = FlowAttribution {
        application_id: "youtube".into(),
        application_confidence: 0.99,
        confidence: 0.99,
        ..FlowAttribution::default()
    };
    let ev_flow = Flow::new(&b.flows[0], &youtube).unwrap();
    {
        let archive_read = ArchiveRead {
            archive: &backend.archive,
            snapshot: OnceCell::new(),
        };
        let proj = backend.projection.as_mut().unwrap();
        let before_attr = proj.sessions.values().next().unwrap().attribution.clone();
        let before_app = proj.sessions.values().next().unwrap().fact.application_id;
        let before_dirty = proj.traffic.dirty_archive.clone();
        let before_facts = proj.traffic.aggregate.fact_count();
        let before_insights = proj.insights.total_counts();

        let err = proj.apply(
            &backend.ingest,
            Event::Evidence {
                gateway: "gateway".into(),
                flow: Box::new(ev_flow),
            },
            (BASE + 130_000) as i64,
            Some(&archive_read),
            Some(&mut backend.contrib_archive),
            &mut SessionBaselines::Archive(SessionArchiveRead::new(
                backend.session_archive.as_ref(),
            )),
        );
        assert!(err.is_err());

        let session = proj.sessions.values().next().unwrap();
        assert_eq!(session.attribution, before_attr);
        assert_eq!(session.fact.application_id, before_app);
        assert_eq!(proj.traffic.dirty_archive, before_dirty);
        assert_eq!(proj.traffic.aggregate.fact_count(), before_facts);
        assert_eq!(proj.insights.total_counts(), before_insights);
        assert_eq!(
            backend
                .contrib_archive
                .pin_for_query()
                .unwrap()
                .unwrap()
                .generation(),
            1
        );
    }

    // Part B: reclassify_flow fails at COW after journaling Evidence, then recovers on reopen.
    assert!(
        backend
            .reclassify_flow("gateway", &b.flows[0], &youtube, BASE + 130_000)
            .is_err()
    );
    fs::remove_dir(&blocker).unwrap();
    drop(backend);

    let mut reopened = TrafficEngine::open(dir.path()).unwrap();
    let facts = reopened.query_window(ALL).unwrap();
    assert_eq!(totals(&facts), [100, 50, 2, 1]);
    assert_eq!(
        reopened.resolve(Application, facts[0].application_id.0),
        Some("youtube")
    );

    // Reclaim while contrib gen 2 is uncommitted relative to traffic checkpoint 1 must preserve
    // gen 1 so a subsequent reopen rollback + tail replay still succeeds.
    reopened
        .maintain_retention(BASE + 130_000, POLICY, 1)
        .unwrap();
    drop(reopened);

    let reopened_again = TrafficEngine::open(dir.path()).unwrap();
    let facts_again = reopened_again.query_window(ALL).unwrap();
    assert_eq!(facts_again, facts);
    let cold = reopened_again
        .contrib_archive
        .pull_session_contributions(&sid, None)
        .unwrap();
    assert_eq!(cold.len(), 1);
    assert_eq!(
        reopened_again.resolve(Application, cold[0].application_id),
        Some("youtube")
    );
}

#[test]
fn cold_contrib_reattribution_is_idempotent_across_duplicate_evidence_maintain_and_reopen() {
    let (dir, mut backend) = setup();
    backend.set_test_hot_session_evict_enabled(false);
    let b = batch(1, BASE, 100);
    let attr_a = attributed_app("app-a", 0.6, "ordinary");
    backend.append_batch(&b, &[attr_a], BASE).unwrap();
    backend
        .maintain_retention(BASE + 120_000, POLICY, 1)
        .unwrap();

    let attr_b = attributed_app("app-b", 0.7, "ordinary");
    backend
        .reclassify_flow("gateway", &b.flows[0], &attr_b, BASE + 130_000)
        .unwrap();

    let gen_after_first = backend
        .contrib_archive
        .pin_for_query()
        .unwrap()
        .unwrap()
        .generation();
    let corr_after_first = backend.projection().unwrap().traffic.next_correction_id;
    let ev_after_first = backend.projection().unwrap().evidence_count;

    // Duplicate Evidence is a complete no-op.
    backend
        .reclassify_flow("gateway", &b.flows[0], &attr_b, BASE + 131_000)
        .unwrap();
    assert_eq!(
        backend
            .contrib_archive
            .pin_for_query()
            .unwrap()
            .unwrap()
            .generation(),
        gen_after_first
    );
    assert_eq!(
        backend.projection().unwrap().traffic.next_correction_id,
        corr_after_first
    );
    assert_eq!(backend.projection().unwrap().evidence_count, ev_after_first);

    // Higher confidence for the same app IDs updates confidence without redundant COW or transfer.
    let attr_b_hi = attributed_app("app-b", 0.9, "ordinary");
    backend
        .reclassify_flow("gateway", &b.flows[0], &attr_b_hi, BASE + 132_000)
        .unwrap();
    assert_eq!(
        backend
            .contrib_archive
            .pin_for_query()
            .unwrap()
            .unwrap()
            .generation(),
        gen_after_first
    );
    assert_eq!(
        backend.projection().unwrap().traffic.next_correction_id,
        corr_after_first
    );

    // Repeated maintain and reopen preserve identical traffic, insights, and cold rows.
    backend
        .maintain_retention(BASE + 140_000, POLICY, 1)
        .unwrap();
    backend
        .maintain_retention(BASE + 140_000, POLICY, 1)
        .unwrap();
    let expected_facts = sorted_facts(backend.query_window(ALL).unwrap());
    let expected_insights = backend.projection().unwrap().insights.total_counts();
    let sid = backend
        .projection()
        .unwrap()
        .sessions
        .values()
        .next()
        .unwrap()
        .session_id(&backend.ingest)
        .unwrap();
    let expected_cold = backend
        .contrib_archive
        .pull_session_contributions(&sid, None)
        .unwrap();
    drop(backend);

    let mut reopened = TrafficEngine::open(dir.path()).unwrap();
    reopened.set_test_hot_session_evict_enabled(false);
    reopened
        .maintain_retention(BASE + 140_000, POLICY, 1)
        .unwrap();
    assert_eq!(
        sorted_facts(reopened.query_window(ALL).unwrap()),
        expected_facts
    );
    assert_eq!(
        reopened.projection().unwrap().insights.total_counts(),
        expected_insights
    );
    assert_eq!(
        reopened
            .contrib_archive
            .pull_session_contributions(&sid, None)
            .unwrap(),
        expected_cold
    );
}
