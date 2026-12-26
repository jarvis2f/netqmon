use super::*;

#[test]
fn cold_session_archive_opens_and_round_trips_a_mapped_session() {
    use crate::cold::manifest::SessionArchiveState;

    let (dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 10);
    let archive = backend.session_archive.as_ref().unwrap();
    assert_eq!(archive.directory(), dir.path().join("sessions-archive"));
    assert!(archive.pin_for_query().unwrap().is_none());

    let session = backend
        .projection()
        .unwrap()
        .sessions
        .values()
        .next()
        .unwrap();
    let row = cold_session_row(session).unwrap();
    assert_eq!(
        row.session_id,
        session_id_string(&session.fact.key, "gateway")
    );
    assert_eq!(
        (row.upload_bytes, row.download_bytes, row.packets),
        (10, 5, 2)
    );
    assert_eq!(row.ended_at_ms, Some(i64::try_from(BASE + 1).unwrap()));
    archive
        .cow_replace(
            None,
            std::slice::from_ref(&row),
            &BTreeSet::new(),
            SessionArchiveState::default(),
        )
        .unwrap();
    assert_eq!(
        archive.lookup_session(&row.session_id).unwrap().as_ref(),
        Some(&row)
    );
}

#[test]
fn disabling_cold_sessions_skips_opening_the_archive() {
    const CHILD_DIR: &str = "NETQMON_COLD_SESSIONS_TEST_CHILD_DIR";
    if let Some(path) = std::env::var_os(CHILD_DIR) {
        let path = Path::new(&path);
        let backend = TrafficEngine::open(path).unwrap();
        assert!(backend.session_archive.is_none());
        assert!(!path.join("sessions-archive").exists());
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let test = format!(
        "{}::disabling_cold_sessions_skips_opening_the_archive",
        module_path!().split_once("::").unwrap().1
    );
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &test])
        .env(CHILD_DIR, dir.path())
        .env("NETQMON_COLD_SESSIONS", "false")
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
fn disabling_cold_sessions_rejects_committed_rows() {
    const CHILD_DIR: &str = "NETQMON_COLD_SESSIONS_COMMITTED_TEST_DIR";
    if let Some(path) = std::env::var_os(CHILD_DIR) {
        let error = TrafficEngine::open(Path::new(&path)).err().unwrap();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        assert!(error.to_string().contains("NETQMON_COLD_SESSIONS=false"));
        return;
    }
    let (dir, mut engine) = setup();
    append(&mut engine, 1, BASE, 10);
    let expected = session_row_at(&engine, BASE);
    engine.maintain_traffic(BASE + HOUR, POLICY).unwrap();
    drop(engine);

    let test = format!(
        "{}::disabling_cold_sessions_rejects_committed_rows",
        module_path!().split_once("::").unwrap().1
    );
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &test])
        .env(CHILD_DIR, dir.path())
        .env("NETQMON_COLD_SESSIONS", "false")
        .output()
        .unwrap();
    assert!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let engine = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(
        engine
            .session_archive
            .as_ref()
            .unwrap()
            .lookup_session(&expected.session_id)
            .unwrap(),
        Some(expected)
    );
}

#[test]
fn late_evidence_and_traffic_refresh_an_archived_session_across_hours() {
    let (dir, mut engine) = setup();
    engine.set_test_hot_session_evict_enabled(true);
    let mut first = batch(1, BASE, 40_000);
    first.flows[0].download_bytes = 0;
    engine.append_batch(&first, &[], BASE).unwrap();
    let now = BASE + 2 * DAY;
    let old = session_row_at(&engine, BASE);
    engine.maintain_traffic(now, POLICY).unwrap();
    assert_eq!(engine.sessions().unwrap().count(), 0);
    let unknown = engine.query_window(ALL).unwrap();
    assert_eq!(unknown.len(), 1);
    assert_eq!(unknown[0].bucket_ms, Tier::Hour.bucket_ms());
    assert_eq!(unknown[0].upload_bytes, 40_000);
    assert_eq!(
        engine.resolve(Application, unknown[0].application_id.0),
        Some("unknown")
    );
    let original_manifest = {
        let archive = engine.session_archive.as_ref().unwrap();
        archive.pin_for_query().unwrap().unwrap().manifest
    };

    let attribution = FlowAttribution {
        application_id: "youtube".into(),
        application_confidence: 0.99,
        confidence: 0.99,
        ..FlowAttribution::default()
    };
    engine
        .reclassify_flow("gateway", &first.flows[0], &attribution, now)
        .unwrap();
    let corrected = engine.session_by_id(&old.session_id).unwrap().unwrap();
    assert_eq!(corrected.fact.revision, old.revision + 1);
    let key = corrected.fact.key;
    let projection = engine.projection().unwrap();
    let session = &projection.sessions[&key];
    assert_eq!(
        projection.sessions_by_last_seen[&session.last_seen_key()],
        key
    );
    assert_eq!(projection.sessions_by_remote_ip[&key.remote_ip], [key]);
    let facts = engine.query_window(ALL).unwrap();
    assert_eq!(facts.len(), 1);
    assert_eq!(facts[0].upload_bytes, 40_000);
    assert_eq!(
        engine.resolve(Application, facts[0].application_id.0),
        Some("youtube")
    );

    let blocker = engine.archive.directory().join("manifest-2.json.tmp");
    fs::create_dir(&blocker).unwrap();
    assert!(engine.maintain_traffic(now, POLICY).is_err());
    assert_eq!(
        engine
            .session_archive
            .as_ref()
            .unwrap()
            .lookup_session(&old.session_id)
            .unwrap(),
        Some(old.clone())
    );
    fs::remove_dir(blocker).unwrap();
    drop(engine);

    let mut engine = TrafficEngine::open(dir.path()).unwrap();
    engine.set_test_hot_session_evict_enabled(true);
    assert_eq!(
        engine.session_by_id(&old.session_id).unwrap(),
        Some(corrected.clone())
    );
    assert_eq!(engine.query_window(ALL).unwrap(), facts);
    let through = engine.ingest.acknowledged_through();
    engine
        .reclassify_flow("gateway", &first.flows[0], &attribution, now)
        .unwrap();
    assert_eq!(engine.ingest.acknowledged_through(), through);
    assert_eq!(
        engine.session_by_id(&old.session_id).unwrap(),
        Some(corrected)
    );

    engine.maintain_traffic(now, POLICY).unwrap();
    let evidence_row = session_row_at(&engine, BASE);
    assert!(evidence_row.revision > old.revision);
    assert_eq!(
        engine
            .ingest
            .resolve(Application, evidence_row.application_id),
        Some("youtube")
    );
    let archive = engine.session_archive.as_ref().unwrap();
    assert_eq!(
        archive.lookup_session(&old.session_id).unwrap(),
        Some(evidence_row.clone())
    );
    assert_eq!(
        archive.pin_for_query().unwrap().unwrap().generation(),
        original_manifest.generation + 1
    );
    assert!(!archive.directory().join("manifest-1.json").exists());
    for entry in &original_manifest.entries {
        assert!(!archive.directory().join(&entry.filename).exists());
        assert!(!archive.directory().join(&entry.index_filename).exists());
    }

    append_flow(
        &mut engine,
        2,
        now,
        traffic_flow(BASE, now, FlowLifecycle::Ended),
    );
    engine.maintain_traffic(now, POLICY).unwrap();
    let traffic_row = session_row_at(&engine, BASE);
    assert_eq!(traffic_row.session_id, old.session_id);
    assert!(traffic_row.revision > evidence_row.revision);
    assert_eq!(traffic_row.upload_bytes, 40_010);
    let archive = engine.session_archive.as_ref().unwrap();
    let pin = archive.pin_for_query().unwrap().unwrap();
    assert_eq!(pin.manifest.total_rows, 1);
    assert_eq!(pin.manifest.entries[0].hour_bucket_ms, now as i64);
    assert_eq!(
        archive.lookup_session(&old.session_id).unwrap(),
        Some(traffic_row.clone())
    );
    let generation = pin.generation();
    drop(pin);
    drop(engine);

    let mut engine = TrafficEngine::open(dir.path()).unwrap();
    engine.set_test_hot_session_evict_enabled(true);
    let later = now + 61_000;
    engine.maintain_traffic(later, POLICY).unwrap();
    assert_eq!(engine.sessions().unwrap().count(), 0);
    let through = engine.ingest.acknowledged_through();
    engine
        .reclassify_flow("gateway", &first.flows[0], &attribution, later)
        .unwrap();
    assert_eq!(engine.ingest.acknowledged_through(), through);
    assert_eq!(engine.sessions().unwrap().count(), 0);
    let archive = engine.session_archive.as_ref().unwrap();
    assert_eq!(
        archive.pin_for_query().unwrap().unwrap().generation(),
        generation
    );
    assert_eq!(
        archive.lookup_session(&old.session_id).unwrap(),
        Some(traffic_row)
    );
}

#[test]
fn late_traffic_recalls_cold_baseline_and_replays_once() {
    let (dir, mut engine) = setup();
    engine.set_test_hot_session_evict_enabled(true);
    let first = batch(1, BASE, 40);
    engine.append_batch(&first, &[], BASE).unwrap();
    append(&mut engine, 2, BASE, 20);
    let now = BASE + HOUR;
    let old = session_row_at(&engine, BASE);
    engine.maintain_traffic(now, POLICY).unwrap();
    assert_eq!(engine.sessions().unwrap().count(), 0);

    let mut late = batch(3, now, 10);
    late.flows[0].first_seen_unix_ms = BASE;
    let attribution = FlowAttribution {
        application_id: "youtube".into(),
        application_confidence: 0.99,
        confidence: 0.99,
        ..FlowAttribution::default()
    };
    assert_eq!(
        engine
            .append_batch(&late, std::slice::from_ref(&attribution), now)
            .unwrap(),
        PersistDisposition::Accepted
    );
    let expected = engine.session_by_id(&old.session_id).unwrap().unwrap();
    assert_eq!(expected.fact.revision, old.revision + 1);
    assert_eq!(expected.fact.ended_at_ms, Some(now + 1));
    assert_eq!(expected.fact.last_seen_at_ms, now + 1);
    assert_eq!(
        (
            expected.fact.upload_bytes,
            expected.fact.download_bytes,
            expected.fact.packets
        ),
        (70, 35, 6)
    );
    assert_eq!(expected.attribution.application_id, "youtube");
    let query_engine =
        crate::query::QueryEngine::new(crate::query::QueryLimits::default()).unwrap();
    let assert_visible = |engine: &TrafficEngine| {
        let point = engine.session_by_id(&old.session_id).unwrap().unwrap();
        assert_eq!(point.fact, expected.fact);
        assert_eq!(point.attribution, expected.attribution);
        let budget = query_engine.session_scan_budget();
        let page = engine.session_page(&budget, None, None, true, 10).unwrap();
        assert_eq!(page, [point]);
        assert!(
            engine
                .session_page(&budget, Some((BASE, BASE + HOUR)), None, true, 10)
                .unwrap()
                .is_empty()
        );
        assert_eq!(engine.unique_session_count(ALL).unwrap(), 1);
        let stats = engine.protocol_session_stats().unwrap();
        assert_eq!(stats.len(), 1);
        assert_eq!(stats[&expected.fact.protocol_id].flows, 1);
        assert_eq!(
            stats[&expected.fact.protocol_id].last_seen_ms,
            Some((now + 1) as i64)
        );

        let traffic = engine.query_window(ALL).unwrap();
        assert_eq!(
            traffic.iter().map(|fact| fact.upload_bytes).sum::<u64>(),
            70
        );
        assert_eq!(
            traffic.iter().map(|fact| fact.download_bytes).sum::<u64>(),
            35
        );
        assert_eq!(traffic.iter().map(|fact| fact.packets).sum::<u64>(), 6);
        assert!(
            traffic
                .iter()
                .all(|fact| fact.application_id == expected.fact.application_id)
        );
    };
    assert_visible(&engine);
    assert_eq!(
        engine
            .session_archive
            .as_ref()
            .unwrap()
            .lookup_session(&old.session_id)
            .unwrap(),
        Some(old.clone())
    );
    let through = engine.ingest.acknowledged_through();
    for _ in 0..2 {
        drop(engine);
        engine = TrafficEngine::open(dir.path()).unwrap();
        assert_visible(&engine);
        assert_eq!(
            engine
                .append_batch(&late, std::slice::from_ref(&attribution), now)
                .unwrap(),
            PersistDisposition::Duplicate
        );
        assert_eq!(engine.ingest.acknowledged_through(), through);
        assert_visible(&engine);
    }

    engine.set_test_hot_session_evict_enabled(true);
    engine.maintain_traffic(now + HOUR, POLICY).unwrap();
    assert_eq!(engine.sessions().unwrap().count(), 0);
    assert_visible(&engine);
    let archive = engine.session_archive.as_ref().unwrap();
    assert_eq!(archive.total_rows().unwrap(), 1);
    assert_eq!(
        archive
            .lookup_session(&old.session_id)
            .unwrap()
            .unwrap()
            .revision,
        expected.fact.revision
    );
    drop(engine);

    let engine = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(engine.sessions().unwrap().count(), 0);
    assert_visible(&engine);
}

#[test]
fn cold_traffic_recall_prefers_incoming_attribution_at_equal_confidence() {
    for (cold_confidence, expect_incoming) in [(0.0, true), (0.9, false)] {
        let (_dir, mut engine) = setup();
        engine.set_test_hot_session_evict_enabled(true);
        let cold = FlowAttribution {
            application_id: "cold-app".into(),
            domain: Some("cold.example".into()),
            application_confidence: cold_confidence,
            confidence: cold_confidence,
            ..FlowAttribution::default()
        };
        engine
            .append_batch(&batch(1, BASE, 40), std::slice::from_ref(&cold), BASE)
            .unwrap();
        let old = session_row_at(&engine, BASE);
        let now = BASE + HOUR;
        engine.maintain_traffic(now, POLICY).unwrap();
        assert_eq!(engine.sessions().unwrap().count(), 0);
        let generation = engine
            .session_archive
            .as_ref()
            .unwrap()
            .pin_for_query()
            .unwrap()
            .unwrap()
            .generation();

        let mut late = batch(2, now, 10);
        late.flows[0].first_seen_unix_ms = BASE;
        let incoming = FlowAttribution {
            application_id: "hot-app".into(),
            domain: Some("hot.example".into()),
            ..FlowAttribution::default()
        };
        engine
            .append_batch(&late, std::slice::from_ref(&incoming), now)
            .unwrap();
        assert_eq!(engine.sessions().unwrap().count(), 1);
        let hot = engine.session_by_id(&old.session_id).unwrap().unwrap();
        let expected = if expect_incoming { &incoming } else { &cold };
        assert_eq!(hot.attribution.application_id, expected.application_id);
        assert_eq!(hot.attribution.domain, expected.domain);
        assert_eq!(
            hot.attribution.application_confidence,
            expected.application_confidence
        );
        assert_eq!(
            (
                hot.fact.upload_bytes,
                hot.fact.download_bytes,
                hot.fact.packets
            ),
            (50, 25, 4)
        );
        assert_eq!(hot.fact.revision, old.revision + 1);
        let archive = engine.session_archive.as_ref().unwrap();
        assert_eq!(
            archive.lookup_session(&old.session_id).unwrap(),
            Some(old.clone())
        );

        engine.maintain_traffic(now + HOUR, POLICY).unwrap();
        assert_eq!(engine.sessions().unwrap().count(), 0);
        let archive = engine.session_archive.as_ref().unwrap();
        let pin = archive.pin_for_query().unwrap().unwrap();
        assert_eq!(pin.generation(), generation + 1);
        assert_eq!(pin.manifest.total_rows, 1);
        assert_eq!(
            archive
                .lookup_session(&old.session_id)
                .unwrap()
                .unwrap()
                .revision,
            hot.fact.revision
        );
        let archived = engine.session_by_id(&old.session_id).unwrap().unwrap();
        assert_eq!(archived.fact, hot.fact);
        assert_eq!(archived.attribution, hot.attribution);
    }
}

#[test]
fn session_archive_reclaim_retries_after_the_reader_releases_its_pin() {
    let (_dir, mut engine) = setup();
    engine.set_test_hot_session_evict_enabled(false);
    append(&mut engine, 1, BASE, 10);
    let now = BASE + HOUR;
    engine.maintain_traffic(now, POLICY).unwrap();
    let archive = engine.session_archive.as_ref().unwrap();
    let pin = archive.pin_for_query().unwrap().unwrap();
    let old_row = session_row_at(&engine, BASE);
    let paths = [
        format!("manifest-{}.json", pin.generation()),
        pin.manifest.entries[0].filename.clone(),
        pin.manifest.entries[0].index_filename.clone(),
    ]
    .map(|file| archive.directory().join(file));

    append(&mut engine, 2, BASE, 20);
    engine.maintain_traffic(now, POLICY).unwrap();
    let archive = engine.session_archive.as_ref().unwrap();
    assert!(paths.iter().all(|path| path.is_file()));
    assert_eq!(
        SessionArchive::lookup_in_snapshot(
            archive.directory(),
            archive.store(),
            &pin,
            &old_row.session_id
        )
        .unwrap(),
        Some(old_row.clone())
    );
    let updated = archive
        .lookup_session(&old_row.session_id)
        .unwrap()
        .unwrap();
    assert_eq!(updated.upload_bytes, 30);
    drop(pin);

    engine.maintain_traffic(now, POLICY).unwrap();
    assert!(paths.iter().all(|path| !path.exists()));
    assert_eq!(
        engine
            .session_archive
            .as_ref()
            .unwrap()
            .lookup_session(&old_row.session_id)
            .unwrap(),
        Some(updated)
    );
}

#[test]
fn rotation_uses_traffic_summaries_and_preserves_cold_session_dictionary_ids() {
    let (_dir, mut engine) = setup();
    let mut first = batch(1, BASE, 10);
    first.flows[0].policy_flow_id = "cold-only-policy".into();
    let attribution = FlowAttribution {
        domain: Some("cold-only.example".into()),
        confidence: 0.99,
        ..FlowAttribution::default()
    };
    engine.append_batch(&first, &[attribution], BASE).unwrap();
    let row = session_row_at(&engine, BASE);
    let now = BASE + 4 * DAY;
    let archived_at = now - 2 * DAY;
    append(&mut engine, 2, archived_at, 20);
    engine.maintain_retention(now, POLICY, 7).unwrap();
    let policy_flow = row.policy_flow_id.unwrap();
    let remote_ip = engine.ingest.dictionary_id(RemoteIp, "192.0.2.1").unwrap();
    let projection = engine.projection.as_mut().unwrap();
    let keys: Vec<_> = projection.sessions.keys().copied().collect();
    for key in keys {
        projection.remove_session(key);
    }

    let mut manifest = crate::manifest::pin_for_query(engine.archive.directory())
        .unwrap()
        .unwrap()
        .manifest;
    assert_eq!(manifest.entries.len(), 1);
    let refs = manifest.entries[0].dict_refs.as_ref().unwrap();
    assert!(!refs.domain_ids.contains(&row.domain_id));
    assert!(refs.remote_ip_ids.contains(&remote_ip));
    manifest.generation += 1;
    manifest.entries[0].row_count += 1;
    crate::manifest::commit(engine.archive.directory(), &manifest).unwrap();
    assert!(
        engine
            .archive
            .visit_facts(|_| {})
            .unwrap_err()
            .to_string()
            .contains("Parquet rows disagree")
    );
    TrafficEngine::rotate(
        &engine.archive,
        &engine.contrib_archive,
        engine.session_archive.as_deref(),
        &mut engine.ingest,
        engine.projection.as_ref().unwrap(),
    )
    .unwrap();

    assert_eq!(
        engine.ingest.resolve(Domain, row.domain_id),
        Some("cold-only.example")
    );
    assert_eq!(
        engine.ingest.resolve(PolicyFlow, policy_flow),
        Some("cold-only-policy")
    );
    assert_eq!(
        engine.ingest.resolve(RemoteIp, remote_ip),
        Some("192.0.2.1")
    );
}

#[test]
fn rotation_defers_dictionary_pruning_while_an_old_session_generation_is_pinned() {
    let (_dir, mut engine) = setup();
    engine.set_test_hot_session_evict_enabled(false);
    let mut first = batch(1, BASE, 10);
    first.flows[0].policy_flow_id = "previous-policy".into();
    engine.append_batch(&first, &[], BASE).unwrap();
    let sid = session_row_at(&engine, BASE).session_id;
    let now = BASE + HOUR;
    engine.maintain_traffic(now, POLICY).unwrap();
    let old_row = engine
        .session_archive
        .as_ref()
        .unwrap()
        .lookup_session(&sid)
        .unwrap()
        .unwrap();
    let old_policy = old_row.policy_flow_id.unwrap();
    let pin = engine
        .session_archive
        .as_ref()
        .unwrap()
        .pin_for_query()
        .unwrap()
        .unwrap();

    let mut update = batch(2, BASE, 20);
    update.flows[0].policy_flow_id = "current-policy".into();
    engine.append_batch(&update, &[], now).unwrap();
    engine.maintain_traffic(now, POLICY).unwrap();
    let current_policy = engine
        .session_archive
        .as_ref()
        .unwrap()
        .lookup_session(&sid)
        .unwrap()
        .unwrap()
        .policy_flow_id
        .unwrap();
    assert_ne!(old_policy, current_policy);
    let checkpoint_and_rotate = |engine: &mut TrafficEngine| {
        let projection = engine.projection.as_mut().unwrap();
        let layout = projection.traffic.layout;
        TrafficEngine::publish_checkpoint(
            &engine.archive,
            &engine.contrib_archive,
            &engine.ingest,
            projection,
            layout,
            None,
        )
        .unwrap();
        projection.traffic.unload_archive();
        TrafficEngine::rotate(
            &engine.archive,
            &engine.contrib_archive,
            engine.session_archive.as_deref(),
            &mut engine.ingest,
            projection,
        )
        .unwrap();
    };
    checkpoint_and_rotate(&mut engine);
    assert_eq!(
        engine.ingest.resolve(PolicyFlow, old_policy),
        Some("previous-policy")
    );
    drop(pin);

    append(&mut engine, 3, now, 30);
    checkpoint_and_rotate(&mut engine);
    assert_eq!(engine.ingest.resolve(PolicyFlow, old_policy), None);
    assert_eq!(
        engine.ingest.resolve(PolicyFlow, current_policy),
        Some("current-policy")
    );
}

#[test]
fn recently_reclassified_session_with_cold_contributions_survives_eviction() {
    let (_dir, mut engine) = setup();
    engine.set_test_hot_session_evict_enabled(false);
    let first = batch(1, BASE, 10);
    engine.append_batch(&first, &[], BASE).unwrap();
    let now = BASE + HOUR;
    engine.maintain_traffic(now, POLICY).unwrap();
    let projection = engine.projection.as_mut().unwrap();
    let session = projection.sessions.values().next().unwrap();
    assert!(session.contributions.0.is_empty());
    projection.max_sessions = 0;

    let attribution = FlowAttribution {
        application_id: "youtube".into(),
        application_confidence: 0.99,
        confidence: 0.99,
        ..FlowAttribution::default()
    };
    engine
        .reclassify_flow("gateway", &first.flows[0], &attribution, now)
        .unwrap();
    engine.maintain_traffic(now + 60_000, POLICY).unwrap();
    assert_eq!(engine.sessions().unwrap().count(), 1);
    engine.maintain_traffic(now + 60_001, POLICY).unwrap();
    assert_eq!(engine.sessions().unwrap().count(), 0);
}

#[test]
fn partial_insight_tally_survives_cooling_and_cow() {
    let (_dir, mut engine) = setup();
    engine.set_test_hot_session_evict_enabled(false);
    let first = batch(1, BASE, 10);
    engine.append_batch(&first, &[], BASE).unwrap();
    let tracked = engine
        .projection()
        .unwrap()
        .sessions
        .values()
        .next()
        .unwrap()
        .contributions
        .0
        .values()
        .next()
        .unwrap()
        .total;
    append(&mut engine, 2, BASE, 20);
    let projection = engine.projection.as_mut().unwrap();
    let session = projection.sessions.values_mut().next().unwrap();
    let (key, value) = session.contributions.0.iter_mut().next().unwrap();
    let insight = insight_key(
        &session.fact.key,
        &key.fact(value.total, Tier::Minute, BASE as i64),
        key.insight_meta(),
    )
    .unwrap();
    projection
        .insights
        .record(
            insight,
            InsightDelta {
                upload: -20,
                download: -10,
                packets: -2,
                flows: -1,
            },
            BASE as i64,
        )
        .unwrap();
    value.insight = TrackedInsight::Partial(Box::new(tracked));
    let id = session.cursor_id.clone().unwrap();
    let now = BASE + HOUR;
    engine.maintain_traffic(now, POLICY).unwrap();
    let portions = |engine: &TrafficEngine| {
        let rows = engine
            .contrib_archive
            .pull_session_contributions(&id, None)
            .unwrap();
        let mut portions: Vec<_> = rows
            .into_iter()
            .map(|row| (row.insight_tracked, row.upload_bytes))
            .collect();
        portions.sort_unstable();
        portions
    };
    assert_eq!(portions(&engine), vec![(false, 20), (true, 10)]);

    let attribution = FlowAttribution {
        application_id: "youtube".into(),
        application_confidence: 0.99,
        confidence: 0.99,
        ..FlowAttribution::default()
    };
    engine
        .reclassify_flow("gateway", &first.flows[0], &attribution, now)
        .unwrap();
    assert_eq!(portions(&engine), vec![(false, 20), (true, 10)]);
    let window = engine.insight_window(BASE as i64, now as i64).unwrap();
    assert_eq!(window.skipped_corrections, 0);
    assert_eq!(window.rows.len(), 1);
    assert_eq!(window.rows[0].counts.upload, 10);
    assert_eq!(
        engine
            .ingest
            .resolve(Application, u64::from(window.rows[0].key.application)),
        Some("youtube")
    );
    assert_eq!(totals(&engine.query_window(ALL).unwrap())[0], 30);
}

#[test]
fn cold_cow_marks_failed_insight_reassign_untracked() {
    let (_dir, mut engine) = setup();
    engine.set_test_hot_session_evict_enabled(false);
    engine.projection.as_mut().unwrap().insights = InsightMinutes::new(1, 1).unwrap();
    let first = batch(1, BASE, 10);
    engine.append_batch(&first, &[], BASE).unwrap();
    append(&mut engine, 2, BASE + 10, 20);
    let now = BASE + HOUR;
    engine.maintain_traffic(now, POLICY).unwrap();
    let row = session_row_at(&engine, BASE);
    let before = engine
        .contrib_archive
        .pull_session_contributions(&row.session_id, None)
        .unwrap();
    assert_eq!(before.len(), 1);
    assert!(before[0].insight_tracked);
    let attribution = FlowAttribution {
        application_id: "youtube".into(),
        application_confidence: 0.99,
        confidence: 0.99,
        ..FlowAttribution::default()
    };
    engine
        .reclassify_flow("gateway", &first.flows[0], &attribution, now)
        .unwrap();
    let after = engine
        .contrib_archive
        .pull_session_contributions(&row.session_id, None)
        .unwrap();
    assert_eq!(after.len(), 1);
    assert!(!after[0].insight_tracked);
    assert_eq!(
        engine.ingest.resolve(Application, after[0].application_id),
        Some("youtube")
    );
    let window = engine.insight_window(BASE as i64, now as i64).unwrap();
    assert_eq!(window.skipped_corrections, 1);
    assert_eq!(window.rows.len(), 1);
    assert_eq!(window.rows[0].counts.upload, 30);
    assert_eq!(totals(&engine.query_window(ALL).unwrap())[0], 30);
}

#[test]
fn maintenance_copies_only_cold_eligible_sessions_and_is_idempotent_after_reopen() {
    let (dir, mut backend) = setup();
    backend.set_test_hot_session_evict_enabled(true);
    let now = BASE + 120_000;
    let mut eligible = batch(1, BASE, 10);
    eligible.flows[0].policy_flow_id = "ended-policy".into();
    backend.append_batch(&eligible, &[], BASE).unwrap();
    let mut active = batch(2, BASE + 1, 20);
    active.flows[0].lifecycle = FlowLifecycle::Active as i32;
    active.flows[0].policy_flow_id = "active-policy".into();
    backend.append_batch(&active, &[], BASE + 1).unwrap();
    let evidence = batch(3, BASE + 2, 30);
    backend.append_batch(&evidence, &[], BASE + 2).unwrap();
    append(&mut backend, 4, now - 1_000, 40);
    backend
        .reclassify_flow(
            "gateway",
            &evidence.flows[0],
            &FlowAttribution {
                application_id: "youtube".into(),
                application_confidence: 0.99,
                ..FlowAttribution::default()
            },
            now,
        )
        .unwrap();

    let session_id = |started| {
        let key = &backend
            .sessions()
            .unwrap()
            .find(|fact| fact.key.started_at_ms == started)
            .unwrap()
            .key;
        session_id_string(key, "gateway")
    };
    let ids = [BASE, BASE + 1, BASE + 2, now - 1_000].map(session_id);
    let copied_count = |engine: &TrafficEngine| {
        let archive = engine.session_archive.as_ref().unwrap();
        let manifest = archive.pin_for_query().unwrap().unwrap().manifest;
        let rows: u64 = manifest.entries.iter().map(|entry| entry.row_count).sum();
        (manifest.generation, rows)
    };

    backend.maintain_retention(now, POLICY, 0).unwrap();
    let first = copied_count(&backend);
    assert_eq!(first.1, 1);
    let archive = backend.session_archive.as_ref().unwrap();
    assert_eq!(
        archive
            .lookup_session(&ids[0])
            .unwrap()
            .unwrap()
            .upload_bytes,
        10
    );
    backend.maintain_retention(now, POLICY, 0).unwrap();
    assert_eq!(copied_count(&backend), first);
    assert_eq!(
        backend.session_counts_summary().unwrap(),
        SessionCountsSummary {
            hot_len: 3,
            hot_active: 1,
            cold_total_rows: 1,
            total_sessions: 4,
        }
    );
    for id in &ids {
        assert!(backend.session_by_id(id).unwrap().is_some());
    }
    let qe = crate::query::QueryEngine::new(crate::query::QueryLimits::default()).unwrap();
    let budget = qe.session_scan_budget();
    assert_eq!(
        backend
            .session_page(&budget, None, None, true, 10)
            .unwrap()
            .len(),
        4
    );

    drop(backend);
    let mut backend = TrafficEngine::open(dir.path()).unwrap();
    backend.set_test_hot_session_evict_enabled(true);
    backend.maintain_retention(now, POLICY, 0).unwrap();
    assert_eq!(copied_count(&backend), first);
    assert_eq!(
        backend.session_counts_summary().unwrap(),
        SessionCountsSummary {
            hot_len: 3,
            hot_active: 1,
            cold_total_rows: 1,
            total_sessions: 4,
        }
    );
    backend.maintain_retention(now + 60_001, POLICY, 0).unwrap();
    assert_eq!(copied_count(&backend), (first.0 + 1, 3));
    assert_eq!(
        backend.session_counts_summary().unwrap(),
        SessionCountsSummary {
            hot_len: 1,
            hot_active: 1,
            cold_total_rows: 3,
            total_sessions: 4,
        }
    );
    for id in &ids {
        assert!(backend.session_by_id(id).unwrap().is_some());
    }
    assert_eq!(
        backend
            .session_page(&budget, None, None, true, 10)
            .unwrap()
            .len(),
        4
    );
    let archive = backend.session_archive.as_ref().unwrap();
    assert!(archive.lookup_session(&ids[1]).unwrap().is_none());
    assert_eq!(
        archive
            .lookup_session(&ids[2])
            .unwrap()
            .unwrap()
            .upload_bytes,
        30
    );
    assert_eq!(
        archive
            .lookup_session(&ids[3])
            .unwrap()
            .unwrap()
            .upload_bytes,
        40
    );
}

#[test]
fn shrinking_session_retention_reclaims_cold_parts_without_a_new_hot_eviction_rule() {
    let (dir, mut backend) = setup();
    backend.set_test_hot_session_evict_enabled(false);
    let now = BASE + 2 * DAY;
    append(&mut backend, 1, BASE, 10);
    let mut end = batch(2, BASE, 0);
    end.flows[0].packets = 0;
    end.flows[0].last_seen_unix_ms = now - HOUR;
    backend.append_batch(&end, &[], now - HOUR).unwrap();
    append(&mut backend, 3, now - 2 * HOUR, 20);
    backend.maintain_retention(now, POLICY, 7).unwrap();
    let archive = backend.session_archive.as_ref().unwrap();
    let snapshot = archive.pin_for_query().unwrap().unwrap();
    assert_eq!(snapshot.manifest.entries.len(), 2);
    let old_part = archive
        .directory()
        .join(&snapshot.manifest.entries[0].filename);
    let old_index = archive
        .directory()
        .join(&snapshot.manifest.entries[0].index_filename);
    drop(snapshot);
    assert!(old_part.exists() && old_index.exists());

    backend.maintain_retention(now, POLICY, 1).unwrap();
    assert_eq!(backend.sessions().unwrap().count(), 2);
    assert!(!old_part.exists() && !old_index.exists());
    let archive = backend.session_archive.as_ref().unwrap();
    let snapshot = archive.pin_for_query().unwrap().unwrap();
    assert_eq!(snapshot.manifest.entries.len(), 1);
    assert_eq!(
        snapshot.manifest.state.sessions_retained_from_ms,
        i64::try_from(now - DAY).unwrap()
    );
    let generation = snapshot.generation();
    drop(snapshot);

    drop(backend);
    let mut backend = TrafficEngine::open(dir.path()).unwrap();
    backend.set_test_hot_session_evict_enabled(false);
    backend.maintain_retention(now, POLICY, 7).unwrap();
    let snapshot = backend
        .session_archive
        .as_ref()
        .unwrap()
        .pin_for_query()
        .unwrap()
        .unwrap();
    assert_eq!(snapshot.generation(), generation);
    assert_eq!(snapshot.manifest.entries.len(), 1);
    assert_eq!(backend.sessions().unwrap().count(), 2);
}

#[test]
fn shrinking_retention_hides_hot_sessions_while_preserving_evidence_corrections() {
    let (dir, mut engine) = setup();
    let now = BASE + 2 * DAY;
    engine.maintain_retention(now, POLICY, 30).unwrap();
    let mut old = traffic_flow(BASE, BASE + 1, FlowLifecycle::Active);
    old.policy_flow_id = "late-end".into();
    append_flow(&mut engine, 1, BASE + 1, old.clone());
    let mut end = zero_flow(BASE, now, FlowLifecycle::Ended);
    end.policy_flow_id.clone_from(&old.policy_flow_id);
    append_flow(&mut engine, 2, now, end);

    let fact = engine.sessions().unwrap().next().unwrap();
    let key = fact.key;
    let id = session_id_string(&key, "gateway");
    assert_eq!(fact.ended_at_ms, Some(now));
    assert_eq!(fact.last_seen_at_ms, BASE + 1);
    assert!(engine.session_by_id(&id).unwrap().is_some());
    assert_eq!(engine.unique_session_count(ALL).unwrap(), 1);
    assert_eq!(engine.session_counts_summary().unwrap().total_sessions, 1);

    let qe = crate::query::QueryEngine::new(crate::query::QueryLimits::default()).unwrap();
    let assert_hidden = |engine: &TrafficEngine| {
        assert!(engine.session_by_id(&id).unwrap().is_none());
        for descending in [false, true] {
            let budget = qe.session_scan_budget();
            assert!(
                engine
                    .session_page(&budget, None, None, descending, 10)
                    .unwrap()
                    .is_empty()
            );
        }
        assert_eq!(engine.unique_session_count(ALL).unwrap(), 0);
        assert_eq!(engine.session_counts_summary().unwrap().total_sessions, 0);
    };

    engine.maintain_retention(now, POLICY, 1).unwrap();
    assert_hidden(&engine);
    let revision = engine.projection().unwrap().sessions[&key].fact.revision;
    let attribution = FlowAttribution {
        application_id: "youtube".into(),
        application_confidence: 0.99,
        ..FlowAttribution::default()
    };
    engine
        .reclassify_flow("gateway", &old, &attribution, now + 1)
        .unwrap();
    let assert_corrected = |engine: &TrafficEngine| {
        let session = &engine.projection().unwrap().sessions[&key];
        assert_eq!(session.attribution.application_id, "youtube");
        assert_eq!(session.fact.revision, revision + 1);
        assert_eq!(session.fact.last_seen_at_ms, BASE + 1);
        assert_hidden(engine);
    };
    assert_corrected(&engine);
    engine.maintain_retention(now + 1, POLICY, 7).unwrap();
    assert_corrected(&engine);
    engine.maintain_retention(now + 2, POLICY, 0).unwrap();
    drop(engine);
    let reopened = TrafficEngine::open(dir.path()).unwrap();
    assert_corrected(&reopened);
}

#[test]
fn session_counts_summary_excludes_expired_rows_in_a_boundary_cold_part() {
    let (_dir, mut engine) = setup();
    engine.set_test_hot_session_evict_enabled(true);
    let now = BASE + DAY + 10;
    append(&mut engine, 1, BASE, 10);
    append(&mut engine, 2, BASE + 9, 20);
    engine.maintain_retention(now, POLICY, 30).unwrap();
    assert_eq!(engine.session_counts_summary().unwrap().cold_total_rows, 2);

    engine.maintain_retention(now, POLICY, 1).unwrap();
    let snapshot = engine
        .session_archive
        .as_ref()
        .unwrap()
        .pin_for_query()
        .unwrap()
        .unwrap();
    assert_eq!(snapshot.manifest.total_rows, 2);
    assert_eq!(engine.session_counts_summary().unwrap().cold_total_rows, 1);
    assert_eq!(engine.unique_session_count(ALL).unwrap(), 1);

    let budget = |scan_rows, scan_bytes| {
        QueryEngine::new(QueryLimits {
            scan_rows,
            scan_bytes,
            ..QueryLimits::default()
        })
        .unwrap()
        .session_scan_budget()
    };
    assert!(matches!(
        engine.session_counts_summary_with_budget(&budget(1, u64::MAX)),
        Err(QueryError::ScanBudget("session rows"))
    ));
    assert!(matches!(
        engine.session_counts_summary_with_budget(&budget(2, 1)),
        Err(QueryError::ScanBudget("session bytes"))
    ));
    let shared_budget = budget(2, u64::MAX);
    let counts = engine
        .session_counts_summary_with_budget(&shared_budget)
        .unwrap();
    assert_eq!(counts.cold_total_rows, 1);
    assert_eq!(shared_budget.rows_examined(), 2);
    assert!(matches!(
        engine.unique_session_count_with_budget(ALL, &shared_budget),
        Err(QueryError::ScanBudget("session rows"))
    ));
}

#[test]
fn cold_recall_with_unchanged_dimension_keeps_attribution_metadata() {
    let (_dir, mut engine) = setup();
    engine.set_test_hot_session_evict_enabled(true);
    let first = batch(1, BASE, 10);
    let original = FlowAttribution {
        application_id: "known-app".into(),
        application_confidence: 0.8,
        category_id: "streaming".into(),
        traffic_role: "video".into(),
        confidence: 0.8,
        reason: "original application match".into(),
        ..FlowAttribution::default()
    };
    engine
        .append_batch(&first, std::slice::from_ref(&original), BASE)
        .unwrap();
    engine.maintain_retention(BASE + HOUR, POLICY, 7).unwrap();
    assert_eq!(engine.sessions().unwrap().count(), 0);

    let incoming = FlowAttribution {
        application_id: original.application_id.clone(),
        application_confidence: original.application_confidence,
        ..FlowAttribution::default()
    };
    let mut merged = original.clone();
    assert!(!merged.merge_prefer_incoming(&incoming));
    let mut late = first;
    late.sequence = 2;
    late.flows[0].last_seen_unix_ms += 1;
    engine
        .append_batch(&late, &[incoming], BASE + HOUR)
        .unwrap();
    let row = engine.session_records().unwrap().next().unwrap();
    assert_eq!(row.fact.upload_bytes, 20);
    assert_eq!(row.attribution.category_id, original.category_id);
    assert_eq!(row.attribution.traffic_role, original.traffic_role);
    assert_eq!(row.attribution.reason, original.reason);
}

#[test]
fn new_session_merge_does_not_probe_cold_contributions() {
    let (_dir, mut engine) = setup();
    let before = engine.contrib_archive.test_lookups();
    engine
        .append_batch(
            &batch(1, BASE, 10),
            &[attributed_app("youtube", 0.9, "video")],
            BASE,
        )
        .unwrap();
    assert_eq!(
        engine.contrib_archive.test_lookups(),
        before,
        "a new session with no prior traffic needs no archive lookup"
    );

    let mut late = batch(2, BASE + 30_000, 10);
    late.flows[0].first_seen_unix_ms = BASE;
    late.flows[0].last_seen_unix_ms = BASE + 30_000;
    engine
        .append_batch(
            &late,
            &[attributed_app("youtube-premium", 0.99, "video")],
            BASE + 30_000,
        )
        .unwrap();
    assert_eq!(
        engine.contrib_archive.test_lookups(),
        before,
        "hot contributions still cover this recent session"
    );
}

#[test]
fn aged_session_key_change_still_loads_cold_contributions() {
    let (_dir, mut engine) = setup();
    engine
        .append_batch(
            &batch(1, BASE, 10),
            &[attributed_app("youtube", 0.8, "video")],
            BASE,
        )
        .unwrap();
    let before = engine.contrib_archive.test_lookups();

    let mut late = batch(2, BASE + 5 * 60_000, 10);
    late.flows[0].first_seen_unix_ms = BASE;
    late.flows[0].last_seen_unix_ms = BASE + 5 * 60_000;
    engine
        .append_batch(
            &late,
            &[attributed_app("youtube-premium", 0.99, "video")],
            BASE + 5 * 60_000,
        )
        .unwrap();
    assert_eq!(
        engine.contrib_archive.test_lookups(),
        before + 1,
        "a session older than the cooling window must still consult cold rows"
    );
}

#[test]
fn cold_session_manifest_failure_keeps_hot_queries_available_and_allows_retry() {
    let (dir, mut backend) = setup();
    backend.set_test_hot_session_evict_enabled(true);
    let now = BASE + 120_000;
    append(&mut backend, 1, BASE, 10);
    let before = backend.sessions().unwrap().next().unwrap().clone();
    let traffic = totals(&backend.query_window(ALL).unwrap());
    let blocker = dir.path().join("sessions-archive/manifest-1.json.tmp");
    fs::create_dir(&blocker).unwrap();
    assert!(backend.maintain_retention(now, POLICY, 0).is_err());
    assert_eq!(backend.sessions().unwrap().next().unwrap(), &before);
    assert_eq!(totals(&backend.query_window(ALL).unwrap()), traffic);
    assert!(
        backend
            .session_archive
            .as_ref()
            .unwrap()
            .pin_for_query()
            .unwrap()
            .is_none()
    );

    fs::remove_dir(blocker).unwrap();
    append(&mut backend, 2, BASE + 1, 20);
    backend.maintain_retention(now, POLICY, 0).unwrap();
    let archive = backend.session_archive.as_ref().unwrap();
    let snapshot = archive.pin_for_query().unwrap().unwrap();
    assert_eq!(snapshot.manifest.entries[0].row_count, 2);
    drop(snapshot);
    assert_eq!(
        backend.session_counts_summary().unwrap(),
        SessionCountsSummary {
            hot_len: 0,
            hot_active: 0,
            cold_total_rows: 2,
            total_sessions: 2,
        }
    );
    let qe = crate::query::QueryEngine::new(crate::query::QueryLimits::default()).unwrap();
    let budget = qe.session_scan_budget();
    let page = backend.session_page(&budget, None, None, true, 10).unwrap();
    assert_eq!(page.len(), 2);
    for rec in &page {
        let sid = session_id_string(&rec.fact.key, "gateway");
        assert!(backend.session_by_id(&sid).unwrap().is_some());
    }
}

#[test]
fn budget_keeps_recent_contributions_within_session_headroom() {
    let (_dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 10);
    let before = backend.ingest.acknowledged_through();
    backend.set_test_budgets(HOT_CONTRIB_BYTES_PER_ENTRY, u64::MAX, u64::MAX);
    let next = batch(2, BASE + 1, 20);
    assert_eq!(
        backend.append_batch(&next, &[], BASE + 1).unwrap(),
        PersistDisposition::Accepted
    );
    assert!(backend.ingest.acknowledged_through() > before);
    let projection = backend.projection().unwrap();
    let hot_entries: usize = projection
        .sessions
        .values()
        .map(|session| session.contributions.0.len())
        .sum();
    let dropped: u64 = projection
        .sessions
        .values()
        .map(|session| session.dropped_contributions)
        .sum();
    assert_eq!(hot_entries, 2);
    assert_eq!(dropped, 0);
    assert_eq!(totals(&backend.query_window(ALL).unwrap())[0], 30);
    assert_eq!(
        backend.projection.as_ref().unwrap().hot_contributions_total,
        2
    );
}

#[test]
fn budget_accepts_first_batch_above_cooling_target() {
    let (_dir, mut backend) = setup();
    let capacity = 4u32;
    backend.set_test_budgets(
        u64::from(capacity) * HOT_CONTRIB_BYTES_PER_ENTRY,
        u64::MAX,
        u64::MAX,
    );
    let mut input = batch(1, BASE, 10);
    let flow = input.flows.pop().unwrap();
    input.flows = (0..=capacity)
        .map(|client_port| FlowDelta {
            client_port,
            ..flow.clone()
        })
        .collect();

    assert_eq!(
        backend.append_batch(&input, &[], BASE).unwrap(),
        PersistDisposition::Accepted
    );
    let sessions = backend.sessions().unwrap().collect::<Vec<_>>();
    assert_eq!(sessions.len(), capacity as usize + 1);
    let hot_entries: usize = backend
        .projection()
        .unwrap()
        .sessions
        .values()
        .map(|session| session.contributions.0.len())
        .sum();
    assert_eq!(hot_entries, 5);
    let dropped: u64 = backend
        .projection()
        .unwrap()
        .sessions
        .values()
        .map(|session| session.dropped_contributions)
        .sum();
    assert_eq!(dropped, 0);
    let totals = totals(&backend.query_window(ALL).unwrap());
    assert_eq!(
        totals,
        [
            10 * u64::from(capacity + 1),
            5 * u64::from(capacity + 1),
            2 * u64::from(capacity + 1),
            u64::from(capacity + 1),
        ]
    );
}

#[test]
fn over_target_contributions_survive_checkpoint_restart() {
    let (dir, mut backend) = setup();
    backend.set_test_budgets(2 * HOT_CONTRIB_BYTES_PER_ENTRY, u64::MAX, u64::MAX);
    append(&mut backend, 1, BASE, 10);
    append(&mut backend, 2, BASE + 1_000, 20);
    append(&mut backend, 3, BASE + 2_000, 30);
    let expected_totals = totals(&backend.query_window(ALL).unwrap());
    assert_eq!(expected_totals[0], 60);
    let expected_dropped: u64 = backend
        .projection()
        .unwrap()
        .sessions
        .values()
        .map(|session| session.dropped_contributions)
        .sum();
    assert_eq!(expected_dropped, 0);
    let projection = backend.projection.as_mut().unwrap();
    let layout = projection.traffic.layout;
    TrafficEngine::publish_checkpoint(
        &backend.archive,
        &backend.contrib_archive,
        &backend.ingest,
        projection,
        layout,
        None,
    )
    .unwrap();
    drop(backend);

    let reopened = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(
        totals(&reopened.query_window(ALL).unwrap()),
        expected_totals
    );
    let projection = reopened.projection().unwrap();
    let hot_entries: usize = projection
        .sessions
        .values()
        .map(|session| session.contributions.0.len())
        .sum();
    let dropped: u64 = projection
        .sessions
        .values()
        .map(|session| session.dropped_contributions)
        .sum();
    assert_eq!(hot_entries, 3);
    assert_eq!(dropped, expected_dropped);
}

#[test]
fn budget_cools_then_retries_successfully() {
    let (_dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 10);
    backend.set_test_budgets(HOT_CONTRIB_BYTES_PER_ENTRY, u64::MAX, u64::MAX);
    let next = batch(2, BASE + 120_000, 20);
    assert_eq!(
        backend.append_batch(&next, &[], BASE + 120_000).unwrap(),
        PersistDisposition::Accepted
    );
    assert!(backend.contrib_archive.pin_for_query().unwrap().is_some());
    assert_eq!(totals(&backend.query_window(ALL).unwrap())[0], 30);
}

#[test]
fn budget_counts_same_minute_merges_within_and_across_batches() {
    let (_dir, mut backend) = setup();
    backend.set_test_budgets(HOT_CONTRIB_BYTES_PER_ENTRY, u64::MAX, u64::MAX);
    let mut input = batch(1, BASE, 10);
    input.flows.push(input.flows[0].clone());
    let attribution = FlowAttribution {
        application_id: "youtube".to_owned(),
        application_confidence: 0.99,
        ..FlowAttribution::default()
    };
    assert_eq!(
        backend
            .append_batch(&input, &[FlowAttribution::default(), attribution], BASE)
            .unwrap(),
        PersistDisposition::Accepted
    );

    input.sequence = 2;
    assert_eq!(
        backend.append_batch(&input, &[], BASE).unwrap(),
        PersistDisposition::Accepted
    );
    let session = backend
        .projection()
        .unwrap()
        .sessions
        .values()
        .next()
        .unwrap();
    assert_eq!(session.contributions.0.len(), 1);
    assert_eq!(totals(&backend.query_window(ALL).unwrap())[0], 40);
}

#[test]
fn budget_recounts_batch_entries_that_previously_matched_cooled_keys() {
    let (_dir, mut backend) = setup();
    let now = BASE + 120_000;
    append(&mut backend, 1, BASE, 10);
    append(&mut backend, 2, now, 20);
    backend.set_test_budgets(2 * HOT_CONTRIB_BYTES_PER_ENTRY, u64::MAX, u64::MAX);
    let before = backend.ingest.acknowledged_through();

    let mut input = batch(3, BASE, 30);
    input.flows.extend(batch(3, now + 1, 40).flows);
    assert_eq!(
        backend.append_batch(&input, &[], now + 1).unwrap(),
        PersistDisposition::Accepted
    );
    assert!(backend.ingest.acknowledged_through() > before);
    assert!(backend.contrib_archive.pin_for_query().unwrap().is_some());
    assert_eq!(totals(&backend.query_window(ALL).unwrap())[0], 100);
}

#[test]
fn budget_rejects_when_cold_disk_or_temp_limit_exceeded() {
    for (cold, temp, resource) in [
        (0, u64::MAX, "cold disk"),
        (u64::MAX, 0, "merge temporary space"),
    ] {
        let (_dir, mut backend) = setup();
        append(&mut backend, 1, BASE, 10);
        backend.maintain_traffic(BASE + 120_000, POLICY).unwrap();
        if temp == 0 {
            fs::write(
                backend
                    .contrib_archive
                    .directory()
                    .join("cpart-test.parquet.tmp"),
                b"staged",
            )
            .unwrap();
        }
        backend.set_test_budgets(u64::MAX, cold, temp);
        let before = backend.ingest.acknowledged_through();
        let err = backend
            .append_batch(&batch(2, BASE + 120_001, 20), &[], BASE + 120_001)
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::StorageFull);
        assert_eq!(err.to_string(), capacity_exhausted(resource).to_string());
        assert_eq!(backend.ingest.acknowledged_through(), before);
    }
}

#[test]
fn budget_allows_cold_archive_above_temp_limit() {
    let (_dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 10);
    backend.maintain_traffic(BASE + 120_000, POLICY).unwrap();
    let archive = backend.contrib_archive.directory();
    File::create(archive.join("cpart-budget-fixture.parquet"))
        .unwrap()
        .set_len(DEFAULT_CONTRIB_TEMP_BUDGET + 1)
        .unwrap();
    let (cold_bytes, temp_bytes) = contribution_disk_usage(archive).unwrap();
    assert!(cold_bytes > DEFAULT_CONTRIB_TEMP_BUDGET);
    assert!(cold_bytes < DEFAULT_COLD_CONTRIB_BUDGET);
    assert_eq!(temp_bytes, 0);
    backend.set_test_budgets(
        DEFAULT_HOT_CONTRIB_BUDGET,
        DEFAULT_COLD_CONTRIB_BUDGET,
        DEFAULT_CONTRIB_TEMP_BUDGET,
    );

    append(&mut backend, 2, BASE + 120_001, 20);
    assert_eq!(totals(&backend.query_window(ALL).unwrap())[0], 30);
}

#[test]
fn session_cow_reserves_cold_and_temp_output_before_publishing() {
    for (is_temp, resource) in [(false, "cold disk"), (true, "merge temporary space")] {
        let (_dir, mut engine) = setup();
        engine.set_test_hot_session_evict_enabled(true);
        append(&mut engine, 1, BASE, 10);
        let mut old_row = session_row_at(&engine, BASE);
        old_row.revision = 0;
        let archive = engine.session_archive.as_ref().unwrap();
        archive
            .cow_replace(
                None,
                std::slice::from_ref(&old_row),
                &BTreeSet::new(),
                SessionArchiveState::default(),
            )
            .unwrap();
        let archive_dir = archive.directory().to_owned();
        let file_names = || {
            fs::read_dir(&archive_dir)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect::<BTreeSet<_>>()
        };
        let before_files = file_names();
        let before_ack = engine.ingest.acknowledged_through();
        engine.set_test_hot_session_max_bytes(engine.hot_sessions_bytes().unwrap() + 64);
        let now = BASE + 120_000;
        let input = batch(2, now, 20);
        let layout = engine.projection().unwrap().traffic.layout;
        let checkpoint_bytes = engine
            .checkpoint_disk_output(layout, Some((now - 60_000) as i64))
            .unwrap();
        let (cold, temp) = engine.total_cold_and_temp_disk_usage().unwrap();
        let fixture = engine.contrib_archive.directory().join(if is_temp {
            "budget.tmp"
        } else {
            "budget.dat"
        });
        let room = if is_temp {
            DEFAULT_CONTRIB_TEMP_BUDGET - temp
        } else {
            DEFAULT_COLD_CONTRIB_BUDGET - cold - temp
        };
        File::create(&fixture)
            .unwrap()
            .set_len(room - checkpoint_bytes - 2048)
            .unwrap();

        let error = engine.append_batch(&input, &[], now).unwrap_err();
        assert_eq!(error.to_string(), capacity_exhausted(resource).to_string());
        assert_eq!(engine.ingest.acknowledged_through(), before_ack);
        assert_eq!(file_names(), before_files);
        assert_eq!(
            engine
                .session_archive
                .as_ref()
                .unwrap()
                .lookup_session(&old_row.session_id)
                .unwrap(),
            Some(old_row.clone())
        );
        assert_eq!(engine.sessions().unwrap().count(), 1);

        let error = engine.maintain_retention(now, POLICY, 7).unwrap_err();
        assert_eq!(error.to_string(), capacity_exhausted(resource).to_string());
        assert_eq!(file_names(), before_files);
        assert_eq!(
            engine
                .session_archive
                .as_ref()
                .unwrap()
                .pin_for_query()
                .unwrap()
                .unwrap()
                .generation(),
            1
        );
        assert_eq!(totals(&engine.query_window(ALL).unwrap())[0], 10);

        fs::remove_file(fixture).unwrap();
        assert_eq!(
            engine.append_batch(&input, &[], now).unwrap(),
            PersistDisposition::Accepted
        );
        let saved = engine
            .session_archive
            .as_ref()
            .unwrap()
            .lookup_session(&old_row.session_id)
            .unwrap()
            .unwrap();
        assert_eq!(saved.revision, 1);
        assert_eq!(totals(&engine.query_window(ALL).unwrap())[0], 30);
    }
}

#[test]
fn shared_part_corrections_fit_one_batch_and_replay_once() {
    let (dir, mut engine) = setup();
    let mut initial = batch(1, BASE, 10);
    let mut flow = initial.flows[0].clone();
    flow.lifecycle = FlowLifecycle::Active as i32;
    initial.flows = (0..64)
        .map(|offset| {
            let mut item = flow.clone();
            item.client_port += offset;
            item
        })
        .collect();
    engine.append_batch(&initial, &[], BASE).unwrap();
    let now = BASE + 120_000;
    engine.maintain_traffic(now, POLICY).unwrap();
    let before = engine.contrib_archive.pin_for_query().unwrap().unwrap();
    assert_eq!(before.manifest.entries.len(), 1);

    let mut late = batch(2, now, 10);
    late.flows = initial.flows[..16].to_vec();
    late.flows.push(flow);
    for item in &mut late.flows {
        item.last_seen_unix_ms = now;
    }
    let mut attrs = vec![attributed_app("video", 0.8, ""); 16];
    attrs.push(attributed_app("music", 0.99, ""));
    let (hot, cold, _) = engine.budget_limits().unwrap();
    let through = engine.ingest.acknowledged_through();
    engine.set_test_budgets(hot, cold, 1);
    assert_eq!(
        engine.append_batch(&late, &attrs, now).unwrap_err().kind(),
        ErrorKind::StorageFull
    );
    assert_eq!(engine.ingest.acknowledged_through(), through);
    engine.set_test_budgets(hot, cold, 128 * 1024);
    assert_eq!(
        engine.append_batch(&late, &attrs, now).unwrap(),
        PersistDisposition::Accepted
    );
    let after = engine.contrib_archive.pin_for_query().unwrap().unwrap();
    assert_eq!(after.generation(), before.generation() + 1);
    assert_eq!(after.manifest.entries.len(), 2);
    let delta = after
        .manifest
        .entries
        .iter()
        .find(|part| part.is_cow_delta)
        .unwrap();
    assert_eq!(delta.row_count, 16);
    let check = |engine: &TrafficEngine| {
        let facts = engine.query_window(ALL).unwrap();
        assert_eq!(totals(&facts)[0], 810);
        for (name, expected) in [("video", 300), ("music", 30)] {
            let app = engine.ingest.dictionary_id(Application, name).unwrap();
            assert_eq!(
                facts
                    .iter()
                    .filter(|fact| fact.application_id.0 == app)
                    .map(|fact| fact.upload_bytes)
                    .sum::<u64>(),
                expected
            );
        }
    };
    check(&engine);
    drop((before, after, engine));
    let mut reopened = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(
        reopened.append_batch(&late, &attrs, now).unwrap(),
        PersistDisposition::Duplicate
    );
    check(&reopened);
}

#[test]
fn failed_batch_correction_publishes_no_partial_generation_and_recovers_from_journal() {
    let (dir, mut engine) = setup();
    let mut initial = batch(1, BASE, 10);
    initial.flows[0].lifecycle = FlowLifecycle::Active as i32;
    let mut second = initial.flows[0].clone();
    second.client_port += 1;
    initial.flows.push(second);
    engine.append_batch(&initial, &[], BASE).unwrap();
    let now = BASE + 120_000;
    engine.maintain_traffic(now, POLICY).unwrap();
    let archive = &engine.contrib_archive;
    let generation = archive.pin_for_query().unwrap().unwrap().generation();
    let blocker = archive
        .directory()
        .join(format!("manifest-{}.json.tmp", generation + 1));
    fs::create_dir(&blocker).unwrap();

    let mut late = batch(2, now, 10);
    late.flows = initial.flows;
    let attrs = vec![attributed_app("video", 0.9, ""); 2];
    assert!(engine.append_batch(&late, &attrs, now).is_err());
    assert_eq!(
        engine
            .contrib_archive
            .pin_for_query()
            .unwrap()
            .unwrap()
            .generation(),
        generation
    );
    // After journal acceptance a failed projection must stay unavailable
    // until reopen replays the whole event.
    assert!(engine.query_window(ALL).is_err());
    drop(engine);
    fs::remove_dir(blocker).unwrap();
    let mut engine = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(
        engine.append_batch(&late, &attrs, now).unwrap(),
        PersistDisposition::Duplicate
    );
    let facts = engine.query_window(ALL).unwrap();
    assert_eq!(totals(&facts)[0], 40);
    assert!(
        facts
            .iter()
            .all(|fact| engine.resolve(Application, fact.application_id.0) == Some("video"))
    );
}

#[test]
fn contribution_cow_budget_skips_hash_range_false_positives() {
    let (_dir, mut engine) = setup();
    let mut input = batch(1, BASE, 10);
    let mut second = input.flows[0].clone();
    second.client_port += 1;
    input.flows.push(second);
    engine.append_batch(&input, &[], BASE).unwrap();
    let present = session_row_at(&engine, BASE).session_id;
    engine.maintain_traffic(BASE + 120_000, POLICY).unwrap();

    let snapshot = engine.contrib_archive.pin_for_query().unwrap().unwrap();
    let ColdPartStats::Contrib {
        min_session_hash,
        max_session_hash,
        ..
    } = snapshot.manifest.entries[0].stats
    else {
        panic!("expected contribution statistics");
    };
    let absent = (0..1024)
        .map(|id| format!("not-in-archive-{id}"))
        .find(|id| {
            let hash = xxh3_64(id.as_bytes());
            (min_session_hash + 1..max_session_hash).contains(&hash)
        })
        .expect("an absent session within the part's hash range");
    let output = |ids: Vec<String>| engine.contrib_cow_output(ids.into_iter(), 0, None).unwrap();
    assert_eq!(output(vec![absent.clone(); 100]), 0);
    let one_write = output(vec![present.clone()]);
    assert!(one_write > 0);
    assert_eq!(output(vec![absent, present.clone(), present]), one_write);
}

#[test]
fn contribution_cow_budget_rejects_evidence_before_journaling() {
    let (_dir, mut engine) = setup();
    let now = BASE + 120_000;
    let mut input = batch(1, BASE, 10);
    input.flows[0].lifecycle = FlowLifecycle::Active as i32;
    engine.append_batch(&input, &[], BASE).unwrap();
    engine.maintain_traffic(now, POLICY).unwrap();
    let previous = engine
        .contrib_archive
        .pin_for_query()
        .unwrap()
        .unwrap()
        .generation();
    let (cold, _) = engine.total_cold_and_temp_disk_usage().unwrap();
    let (hot_limit, _, temp_limit) = engine.budget_limits().unwrap();
    engine.set_test_budgets(hot_limit, cold - 1, temp_limit);
    let acknowledged = engine.ingest.acknowledged_through();
    engine
        .reclassify_flow("gateway", &input.flows[0], &FlowAttribution::default(), now)
        .unwrap();
    assert_eq!(engine.ingest.acknowledged_through(), acknowledged);

    engine.set_test_budgets(hot_limit, cold + 1, temp_limit);
    let attrs = FlowAttribution {
        application_id: "video".into(),
        application_confidence: 0.95,
        ..FlowAttribution::default()
    };
    let error = engine
        .reclassify_flow("gateway", &input.flows[0], &attrs, now)
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        capacity_exhausted("cold disk").to_string()
    );
    assert_eq!(engine.ingest.acknowledged_through(), acknowledged);
    assert_eq!(
        engine
            .contrib_archive
            .pin_for_query()
            .unwrap()
            .unwrap()
            .generation(),
        previous
    );

    engine.set_test_budgets(hot_limit, DEFAULT_COLD_CONTRIB_BUDGET, temp_limit);
    engine
        .reclassify_flow("gateway", &input.flows[0], &attrs, now)
        .unwrap();
    assert_eq!(totals(&engine.query_window(ALL).unwrap())[0], 10);
    assert_eq!(
        engine
            .session_records()
            .unwrap()
            .next()
            .unwrap()
            .attribution
            .application_id,
        "video"
    );
}

#[test]
fn hot_session_budget_counts_later_same_key_segment_and_attribution_growth() {
    for use_attribution in [false, true] {
        let (_dir, mut engine) = setup();
        engine.set_test_hot_session_max_bytes(2048);
        let mut input = batch(1, BASE, 10);
        let mut later = input.flows[0].clone();
        later.last_seen_unix_ms += 1;
        let mut attribution = FlowAttribution::default();
        if use_attribution {
            attribution.application_id = "example".repeat(650);
            attribution.application_confidence = 0.9;
        } else {
            later.destination_segment = "remote".repeat(700);
        }
        input.flows.push(later);
        let error = engine
            .append_batch(&input, &[FlowAttribution::default(), attribution], BASE + 5)
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            capacity_exhausted("hot session").to_string()
        );
        assert_eq!(engine.ingest.acknowledged_through(), None);
        assert_eq!(engine.sessions().unwrap().count(), 0);

        input.flows.pop();
        assert_eq!(
            engine.append_batch(&input, &[], BASE + 5).unwrap(),
            PersistDisposition::Accepted
        );
    }
}

#[test]
fn budget_reserves_cold_limit_before_synchronous_cooling() {
    let (_dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 10);
    let cold_limit = contribution_disk_usage(backend.contrib_archive.directory())
        .unwrap()
        .0;
    backend.set_test_budgets(HOT_CONTRIB_BYTES_PER_ENTRY, cold_limit, u64::MAX);
    let before = backend.ingest.acknowledged_through();
    let now = BASE + 120_000;
    let error = backend
        .append_batch(&batch(2, now, 20), &[], now)
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::StorageFull);
    assert_eq!(
        error.to_string(),
        capacity_exhausted("cold disk").to_string()
    );
    assert_eq!(backend.ingest.acknowledged_through(), before);
    assert!(backend.contrib_archive.pin_for_query().unwrap().is_none());
    assert_eq!(totals(&backend.query_window(ALL).unwrap())[0], 10);
}

#[test]
fn budget_cooling_checkpoint_failure_allows_append_retry_without_reopening() {
    let (dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 10);
    append(&mut backend, 2, BASE + 60_000, 20);
    backend.set_test_budgets(2 * HOT_CONTRIB_BYTES_PER_ENTRY, u64::MAX, u64::MAX);
    let before = backend.ingest.acknowledged_through();
    let now = BASE + 120_000;
    let next = batch(3, now, 30);
    let blocker = backend.archive.directory().join("manifest-1.json.tmp");
    fs::create_dir(&blocker).unwrap();

    let error = backend.append_batch(&next, &[], now).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::IsADirectory);
    assert_eq!(backend.ingest.acknowledged_through(), before);
    assert_eq!(totals(&backend.query_window(ALL).unwrap())[0], 30);
    assert_eq!(backend.sessions().unwrap().count(), 2);
    assert!(backend.contrib_archive.pin_for_query().unwrap().is_none());
    fs::remove_dir(blocker).unwrap();

    assert_eq!(
        backend.append_batch(&next, &[], now + 2).unwrap(),
        PersistDisposition::Accepted
    );
    let snapshot = backend.contrib_archive.pin_for_query().unwrap().unwrap();
    assert_eq!(snapshot.manifest.total_rows, 2);
    assert_eq!(totals(&backend.query_window(ALL).unwrap())[0], 60);
    drop(snapshot);
    drop(backend);

    let mut reopened = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(
        reopened.append_batch(&next, &[], now + 2).unwrap(),
        PersistDisposition::Duplicate
    );
    assert_eq!(totals(&reopened.query_window(ALL).unwrap())[0], 60);
}

#[test]
fn cold_contrib_disabled_preserves_detail_with_session_headroom() {
    let (_dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 10);
    backend.set_test_budgets(1, u64::MAX, u64::MAX);
    backend.set_test_cold_contrib_enabled(false);
    let before = backend.ingest.acknowledged_through();
    assert_eq!(
        backend
            .append_batch(&batch(2, BASE + 120_000, 20), &[], BASE + 120_000)
            .unwrap(),
        PersistDisposition::Accepted
    );
    assert!(backend.ingest.acknowledged_through() > before);
    let projection = backend.projection().unwrap();
    let hot_entries: usize = projection
        .sessions
        .values()
        .map(|session| session.contributions.0.len())
        .sum();
    let dropped: u64 = projection
        .sessions
        .values()
        .map(|session| session.dropped_contributions)
        .sum();
    assert_eq!(hot_entries, 2);
    assert_eq!(dropped, 0);
    assert!(backend.contrib_archive.pin_for_query().unwrap().is_none());
    assert_eq!(totals(&backend.query_window(ALL).unwrap())[0], 30);
}

#[test]
fn insight_window_is_half_open_and_reports_retention_truncation() {
    let (_dir, mut backend) = setup();
    let key = InsightKey {
        client_ip: "192.0.2.1".parse().unwrap(),
        remote_ip: "198.51.100.1".parse().unwrap(),
        remote_port: 443,
        transport: 6,
        device: DeviceId(1),
        application: 1,
        category: 0,
        protocol: 6,
        domain: 0,
        organization: 0,
        traffic_role: 0,
    };
    let mut delta = InsightDelta::default();
    delta.upload = 10;
    backend
        .projection
        .as_mut()
        .unwrap()
        .insights
        .record(key, delta, 59_999)
        .unwrap();
    delta.upload = 20;
    backend
        .projection
        .as_mut()
        .unwrap()
        .insights
        .record(key, delta, 60_000)
        .unwrap();
    let first = backend.insight_window(0, 60_000).unwrap();
    let second = backend.insight_window(60_000, 120_000).unwrap();
    assert!(first.rows.iter().all(|row| row.minute_start_ms == 0));
    assert!(second.rows.iter().all(|row| row.minute_start_ms == 60_000));
    assert_eq!(
        first.rows.iter().map(|row| row.counts.upload).sum::<i64>(),
        10
    );
    assert_eq!(
        second.rows.iter().map(|row| row.counts.upload).sum::<i64>(),
        20
    );
    assert!(!backend.insight_window(0, 120_000).unwrap().truncated);
    assert!(!backend.insight_window(0, 120_000).unwrap().rows.is_empty());

    let projection = backend.projection.as_mut().unwrap();
    projection.insights.evict_before(60_000);
    assert!(backend.insight_window(0, 120_000).unwrap().truncated);
}

#[test]
fn fresh_insight_window_is_not_truncated_before_first_event() {
    let (_dir, backend) = setup();
    assert!(
        !backend
            .insight_window(0, 24 * 60 * 60 * 1_000)
            .unwrap()
            .truncated
    );
}

#[test]
fn projection_checkpoint_stream_restore_roundtrip() {
    let (dir, backend) = setup();
    let mut backend = backend;
    append(&mut backend, 1, BASE, 10);
    let projection = backend.projection().unwrap();
    let state = projection
        .traffic
        .archive_state(projection.traffic.layout, None);
    projection.save(&backend.ingest, 41, state).unwrap();
    let restored = Projection::restore(
        &backend.ingest,
        41,
        state,
        projection.traffic.contribution_limit,
    )
    .unwrap();
    assert_eq!(restored.sessions.len(), projection.sessions.len());
    let original = &projection.sessions.values().next().unwrap().contributions.0;
    let restored_contributions = &restored.sessions.values().next().unwrap().contributions.0;
    assert_eq!(restored_contributions, original);
    let key = restored_contributions.first_key_value().unwrap().0;
    assert_eq!(key.transport, 6);
    assert_eq!(key.traffic_role, 0);
    assert!(projection.insights.stats().rows > 0);
    assert_eq!(
        restored.insights.total_counts(),
        projection.insights.total_counts()
    );
    assert_eq!(restored.insights.stats(), projection.insights.stats());
    assert_eq!(
        restored.sessions_by_last_seen,
        projection.sessions_by_last_seen
    );
    assert_eq!(
        restored.sessions_by_policy_flow,
        projection.sessions_by_policy_flow
    );
    assert_eq!(
        restored.sessions_by_remote_ip,
        projection.sessions_by_remote_ip
    );
    assert_eq!(
        restored.traffic.aggregate.fact_count(),
        projection.traffic.aggregate.fact_count()
    );
    assert_eq!(
        restored
            .sessions
            .values()
            .map(|s| s.contributions.0.len())
            .sum::<usize>(),
        projection
            .sessions
            .values()
            .map(|s| s.contributions.0.len())
            .sum::<usize>()
    );
    drop(backend);
    drop(dir);
}

#[test]
fn insight_journal_replay_matches_live_projection() {
    let (dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 10);
    append(&mut backend, 2, BASE + 60_000, 20);
    let live = backend.projection().unwrap().insights.total_counts();
    assert_eq!(backend.projection().unwrap().insights.stats().rows, 2);
    drop(backend);
    let reopened = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(reopened.projection().unwrap().insights.total_counts(), live);
}

#[test]
fn deferred_projection_checkpoint_does_not_rearchive_cooled_sessions() {
    const CHILD_ENV: &str = "NETQMON_DEFERRED_CHECKPOINT_TEST_DIR";
    if let Some(path) = std::env::var_os(CHILD_ENV) {
        let mut backend = TrafficEngine::open(Path::new(&path)).unwrap();
        let now = BASE + 2 * DAY;
        backend.maintain_retention(now, POLICY, 0).unwrap();
        let baseline = backend
            .session_archive
            .as_ref()
            .unwrap()
            .total_rows()
            .unwrap();
        append(&mut backend, 2, now - 3 * HOUR, 10);
        backend.maintain_retention(now + 60_000, POLICY, 0).unwrap();
        let after_first = backend
            .session_archive
            .as_ref()
            .unwrap()
            .total_rows()
            .unwrap();
        backend
            .maintain_retention(now + 120_000, POLICY, 7)
            .unwrap();
        let after_second = backend
            .session_archive
            .as_ref()
            .unwrap()
            .total_rows()
            .unwrap();
        assert_eq!(
            after_first,
            baseline + 1,
            "deferred tick must archive the cooled session once"
        );
        assert_eq!(
            after_second, after_first,
            "a later tick must not re-archive the same session"
        );
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let test = format!(
        "{}::deferred_projection_checkpoint_does_not_rearchive_cooled_sessions",
        module_path!().split_once("::").unwrap().1
    );
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &test])
        .env(CHILD_ENV, dir.path())
        .env("NETQMON_PROJECTION_CHECKPOINT_INTERVAL_MS", "300000")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn new_session_reclassify_skips_cold_contrib_archive_in_admission_and_commit() {
    let (dir, mut engine) = setup();
    let old_hour = BASE;
    let new_hour = BASE + 2 * HOUR;

    // Seed an old session and cool its contributions into contrib-archive.
    let mut old_batch = batch(1, old_hour, 100);
    old_batch.flows[0].client_port = 40_001;
    engine
        .append_batch(
            &old_batch,
            &[attributed_app("youtube", 0.7, "video")],
            old_hour,
        )
        .unwrap();
    engine
        .maintain_retention(old_hour + HOUR, POLICY, 0)
        .unwrap();
    let cold_manifest = engine
        .contrib_archive
        .pin_for_query()
        .unwrap()
        .expect("old contribution must be cooled into contrib-archive");
    let old_cidx = dir
        .path()
        .join("contrib-archive")
        .join(&cold_manifest.manifest.entries[0].index_filename);
    drop(cold_manifest);

    // Corrupt the unrelated old hour's cidx file: any scan of that part during
    // a brand-new session's ingest/reclassify would fail with InvalidData.
    let mut corrupt = fs::read(&old_cidx).unwrap();
    let mid = corrupt.len() / 2;
    corrupt[mid] ^= 0xff;
    fs::write(&old_cidx, corrupt).unwrap();

    // Create a brand-new session inside the cooling window and reclassify it via
    // both reclassify_flow and append_batch. Neither admission (contrib_cow_output)
    // nor commit (load_session_buckets) may probe the cold contribution archive.
    let mut fresh = batch(2, new_hour, 50);
    fresh.flows[0].client_port = 40_002;
    let lookups_before = engine.contrib_archive.test_lookups();
    engine
        .append_batch(&fresh, &[attributed_app("unknown", 0.1, "other")], new_hour)
        .unwrap();
    engine
        .reclassify_flow(
            "gateway",
            &fresh.flows[0],
            &attributed_app("netflix", 0.9, "video"),
            new_hour + 10_000,
        )
        .unwrap();

    let mut fresh_update = batch(3, new_hour + 20_000, 25);
    fresh_update.flows[0].client_port = 40_002;
    fresh_update.flows[0].first_seen_unix_ms = new_hour;
    fresh_update.flows[0].last_seen_unix_ms = new_hour + 20_000;
    engine
        .append_batch(
            &fresh_update,
            &[attributed_app("netflix-uhd", 0.99, "video")],
            new_hour + 20_000,
        )
        .unwrap();
    assert_eq!(
        engine.contrib_archive.test_lookups(),
        lookups_before,
        "new session inside cooling window must not probe cold contributions"
    );

    // Even after the new session ages past the cooling window, narrowing the
    // cold lookup window to [session.first_minute_ms, last_seen + 1h] must still
    // skip the unrelated older hour partition (`old_hour`).
    engine
        .reclassify_flow(
            "gateway",
            &fresh_update.flows[0],
            &attributed_app("netflix-4k", 1.0, "video"),
            new_hour + HOUR,
        )
        .unwrap();
}

#[test]
fn pressure_preserves_late_attribution_and_replay() {
    for joint in [false, true] {
        let (dir, mut engine) = setup();
        engine.set_test_budgets(256, u64::MAX, u64::MAX);
        append(&mut engine, 1, BASE, 10);
        if joint {
            engine.set_test_hot_session_max_bytes(2 * engine.hot_sessions_bytes().unwrap() - 128);
        }
        append(&mut engine, 2, BASE + 1, 20);
        if joint {
            assert!(
                engine.hot_sessions_bytes().unwrap() <= engine.hot_session_max_bytes().unwrap()
            );
            assert!(engine.contrib_archive.pin_for_query().unwrap().is_some());
        }
        let first = batch(1, BASE, 10);
        engine
            .reclassify_flow(
                "gateway",
                &first.flows[0],
                &attributed_app("youtube", 0.99, ""),
                BASE + 2,
            )
            .unwrap();
        let check = |engine: &TrafficEngine| {
            let facts = engine.query_window(ALL).unwrap();
            assert_eq!(totals(&facts)[0], 30);
            let app = engine.ingest.dictionary_id(Application, "youtube").unwrap();
            assert_eq!(
                facts
                    .iter()
                    .filter(|f| f.application_id.0 == app)
                    .map(|f| f.upload_bytes)
                    .sum::<u64>(),
                10
            );
            assert!(
                engine
                    .projection()
                    .unwrap()
                    .sessions
                    .values()
                    .all(|s| s.dropped_contributions == 0)
            );
            assert_eq!(engine.sessions().unwrap().count(), 2);
        };
        check(&engine);
        drop(engine);
        let mut reopened = TrafficEngine::open(dir.path()).unwrap();
        assert_eq!(
            reopened.append_batch(&first, &[], BASE + 3).unwrap(),
            PersistDisposition::Duplicate
        );
        check(&reopened);
    }
}

#[test]
fn cooling_target_respects_memory_and_session_limits() {
    const MIB: u64 = 1024 * 1024;
    assert_eq!(contribution_target(64 * MIB, None), 8 * MIB);
    assert_eq!(contribution_target(64 * MIB, Some(256 * MIB)), 4 * MIB);
    assert_eq!(contribution_target(8 * MIB, Some(1024 * MIB)), MIB);
    assert_eq!(contribution_target(512 * MIB, Some(8192 * MIB)), 64 * MIB);
}

#[test]
fn pressure_checkpoint_failure_retries_without_loss() {
    let (dir, mut engine) = setup();
    append(&mut engine, 1, BASE, 10);
    engine.set_test_hot_session_max_bytes(2 * engine.hot_sessions_bytes().unwrap() - 128);
    engine.set_test_budgets(256, u64::MAX, u64::MAX);
    let before = engine.ingest.acknowledged_through();
    let blocker = engine.archive.directory().join("manifest-1.json.tmp");
    fs::create_dir(&blocker).unwrap();
    let next = batch(2, BASE + 1, 20);
    assert_eq!(
        engine
            .append_batch(&next, &[], BASE + 1)
            .unwrap_err()
            .kind(),
        ErrorKind::IsADirectory
    );
    assert_eq!(engine.ingest.acknowledged_through(), before);
    assert_eq!(engine.projection().unwrap().hot_contributions_total, 1);
    assert!(engine.contrib_archive.pin_for_query().unwrap().is_none());
    fs::remove_dir(blocker).unwrap();
    append(&mut engine, 2, BASE + 1, 20);
    drop(engine);
    let mut reopened = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(
        reopened.append_batch(&next, &[], BASE + 2).unwrap(),
        PersistDisposition::Duplicate
    );
    assert_eq!(totals(&reopened.query_window(ALL).unwrap())[0], 30);
}

#[test]
fn pressure_probes_are_throttled_but_hard_limits_are_not() {
    let (_dir, mut engine) = setup();
    engine.set_test_budgets(256, u64::MAX, u64::MAX);
    append(&mut engine, 1, BASE, 10);
    append(&mut engine, 2, BASE + 1, 20);
    let probe = engine.next_cooling_probe_ms;
    assert!(probe > BASE + 2);
    append(&mut engine, 3, BASE + 2, 30);
    assert_eq!(engine.next_cooling_probe_ms, probe);
    engine.set_test_hot_session_max_bytes(1);
    let before = engine.ingest.acknowledged_through();
    assert_eq!(
        engine
            .append_batch(&batch(4, BASE + 3, 40), &[], BASE + 3)
            .unwrap_err()
            .kind(),
        ErrorKind::StorageFull
    );
    assert_eq!(engine.ingest.acknowledged_through(), before);
    assert!(engine.contrib_archive.pin_for_query().unwrap().is_none());
}

#[test]
fn pressure_legacy_partial_checkpoint_keeps_original_attribution() {
    let (dir, mut engine) = setup();
    let first = batch(1, BASE, 10);
    engine.append_batch(&first, &[], BASE).unwrap();
    let original = engine.query_window(ALL).unwrap();
    // Reproduce the partial session serialized by cfe7776c, with no
    // matching cold contribution for the missing minute.
    let projection = engine.projection.as_mut().unwrap();
    let session = projection.sessions.values_mut().next().unwrap();
    session.contributions.0.clear();
    session.dropped_contributions = 1;
    let layout = projection.traffic.layout;
    TrafficEngine::publish_checkpoint(
        &engine.archive,
        &engine.contrib_archive,
        &engine.ingest,
        projection,
        layout,
        None,
    )
    .unwrap();
    drop(engine);
    let mut engine = TrafficEngine::open(dir.path()).unwrap();
    let ack = engine.ingest.acknowledged_through();
    engine
        .reclassify_flow(
            "gateway",
            &first.flows[0],
            &attributed_app("youtube", 0.99, ""),
            BASE + 2,
        )
        .unwrap();
    assert_eq!(ack, engine.ingest.acknowledged_through());
    let session = engine
        .projection()
        .unwrap()
        .sessions
        .values()
        .next()
        .unwrap();
    assert_eq!(session.dropped_contributions, 1);
    assert_eq!(session.fact.application_id, original[0].application_id);
    assert_eq!(engine.query_window(ALL).unwrap(), original);
}

#[test]
fn pressure_same_minute_delta_after_spill_corrects_hot_and_cold_rows() {
    let (dir, mut engine) = setup();
    engine.set_test_budgets(256, u64::MAX, u64::MAX);
    append(&mut engine, 1, BASE, 10);
    engine.set_test_hot_session_max_bytes(2 * engine.hot_sessions_bytes().unwrap() - 128);
    append(&mut engine, 2, BASE + 1, 20);
    assert!(engine.contrib_archive.pin_for_query().unwrap().is_some());
    engine.set_test_hot_session_max_bytes(DEFAULT_HOT_SESSION_BUDGET);
    let mut delta = batch(3, BASE + 10, 40);
    delta.flows[0].first_seen_unix_ms = BASE;
    engine.append_batch(&delta, &[], BASE + 10).unwrap();
    engine
        .reclassify_flow(
            "gateway",
            &delta.flows[0],
            &attributed_app("youtube", 0.99, ""),
            BASE + 15,
        )
        .unwrap();
    let check = |engine: &TrafficEngine| {
        let facts = engine.query_window(ALL).unwrap();
        assert_eq!(totals(&facts), [70, 35, 6, 3]);
        let app = engine.ingest.dictionary_id(Application, "youtube").unwrap();
        assert_eq!(
            facts
                .iter()
                .filter(|f| f.application_id.0 == app)
                .map(|f| f.upload_bytes)
                .sum::<u64>(),
            50
        );
        assert_insight_total(engine, [70, 35, 6, 3]);
    };
    check(&engine);
    drop(engine);
    check(&TrafficEngine::open(dir.path()).unwrap());
}

#[test]
fn pressure_evidence_growth_spills_before_reclassifying() {
    let (dir, mut engine) = setup();
    let first = batch(1, BASE, 10);
    engine.set_test_budgets(1, u64::MAX, u64::MAX);
    append(&mut engine, 1, BASE, 10);
    let limit = engine.hot_sessions_bytes().unwrap();
    engine.set_test_hot_session_max_bytes(limit);
    engine
        .reclassify_flow(
            "gateway",
            &first.flows[0],
            &attributed_app("youtube-premium", 0.99, ""),
            BASE + 1,
        )
        .unwrap();
    assert!(engine.hot_sessions_bytes().unwrap() <= limit);
    assert!(engine.contrib_archive.pin_for_query().unwrap().is_some());
    drop(engine);
    let engine = TrafficEngine::open(dir.path()).unwrap();
    let facts = engine.query_window(ALL).unwrap();
    assert_eq!(totals(&facts), [10, 5, 2, 1]);
    assert_eq!(
        engine
            .ingest
            .resolve(Application, facts[0].application_id.0),
        Some("youtube-premium")
    );
}

#[test]
fn pressure_without_session_budget_or_archive_rejects_before_ack() {
    let (_dir, mut engine) = setup();
    engine.set_test_hot_session_max_bytes(u64::MAX);
    engine.set_test_cold_contrib_enabled(false);
    engine.set_test_budgets(HOT_CONTRIB_BYTES_PER_ENTRY, u64::MAX, u64::MAX);
    append(&mut engine, 1, BASE, 10);
    let before = engine.ingest.acknowledged_through();
    let error = engine
        .append_batch(&batch(2, BASE + 1, 20), &[], BASE + 1)
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        capacity_exhausted("hot contribution").to_string()
    );
    assert_eq!(engine.ingest.acknowledged_through(), before);
    assert_eq!(totals(&engine.query_window(ALL).unwrap()), [10, 5, 2, 1]);
}

#[test]
fn pressure_automatic_target_leaves_routine_cooling_to_maintenance() {
    let (_dir, mut engine) = setup();
    engine.contribution_target = HOT_CONTRIB_BYTES_PER_ENTRY;
    engine.explicit_contribution_target = false;
    engine.set_test_hot_session_max_bytes(DEFAULT_HOT_SESSION_BUDGET);
    append(&mut engine, 1, BASE, 10);
    append(&mut engine, 2, BASE + 120_000, 20);
    assert!(engine.contrib_archive.pin_for_query().unwrap().is_none());
    assert_eq!(engine.projection().unwrap().hot_contributions_total, 2);
    engine.maintain_traffic(BASE + 120_001, POLICY).unwrap();
    assert!(engine.contrib_archive.pin_for_query().unwrap().is_some());
    assert_eq!(engine.projection().unwrap().hot_contributions_total, 1);
    assert_eq!(totals(&engine.query_window(ALL).unwrap()), [30, 15, 4, 2]);
}

#[test]
fn pressure_automatic_target_still_spills_at_session_limit() {
    let (_dir, mut engine) = setup();
    engine.contribution_target = HOT_CONTRIB_BYTES_PER_ENTRY;
    engine.explicit_contribution_target = false;
    append(&mut engine, 1, BASE, 10);
    let limit = 2 * engine.hot_sessions_bytes().unwrap() - 128;
    engine.set_test_hot_session_max_bytes(limit);
    append(&mut engine, 2, BASE + 1, 20);
    assert!(engine.contrib_archive.pin_for_query().unwrap().is_some());
    assert!(engine.hot_sessions_bytes().unwrap() <= limit);
    assert_eq!(totals(&engine.query_window(ALL).unwrap()), [30, 15, 4, 2]);
}

#[test]
fn checkpoint_disk_output_uses_archived_part_size_instead_of_row_count_inflation() {
    let (_dir, mut engine) = setup();
    // Seal 600 distinct minute-bucket rows into archived Parquet parts.
    let mut seq = 1u64;
    for minute in 0..10u64 {
        let ts = BASE + minute * 60_000;
        let mut input = batch(seq, ts, 10);
        let template = input.flows.pop().unwrap();
        let mut flows = Vec::with_capacity(60);
        for index in 0..60u8 {
            let mut flow = template.clone();
            flow.client_port = 10_000 + u32::from(index);
            flow.remote_ip = vec![198, 51, 100, index + 1];
            flows.push(flow);
        }
        input.flows = flows;
        engine.append_batch(&input, &[], ts).unwrap();
        seq += 1;
    }
    // Archive minute parts into cold traffic archive (past the hot minute window).
    let archive_at = BASE + 4 * 3_600_000;
    engine.maintain_traffic(archive_at, POLICY).unwrap();
    let snapshot = engine
        .archive
        .snapshot()
        .unwrap()
        .expect("archived traffic");
    let parts = snapshot.entries_for_query().unwrap();
    assert!(!parts.is_empty());
    let total_rows: u64 = parts.iter().map(|part| part.row_count).sum();
    let total_size_bytes: u64 = parts.iter().map(|part| part.size_bytes).sum();
    assert!(
        total_rows >= 600,
        "expected >= 600 archived rows, got {total_rows}"
    );
    let row_inflated_bytes = total_rows * COLD_FIXED_ROW_BYTES;
    assert!(
        total_size_bytes < row_inflated_bytes / 4,
        "compressed Parquet size ({total_size_bytes}) should be much smaller than row_count * 512 ({row_inflated_bytes})"
    );

    // Advance layout past minute retention so all archived minute parts must roll up to hour tier.
    let rollup_at = BASE + (u64::from(POLICY.minute_days) + 1) * 86_400_000;
    let next_layout = engine
        .projection()
        .unwrap()
        .traffic
        .layout
        .advance(rollup_at, POLICY)
        .unwrap();
    let estimate = engine.checkpoint_disk_output(next_layout, None).unwrap();
    assert!(
        estimate < row_inflated_bytes,
        "rollup estimate ({estimate}) must use archived part size_bytes ({total_size_bytes}) instead of row_count * 512 ({row_inflated_bytes})"
    );

    // Rollup must succeed even when temp_limit is tighter than the old row_count * 512 inflation.
    let tight_temp_limit = estimate + 64 * 1024;
    assert!(tight_temp_limit < row_inflated_bytes);
    engine.set_test_budgets(
        DEFAULT_HOT_CONTRIB_BUDGET,
        DEFAULT_COLD_CONTRIB_BUDGET,
        tight_temp_limit,
    );
    engine.maintain_traffic(rollup_at, POLICY).unwrap();
    assert_eq!(totals(&engine.query_window(ALL).unwrap())[0], 600 * 10);
}

#[test]
fn engine_marks_reopen_required_when_projection_is_missing() {
    let (_dir, mut engine) = setup();
    let handle = engine.reopen_required_handle();
    assert!(!engine.requires_reopen());
    assert!(!handle.load(Ordering::Acquire));

    let _ = engine.projection.take();
    assert!(engine.projection().is_err());
    assert!(handle.load(Ordering::Acquire));
    assert!(engine.requires_reopen());
}
