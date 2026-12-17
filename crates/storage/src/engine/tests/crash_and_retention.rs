use super::*;

#[test]
fn crash_after_staging_parquet_parts_cleans_all_archives_on_reopen() {
    let (dir, mut engine) = setup();
    append(&mut engine, 1, BASE, 10);
    let facts = engine.query_window(ALL).unwrap();
    let session_archive = engine.session_archive.as_ref().unwrap();
    let row = session_row_at(&engine, BASE);
    let contrib = engine
        .projection()
        .unwrap()
        .collect_coolable_contributions(&engine.ingest, 0, (BASE + HOUR) as i64)
        .unwrap();
    assert_eq!(contrib.len(), 1);
    let session = session_archive.seal_part(1, false, &[row]).unwrap();
    let contribution = engine
        .contrib_archive
        .seal_part(1, false, &contrib)
        .unwrap();
    let traffic = crate::seal::seal(engine.archive.directory(), 1, &facts).unwrap();

    let staged = [
        (session_archive.directory(), session.filename.as_str()),
        (
            engine.contrib_archive.directory(),
            contribution.filename.as_str(),
        ),
        (engine.archive.directory(), traffic.filename.as_str()),
    ]
    .map(|(archive, filename)| {
        let path = archive.join(filename);
        let temp = archive.join(format!("{filename}.tmp"));
        fs::rename(&path, &temp).unwrap();
        assert!(fs::metadata(&temp).unwrap().len() > 0);
        (temp, path)
    });
    fs::remove_file(session_archive.directory().join(session.index_filename)).unwrap();
    fs::remove_file(
        engine
            .contrib_archive
            .directory()
            .join(contribution.index_filename),
    )
    .unwrap();
    drop(engine);

    let mut engine = TrafficEngine::open(dir.path()).unwrap();
    for (temp, final_path) in staged {
        assert!(
            !temp.exists() && !final_path.exists(),
            "staged part survived: {temp:?}"
        );
    }
    assert!(engine.contrib_archive.pin_for_query().unwrap().is_none());
    assert!(
        engine
            .session_archive
            .as_ref()
            .unwrap()
            .pin_for_query()
            .unwrap()
            .is_none()
    );
    assert_eq!(engine.query_window(ALL).unwrap(), facts);
    assert_acknowledged_batches(&mut engine, &[(1, BASE, 10)]);
    engine.maintain_retention(NOW, POLICY, 7).unwrap();
    assert_acknowledged_batches(&mut engine, &[(1, BASE, 10)]);
    assert_eq!(
        engine
            .session_archive
            .as_ref()
            .unwrap()
            .pin_for_query()
            .unwrap()
            .unwrap()
            .manifest
            .total_rows,
        1
    );
    let paths: Vec<_> = {
        let traffic = engine.archive.snapshot().unwrap().unwrap();
        traffic
            .entries_for_query()
            .unwrap()
            .iter()
            .map(|entry| engine.archive.directory().join(&entry.filename))
            .collect()
    };
    assert_eq!(paths.len(), 1);
    drop(engine);
    assert_corrupt_archive_file_rejected(dir.path(), &paths[0]);
}

#[test]
fn crash_after_staging_cold_sidecars_removes_orphan_parts_and_validates_committed_indexes() {
    use crate::cold::manifest::{ArchiveKind, ColdPartEntry};

    let (dir, mut engine) = setup();
    append(&mut engine, 1, BASE, 10);
    let row = session_row_at(&engine, BASE);
    let cutoff = (BASE + HOUR) as i64;
    let contributions = engine
        .projection()
        .unwrap()
        .collect_coolable_contributions(&engine.ingest, 0, cutoff)
        .unwrap();
    assert_eq!(contributions.len(), 1);
    let sessions = engine.session_archive.as_ref().unwrap();
    let paths = [
        (sessions.directory(), ArchiveKind::Sessions, row.gateway_id),
        (
            engine.contrib_archive.directory(),
            ArchiveKind::Contrib,
            contributions[0].gateway_id,
        ),
    ]
    .map(|(archive, kind, gateway)| {
        let part = ColdPartEntry::part_filename(kind, gateway, BASE as i64, 1, false);
        let index = ColdPartEntry::sidecar_filename(kind, gateway, BASE as i64, 1, false);
        let final_index = archive.join(&index);
        fs::create_dir(&final_index).unwrap();
        (
            archive.join(part),
            archive.join(format!("{index}.tmp")),
            final_index,
        )
    });
    assert_eq!(
        sessions.seal_part(1, false, &[row]).unwrap_err().kind(),
        ErrorKind::IsADirectory
    );
    assert_eq!(
        engine
            .contrib_archive
            .seal_part(1, false, &contributions)
            .unwrap_err()
            .kind(),
        ErrorKind::IsADirectory
    );
    for (part, index, blocker) in &paths {
        assert!(part.is_file());
        assert!(fs::metadata(index).unwrap().len() > 0);
        fs::remove_dir(blocker).unwrap();
    }
    drop(engine);

    let mut engine = TrafficEngine::open(dir.path()).unwrap();
    for (part, index, final_index) in &paths {
        assert!(!part.exists() && !index.exists() && !final_index.exists());
    }
    assert!(engine.contrib_archive.pin_for_query().unwrap().is_none());
    assert!(
        engine
            .session_archive
            .as_ref()
            .unwrap()
            .pin_for_query()
            .unwrap()
            .is_none()
    );
    assert_acknowledged_batches(&mut engine, &[(1, BASE, 10)]);
    engine.maintain_retention(BASE + HOUR, POLICY, 7).unwrap();
    let indexes = [
        (
            engine
                .session_archive
                .as_ref()
                .unwrap()
                .pin_for_query()
                .unwrap()
                .unwrap()
                .manifest
                .entries[0]
                .index_filename
                .clone(),
            &paths[0].2,
        ),
        (
            engine
                .contrib_archive
                .pin_for_query()
                .unwrap()
                .unwrap()
                .manifest
                .entries[0]
                .index_filename
                .clone(),
            &paths[1].2,
        ),
    ];
    for (name, path) in indexes {
        assert_eq!(path.file_name().unwrap().to_str(), Some(name.as_str()));
    }
    drop(engine);
    for (_, _, index) in paths {
        assert_corrupt_archive_file_rejected(dir.path(), &index);
    }
}

#[test]
fn crash_before_projection_rename_restores_previous_checkpoint_and_replays_tail() {
    let dir = tempfile::tempdir().unwrap();
    let mut engine =
        TrafficEngine::open_with_contribution_limit(dir.path(), Ok("37".into())).unwrap();
    append(&mut engine, 1, BASE, 10);
    engine.maintain_traffic(NOW, POLICY).unwrap();
    let old_checkpoint = dir.path().join("projection-1.json.zst");
    let old_bytes = fs::read(&old_checkpoint).unwrap();

    append(&mut engine, 2, NOW, 20);
    let next_checkpoint = dir.path().join("projection-2.json.zst");
    let temp = dir.path().join("projection-2.json.zst.tmp");
    fs::create_dir(&next_checkpoint).unwrap();
    assert_eq!(
        engine
            .maintain_traffic(NOW + HOUR, POLICY)
            .unwrap_err()
            .kind(),
        ErrorKind::IsADirectory
    );
    assert!(fs::metadata(&temp).unwrap().len() > 0);
    fs::remove_dir(&next_checkpoint).unwrap();
    drop(engine);

    let mut engine = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(
        engine.archive.snapshot().unwrap().unwrap().checkpoint(),
        Some(1)
    );
    assert_eq!(
        engine
            .projection()
            .unwrap()
            .traffic
            .contribution_limit
            .get(),
        37
    );
    assert_eq!(fs::read(old_checkpoint).unwrap(), old_bytes);
    assert!(!next_checkpoint.exists());
    assert!(!temp.exists());
    assert_acknowledged_batches(&mut engine, &[(1, BASE, 10), (2, NOW, 20)]);

    engine.maintain_traffic(NOW + HOUR, POLICY).unwrap();
    assert_eq!(
        engine.archive.snapshot().unwrap().unwrap().checkpoint(),
        Some(2)
    );
    assert!(!temp.exists());
    drop(engine);
    let valid = fs::read(&next_checkpoint).unwrap();
    fs::write(&next_checkpoint, old_bytes).unwrap();
    let error = TrafficEngine::open(dir.path()).err().unwrap();
    assert_eq!(error.kind(), ErrorKind::InvalidData);
    assert!(
        error
            .to_string()
            .contains("projection checkpoint does not match its manifest"),
        "{error}"
    );
    fs::write(next_checkpoint, valid).unwrap();
    assert_acknowledged_batches(
        &mut TrafficEngine::open(dir.path()).unwrap(),
        &[(1, BASE, 10), (2, NOW, 20)],
    );
}

#[test]
fn crash_with_sessions_manifest_ahead_of_traffic_preserves_both_acknowledged_views() {
    let (dir, mut engine) = setup();
    append(&mut engine, 1, BASE, 10);
    let now = BASE + HOUR;
    engine.maintain_traffic(now, POLICY).unwrap();

    let at = now + HOUR;
    append(&mut engine, 2, at, 20);
    let expected = session_row_at(&engine, at);
    let now = at + HOUR;
    let blocker = engine.archive.directory().join("manifest-2.json.tmp");
    fs::create_dir(&blocker).unwrap();
    assert!(engine.maintain_traffic(now, POLICY).is_err());
    let sessions = engine.session_archive.as_ref().unwrap();
    let committed = sessions.pin_for_query().unwrap().unwrap().manifest;
    assert_eq!(committed.total_rows, 2);
    assert_eq!(
        committed.state.through,
        engine.ingest.acknowledged_through()
    );
    let traffic = engine.archive.snapshot().unwrap().unwrap();
    assert_eq!(traffic.checkpoint(), Some(1));
    assert!(traffic.archive().unwrap().through < committed.state.through);
    let orphan_projection = dir.path().join("projection-2.json.zst");
    assert!(orphan_projection.is_file());
    drop(traffic);
    fs::remove_dir(blocker).unwrap();
    drop(engine);

    let mut engine = TrafficEngine::open(dir.path()).unwrap();
    assert!(!orphan_projection.exists());
    assert_eq!(
        engine.archive.snapshot().unwrap().unwrap().checkpoint(),
        Some(1)
    );
    assert_eq!(session_row_at(&engine, at), expected);
    assert_acknowledged_batches(&mut engine, &[(1, BASE, 10), (2, at, 20)]);
    engine.maintain_traffic(now, POLICY).unwrap();
    let sessions = engine.session_archive.as_ref().unwrap();
    assert_eq!(
        sessions.pin_for_query().unwrap().unwrap().manifest,
        committed
    );
    assert_eq!(
        sessions.lookup_session(&expected.session_id).unwrap(),
        Some(expected)
    );
    let path = sessions.directory().join(&committed.entries[0].filename);
    drop(engine);
    assert_corrupt_archive_file_rejected(dir.path(), &path);
}

#[test]
fn crash_after_session_cow_preserves_pinned_generation_until_reclaim() {
    let (dir, mut engine) = setup();
    engine.set_test_hot_session_evict_enabled(false);
    let now = BASE + HOUR;
    append(&mut engine, 1, BASE, 10);
    engine.maintain_retention(now, POLICY, 0).unwrap();
    let archive = engine.session_archive.as_ref().unwrap();
    let old = archive.pin_for_query().unwrap().unwrap();
    let old_row = session_row_at(&engine, BASE);
    let old_manifest = archive.directory().join("manifest-1.json");
    let old_part = archive.directory().join(&old.manifest.entries[0].filename);
    let old_index = archive
        .directory()
        .join(&old.manifest.entries[0].index_filename);

    append(&mut engine, 2, BASE, 20);
    let updated = session_row_at(&engine, BASE);
    assert_eq!(updated.session_id, old_row.session_id);
    assert_eq!(updated.upload_bytes, 30);
    let archive = engine.session_archive.as_ref().unwrap();
    let published = archive
        .cow_replace(
            Some(old.generation()),
            std::slice::from_ref(&updated),
            &BTreeSet::new(),
            crate::cold::manifest::SessionArchiveState {
                through: engine.ingest.acknowledged_through(),
                ..old.manifest.state
            },
        )
        .unwrap();
    assert_eq!(published.generation, 2);
    assert_eq!(published.total_rows, 1);
    drop(engine);

    let mut engine = TrafficEngine::open(dir.path()).unwrap();
    assert_acknowledged_batches(&mut engine, &[(1, BASE, 10), (2, BASE, 20)]);
    let archive = engine.session_archive.as_ref().unwrap();
    archive.store().reclaim(1, &[]).unwrap();
    assert!(old_manifest.is_file() && old_part.is_file() && old_index.is_file());
    assert_eq!(
        SessionArchive::lookup_in_snapshot(
            archive.directory(),
            archive.store(),
            &old,
            &updated.session_id
        )
        .unwrap(),
        Some(old_row)
    );
    assert_eq!(
        archive.lookup_session(&updated.session_id).unwrap(),
        Some(updated.clone())
    );
    drop(old);
    archive.store().reclaim(1, &[]).unwrap();
    assert!(!old_manifest.exists() && !old_part.exists() && !old_index.exists());
    let current = archive.directory().join(&published.entries[0].filename);
    drop(engine);

    assert_corrupt_archive_file_rejected(dir.path(), &current);
    let engine = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(
        engine
            .session_archive
            .as_ref()
            .unwrap()
            .lookup_session(&updated.session_id)
            .unwrap(),
        Some(updated)
    );
}

#[test]
fn crash_before_journal_seal_switch_repairs_tail_and_rejects_damage_inside_ack_boundary() {
    use std::io::Write;

    let (dir, mut engine) = setup();
    append(&mut engine, 1, BASE, 10);
    engine.maintain_traffic(BASE + HOUR, POLICY).unwrap();
    let seal = dir.path().join("ingest-seal.json");
    let old_seal = fs::read(&seal).unwrap();
    let blocker = dir.path().join("ingest-seal.json.tmp");
    fs::create_dir(&blocker).unwrap();
    assert_eq!(
        TrafficEngine::rotate(
            &engine.archive,
            &engine.contrib_archive,
            engine.session_archive.as_deref(),
            &mut engine.ingest,
            engine.projection.as_ref().unwrap(),
        )
        .unwrap_err()
        .kind(),
        ErrorKind::IsADirectory
    );
    assert_eq!(fs::read(seal).unwrap(), old_seal);
    assert!(dir.path().join("ingest-base-1.json").is_file());
    assert_eq!(
        fs::metadata(dir.path().join("journal-1.log"))
            .unwrap()
            .len(),
        0
    );
    fs::remove_dir(blocker).unwrap();
    drop(engine);

    let journal = dir.path().join("journal-0.log");
    let committed = fs::read(&journal).unwrap();
    fs::OpenOptions::new()
        .append(true)
        .open(&journal)
        .unwrap()
        .write_all(&[1, 2, 3])
        .unwrap();
    let mut engine = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(fs::read(&journal).unwrap(), committed);
    assert_eq!(engine.ingest.base_through(), None);
    assert_acknowledged_batches(&mut engine, &[(1, BASE, 10)]);

    drop(engine);
    let mut damaged = committed.clone();
    damaged[4] ^= 1;
    fs::write(&journal, damaged).unwrap();
    let error = TrafficEngine::open(dir.path()).err().unwrap();
    assert_eq!(error.kind(), ErrorKind::InvalidData);
    assert!(
        error
            .to_string()
            .contains("committed batch records are missing or invalid"),
        "{error}"
    );
    fs::write(&journal, committed).unwrap();

    engine = TrafficEngine::open(dir.path()).unwrap();
    TrafficEngine::rotate(
        &engine.archive,
        &engine.contrib_archive,
        engine.session_archive.as_deref(),
        &mut engine.ingest,
        engine.projection.as_ref().unwrap(),
    )
    .unwrap();
    append(&mut engine, 2, BASE + HOUR, 20);
    drop(engine);
    let mut engine = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(engine.ingest.base_through(), Some(0));
    assert!(!journal.exists());
    assert_acknowledged_batches(&mut engine, &[(1, BASE, 10), (2, BASE + HOUR, 20)]);
}

#[test]
fn crash_mid_session_retention_reclaim_recovers_committed_partitions_and_watermark() {
    let (dir, mut engine) = setup();
    engine.set_test_hot_session_evict_enabled(false);
    let now = BASE + 2 * DAY;
    let recent_at = now - 2 * HOUR;
    append(&mut engine, 1, BASE, 10);
    append(&mut engine, 2, recent_at, 20);
    engine.maintain_retention(now, POLICY, 7).unwrap();
    let archive = engine.session_archive.as_ref().unwrap();
    let old = archive.pin_for_query().unwrap().unwrap();
    assert_eq!(old.manifest.entries.len(), 2);
    let old_id = session_row_at(&engine, BASE).session_id;
    let recent = session_row_at(&engine, recent_at);
    let retired = &old.manifest.entries[0];
    assert_eq!(retired.hour_bucket_ms, BASE as i64);
    let old_manifest = archive
        .directory()
        .join(format!("manifest-{}.json", old.generation()));
    let old_part = archive.directory().join(&retired.filename);
    let old_index = archive.directory().join(&retired.index_filename);

    engine.maintain_retention(now, POLICY, 1).unwrap();
    let archive = engine.session_archive.as_ref().unwrap();
    let committed = archive.pin_for_query().unwrap().unwrap().manifest;
    assert_eq!(committed.generation, old.generation() + 1);
    assert_eq!(
        committed.state.sessions_retained_from_ms,
        (now - DAY) as i64
    );
    assert_eq!(
        committed.state.through,
        engine.ingest.acknowledged_through()
    );
    assert_eq!(committed.entries, old.manifest.entries[1..]);
    assert!(old_part.is_file() && old_index.is_file());
    drop(old);
    drop(engine);

    fs::remove_file(&old_manifest).unwrap();
    fs::File::open(old_manifest.parent().unwrap())
        .unwrap()
        .sync_all()
        .unwrap();

    let mut engine = TrafficEngine::open(dir.path()).unwrap();
    assert!(!old_part.exists() && !old_index.exists());
    assert_acknowledged_batches(&mut engine, &[(1, BASE, 10), (2, recent_at, 20)]);
    assert_eq!(engine.sessions().unwrap().count(), 1);
    engine.maintain_retention(now, POLICY, 7).unwrap();
    let archive = engine.session_archive.as_ref().unwrap();
    assert_eq!(
        archive.pin_for_query().unwrap().unwrap().manifest,
        committed
    );
    assert_eq!(archive.lookup_session(&old_id).unwrap(), None);
    assert_eq!(
        archive.lookup_session(&recent.session_id).unwrap(),
        Some(recent)
    );
    let index = archive
        .directory()
        .join(&committed.entries[0].index_filename);
    drop(engine);
    assert_corrupt_archive_file_rejected(dir.path(), &index);
}

#[test]
fn session_by_id_looks_up_hot_sessions_including_ipv6_and_colon_gateways() {
    let (_dir, mut engine) = setup();
    let v4_flow = FlowDelta {
        ip_version: 4,
        protocol: 6,
        client_ip: vec![10, 0, 0, 2],
        client_port: 12_345,
        remote_ip: vec![192, 0, 2, 1],
        remote_port: 443,
        scope: FlowScope::Internet as i32,
        direction: Direction::Upload as i32,
        lifecycle: FlowLifecycle::Active as i32,
        first_seen_unix_ms: BASE,
        last_seen_unix_ms: BASE + 50,
        upload_bytes: 120,
        download_bytes: 240,
        packets: 3,
        path_type: 2,
        nat: 1,
        source_segment: "lan".to_owned(),
        destination_segment: "wan".to_owned(),
        policy_flow_id: "pf-v4".to_owned(),
        ..FlowDelta::default()
    };
    let v4_attr = FlowAttribution {
        domain: Some("api.example.com".to_owned()),
        organization_id: "org-example".to_owned(),
        application_id: "app-example".to_owned(),
        category_id: "cat-web".to_owned(),
        traffic_role: "client".to_owned(),
        protocol_id: "tls".to_owned(),
        organization_confidence: 0.9,
        application_confidence: 0.95,
        protocol_confidence: 0.88,
        confidence: 0.95,
        reason: "sni".to_owned(),
        evidence_json: r#"[{"source":"sni"}]"#.to_owned(),
    };
    let v6_flow = FlowDelta {
        ip_version: 6,
        protocol: 17,
        client_ip: vec![0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
        client_port: 53_000,
        remote_ip: vec![0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        remote_port: 53,
        scope: FlowScope::Internet as i32,
        direction: Direction::Download as i32,
        lifecycle: FlowLifecycle::Ended as i32,
        first_seen_unix_ms: BASE + 100,
        last_seen_unix_ms: BASE + 150,
        upload_bytes: 64,
        download_bytes: 128,
        packets: 2,
        path_type: 1,
        nat: 0,
        source_segment: "guest".to_owned(),
        destination_segment: "dns".to_owned(),
        ..FlowDelta::default()
    };
    let v6_attr = FlowAttribution {
        application_id: "dns".to_owned(),
        application_confidence: 0.99,
        confidence: 0.99,
        ..FlowAttribution::default()
    };
    let batch_v4 = TelemetryBatch {
        gateway_id: "gw:lab:1".to_owned(),
        boot_id: "boot-1".to_owned(),
        sequence: 1,
        sent_at: BASE,
        flows: vec![v4_flow],
        ..TelemetryBatch::default()
    };
    let batch_v6 = TelemetryBatch {
        gateway_id: "gateway".to_owned(),
        boot_id: "boot-1".to_owned(),
        sequence: 1,
        sent_at: BASE + 100,
        flows: vec![v6_flow],
        ..TelemetryBatch::default()
    };
    assert_eq!(
        engine
            .append_batch(&batch_v4, &[v4_attr.clone()], BASE)
            .unwrap(),
        PersistDisposition::Accepted
    );
    assert_eq!(
        engine
            .append_batch(&batch_v6, &[v6_attr.clone()], BASE + 100)
            .unwrap(),
        PersistDisposition::Accepted
    );

    let (v4_key, v4_id) = {
        let session = engine
            .projection()
            .unwrap()
            .sessions
            .values()
            .find(|s| s.fact.key.started_at_ms == BASE)
            .unwrap();
        (
            session.fact.key,
            session.session_id(&engine.ingest).unwrap(),
        )
    };
    let got_v4 = engine.session_by_id(&v4_id).unwrap().unwrap();
    assert_eq!(got_v4.fact.key, v4_key);
    assert_eq!(got_v4.attribution, v4_attr);
    assert_eq!(got_v4.path_type, 2);
    assert_eq!(got_v4.nat, 1);
    assert_eq!(got_v4.source_segment, "lan");
    assert_eq!(got_v4.destination_segment, "wan");
    assert!(got_v4.contributions.as_ref().is_some_and(|c| !c.is_empty()));
    assert_eq!(got_v4.as_record().fact, &got_v4.fact);

    let (v6_key, v6_id) = {
        let session = engine
            .projection()
            .unwrap()
            .sessions
            .values()
            .find(|s| s.fact.key.started_at_ms == BASE + 100)
            .unwrap();
        (
            session.fact.key,
            session.session_id(&engine.ingest).unwrap(),
        )
    };
    let got_v6 = engine.session_by_id(&v6_id).unwrap().unwrap();
    assert_eq!(got_v6.fact.key, v6_key);
    assert_eq!(got_v6.attribution.application_id, "dns");
    assert_eq!(got_v6.source_segment, "guest");
    assert_eq!(got_v6.destination_segment, "dns");
    assert!(got_v6.contributions.as_ref().is_some_and(|c| !c.is_empty()));

    let non_canonical = v4_id.replace("[a, 0, 0, 2]", "[0a, 0, 0, 2]");
    assert_eq!(engine.session_by_id(&non_canonical).unwrap(), None);
    assert_eq!(
        engine
            .session_by_id("gateway:4:6:[a, 0, 0, 2]:12345:[c0, 0, 2, 1]:999:1:0")
            .unwrap(),
        None
    );
    assert_eq!(engine.session_by_id("not-a-session-id").unwrap(), None);
    assert_eq!(engine.session_by_id("").unwrap(), None);
}

#[test]
fn session_by_id_falls_back_to_cold_sidx_and_returns_none_when_missing() {
    let (dir, mut engine) = setup();
    let archived_flow = FlowDelta {
        ip_version: 4,
        protocol: 6,
        client_ip: vec![10, 0, 0, 5],
        client_port: 40_001,
        remote_ip: vec![192, 0, 2, 50],
        remote_port: 8443,
        scope: FlowScope::Internet as i32,
        direction: Direction::Upload as i32,
        lifecycle: FlowLifecycle::Ended as i32,
        first_seen_unix_ms: BASE,
        last_seen_unix_ms: BASE + 500,
        upload_bytes: 500,
        download_bytes: 1_500,
        packets: 12,
        path_type: 3,
        nat: 2,
        source_segment: "corp".to_owned(),
        destination_segment: "cloud".to_owned(),
        policy_flow_id: "pf-cold".to_owned(),
        ..FlowDelta::default()
    };
    let archived_attr = FlowAttribution {
        domain: Some("cold.example.net".to_owned()),
        organization_id: "org-cold".to_owned(),
        application_id: "app-cold".to_owned(),
        category_id: "cat-saas".to_owned(),
        traffic_role: "service".to_owned(),
        protocol_id: "https".to_owned(),
        organization_confidence: 0.91,
        application_confidence: 0.96,
        protocol_confidence: 0.93,
        confidence: 0.96,
        reason: "dns+sni".to_owned(),
        evidence_json: r#"[{"rule":"cold"}]"#.to_owned(),
    };
    let archived_batch = TelemetryBatch {
        gateway_id: "gateway".to_owned(),
        boot_id: "boot-cold".to_owned(),
        sequence: 1,
        sent_at: BASE,
        flows: vec![archived_flow],
        ..TelemetryBatch::default()
    };
    assert_eq!(
        engine
            .append_batch(&archived_batch, &[archived_attr], BASE)
            .unwrap(),
        PersistDisposition::Accepted
    );
    let expected_hot = {
        let sid = engine
            .projection()
            .unwrap()
            .sessions
            .values()
            .find(|s| s.fact.key.started_at_ms == BASE)
            .unwrap()
            .session_id(&engine.ingest)
            .unwrap();
        let record = engine.session_by_id(&sid).unwrap().unwrap();
        (sid, record)
    };

    let now = BASE + HOUR;
    append_flow(
        &mut engine,
        2,
        now,
        traffic_flow(now - 500, now - 100, FlowLifecycle::Ended),
    );
    engine.projection.as_mut().unwrap().max_sessions = 1;
    engine.maintain_retention(now, POLICY, 7).unwrap();

    assert_eq!(engine.projection().unwrap().sessions.len(), 1);
    assert!(
        !engine
            .projection()
            .unwrap()
            .sessions
            .contains_key(&expected_hot.1.fact.key)
    );

    let t0 = std::time::Instant::now();
    let cold_record = engine.session_by_id(&expected_hot.0).unwrap().unwrap();
    let cold_elapsed = t0.elapsed();
    eprintln!(
        "P2B-6b1 cold session_by_id debug latency: {:?}",
        cold_elapsed
    );

    assert_eq!(cold_record.fact, expected_hot.1.fact);
    assert_eq!(cold_record.attribution, expected_hot.1.attribution);
    assert_eq!(cold_record.path_type, expected_hot.1.path_type);
    assert_eq!(cold_record.nat, expected_hot.1.nat);
    assert_eq!(cold_record.source_segment, expected_hot.1.source_segment);
    assert_eq!(
        cold_record.destination_segment,
        expected_hot.1.destination_segment
    );
    assert_eq!(cold_record.contributions, None);

    assert_eq!(
        engine
            .session_by_id("gateway:4:6:[a, 0, 0, 99]:1111:[c0, 0, 2, 99]:443:1:864000000")
            .unwrap(),
        None
    );

    drop(engine);
    let reopened = TrafficEngine::open(dir.path()).unwrap();
    let cold_after_reopen = reopened.session_by_id(&expected_hot.0).unwrap().unwrap();
    assert_eq!(cold_after_reopen, cold_record);
}

#[test]
fn session_by_id_and_counts_when_cold_sessions_disabled() {
    const CHILD_DIR: &str = "NETQMON_P2B_6B1_DISABLED_DIR";
    if let Some(path) = std::env::var_os(CHILD_DIR) {
        let mut engine = TrafficEngine::open(Path::new(&path)).unwrap();
        assert!(engine.session_archive.is_none());
        append_flow(
            &mut engine,
            1,
            BASE,
            traffic_flow(BASE, BASE + 10, FlowLifecycle::Active),
        );
        let sid = engine
            .projection()
            .unwrap()
            .sessions
            .values()
            .next()
            .unwrap()
            .session_id(&engine.ingest)
            .unwrap();
        assert!(engine.session_by_id(&sid).unwrap().is_some());
        assert_eq!(
            engine
                .session_by_id("gateway:4:6:[a, 0, 0, 77]:2222:[c0, 0, 2, 1]:443:1:864000000")
                .unwrap(),
            None
        );
        let summary = engine.session_counts_summary().unwrap();
        assert_eq!(
            summary,
            SessionCountsSummary {
                hot_len: 1,
                hot_active: 1,
                cold_total_rows: 0,
                total_sessions: 1,
            }
        );
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let test = format!(
        "{}::session_by_id_and_counts_when_cold_sessions_disabled",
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
fn session_counts_summary_combines_hot_and_cold_manifest_without_scanning_parquet() {
    let (_dir, mut engine) = setup();
    assert_eq!(
        engine.session_counts_summary().unwrap(),
        SessionCountsSummary {
            hot_len: 0,
            hot_active: 0,
            cold_total_rows: 0,
            total_sessions: 0,
        }
    );

    let now = BASE + HOUR;
    let cooled_ended = FlowDelta {
        client_port: 10_001,
        ..traffic_flow(BASE, BASE + 10, FlowLifecycle::Ended)
    };
    let recent_ended = FlowDelta {
        client_port: 10_002,
        ..traffic_flow(now - 20_000, now - 10_000, FlowLifecycle::Ended)
    };
    let active_one = FlowDelta {
        client_port: 10_003,
        ..traffic_flow(now - 5_000, now - 1_000, FlowLifecycle::Active)
    };
    let active_two = FlowDelta {
        client_port: 10_004,
        ..traffic_flow(now - 4_000, now - 500, FlowLifecycle::Active)
    };
    let batch = TelemetryBatch {
        gateway_id: "gateway".to_owned(),
        boot_id: "boot".to_owned(),
        sequence: 1,
        sent_at: now,
        flows: vec![cooled_ended, recent_ended, active_one, active_two],
        ..TelemetryBatch::default()
    };
    assert_eq!(
        engine.append_batch(&batch, &[], now).unwrap(),
        PersistDisposition::Accepted
    );
    let cold_id = engine
        .projection()
        .unwrap()
        .sessions
        .values()
        .find(|s| s.fact.key.started_at_ms == BASE)
        .unwrap()
        .session_id(&engine.ingest)
        .unwrap();
    assert_eq!(
        engine.session_counts_summary().unwrap(),
        SessionCountsSummary {
            hot_len: 4,
            hot_active: 2,
            cold_total_rows: 0,
            total_sessions: 4,
        }
    );

    engine.projection.as_mut().unwrap().max_sessions = 3;
    engine.maintain_retention(now, POLICY, 7).unwrap();

    let summary = engine.session_counts_summary().unwrap();
    assert_eq!(
        summary,
        SessionCountsSummary {
            hot_len: 3,
            hot_active: 2,
            cold_total_rows: 1,
            total_sessions: 4,
        }
    );

    let archive = engine.session_archive.as_ref().unwrap();
    let entry = archive.pin_for_query().unwrap().unwrap().manifest.entries[0].clone();
    let part_path = archive.directory().join(&entry.filename);
    fs::write(&part_path, b"corrupt-parquet").unwrap();
    assert_eq!(engine.session_counts_summary().unwrap(), summary);

    assert!(engine.session_by_id(&cold_id).is_err());
}

#[test]
fn deferred_reclaim_and_detached_diagnostics_scan_match_direct_queries() {
    let dir = tempfile::tempdir().unwrap();
    let mut engine = TrafficEngine::open(dir.path()).unwrap();
    let base = BASE;
    let mut flows = Vec::new();
    let mut attrs = Vec::new();
    for idx in 0..4u64 {
        let mut f = traffic_flow(
            base + idx * 60_000,
            base + idx * 60_000 + 10,
            FlowLifecycle::Ended,
        );
        f.client_port = 15_000 + idx as u32;
        f.remote_port = 5000 + idx as u32;
        flows.push(f);
        attrs.push(FlowAttribution {
            application_id: if idx % 2 == 0 {
                "youtube".into()
            } else {
                "unknown".into()
            },
            evidence_json: if idx % 2 == 0 {
                r#"[{"type":"domain_application","value":"youtube.com"}]"#.into()
            } else {
                r#"[{"type":"unmatched_ndpi_application","value":"CustomProto"}]"#.into()
            },
            ..Default::default()
        });
    }
    let b = TelemetryBatch {
        gateway_id: "gateway".to_owned(),
        boot_id: "boot".to_owned(),
        sequence: 1,
        sent_at: base + 180_000,
        flows,
        ..TelemetryBatch::default()
    };
    engine.append_batch(&b, &attrs, base + 180_000).unwrap();

    let now = base + 3 * HOUR;
    engine.projection.as_mut().unwrap().max_sessions = 2;
    let deferred = engine
        .maintain_retention_with_deferred_reclaim(now, POLICY, 7)
        .unwrap();
    assert!(deferred.is_some());
    // Run reclaim independently (simulating caller having released the engine lock).
    deferred.unwrap().run().unwrap();

    // Verify published lock-free session health handle matches `session_storage_health()`.
    let published = engine
        .session_storage_health_handle()
        .read()
        .unwrap()
        .clone();
    let direct = engine.session_storage_health();
    assert_eq!(published.retained_unarchived, direct.retained_unarchived);
    assert_eq!(published.detail_dropped, direct.detail_dropped);
    assert_eq!(published.maintenance_failures, direct.maintenance_failures);
    assert_eq!(published.last_error, direct.last_error);
    assert_eq!(published.detail_loss.known, direct.detail_loss.known);
    assert_eq!(published.detail_loss.rows, direct.detail_loss.rows);

    // Verify detached DiagnosticsColdScan matches direct unique + recognition queries.
    let query_engine = QueryEngine::new(QueryLimits::default()).unwrap();
    let budget = query_engine.session_scan_budget();
    let unique_window = TimeWindow {
        from_ms: 0,
        to_ms: i64::MAX,
    };
    let recog_window = TimeWindow {
        from_ms: (now - DAY) as i64,
        to_ms: (now + 1) as i64,
    };
    let direct_unique = engine
        .unique_session_count_with_budget(unique_window, &budget)
        .unwrap();
    let direct_recog = engine
        .recognition_session_summary_with_budget(recog_window, &budget)
        .unwrap();
    let detached = engine
        .prepare_diagnostics_scan(unique_window, recog_window, &budget)
        .unwrap();
    let (detached_unique, detached_recog, _, _) = detached.execute(&budget).unwrap();
    assert_eq!(detached_unique, direct_unique);
    assert_eq!(detached_recog.groups, direct_recog.groups);
    assert_eq!(detached_recog.coverage_from, direct_recog.coverage_from);
    assert_eq!(
        detached_recog.recognition_truncated,
        direct_recog.recognition_truncated
    );
}
