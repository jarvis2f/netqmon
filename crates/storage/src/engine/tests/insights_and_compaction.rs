use super::*;

#[test]
fn recognition_session_summary_with_budget_marks_truncated_when_deadline_expires() {
    let (_dir, engine) = setup();
    let window = TimeWindow {
        from_ms: BASE as i64,
        to_ms: (BASE + DAY) as i64,
    };
    let budget_engine = crate::query::QueryEngine::new(crate::query::QueryLimits {
        timeout: std::time::Duration::from_nanos(1),
        ..crate::query::QueryLimits::default()
    })
    .unwrap();
    let budget = budget_engine.session_scan_budget();
    std::thread::sleep(std::time::Duration::from_millis(2));
    let summary = engine
        .recognition_session_summary_with_budget(window, &budget)
        .unwrap();
    assert!(summary.recognition_truncated);
    assert!(summary.deadline_hit);
    assert!(
        engine
            .recognition_session_summary(window)
            .unwrap()
            .groups
            .is_empty()
    );
}

#[test]
fn recognition_summary_marks_a_fully_evicted_window_as_coverage_truncation() {
    let (_dir, mut engine) = setup();
    append(&mut engine, 1, BASE, 10);
    let now = BASE + 2 * DAY;
    engine.maintain_retention(now, POLICY, 1).unwrap();
    let window = TimeWindow {
        from_ms: BASE as i64,
        to_ms: (BASE + HOUR) as i64,
    };
    let summary = engine.recognition_session_summary(window).unwrap();
    assert_eq!(summary.coverage_from, BASE + HOUR);
    assert!(summary.recognition_truncated);
    assert!(!summary.deadline_hit);
    assert!(summary.groups.is_empty());
}

#[test]
fn fully_evicted_window_skips_an_expired_budget() {
    let (_dir, mut engine) = setup();
    append(&mut engine, 1, BASE, 10);
    let now = BASE + 2 * DAY;
    engine.maintain_retention(now, POLICY, 1).unwrap();
    let budget_engine = crate::query::QueryEngine::new(crate::query::QueryLimits {
        timeout: std::time::Duration::from_nanos(1),
        ..crate::query::QueryLimits::default()
    })
    .unwrap();
    let budget = budget_engine.session_scan_budget();
    std::thread::sleep(std::time::Duration::from_millis(2));
    let window = TimeWindow {
        from_ms: BASE as i64,
        to_ms: (BASE + HOUR) as i64,
    };
    let summary = engine
        .recognition_session_summary_with_budget(window, &budget)
        .unwrap();
    assert_eq!(summary.coverage_from, BASE + HOUR);
    assert!(summary.recognition_truncated);
    assert!(!summary.deadline_hit);
    assert!(summary.groups.is_empty());
}

#[test]
fn recognition_summary_clips_to_retention_and_keeps_covered_groups() {
    let (_dir, mut engine) = setup();
    append(&mut engine, 1, BASE, 10);
    append(&mut engine, 2, BASE + DAY + HOUR, 20);
    let now = BASE + 2 * DAY;
    engine.maintain_retention(now, POLICY, 1).unwrap();
    let window = TimeWindow {
        from_ms: BASE as i64,
        to_ms: (BASE + 2 * DAY) as i64,
    };
    let summary = engine.recognition_session_summary(window).unwrap();
    assert_eq!(summary.coverage_from, BASE + DAY);
    assert!(summary.recognition_truncated);
    assert!(!summary.deadline_hit);
    assert!(!summary.groups.is_empty());
}

#[test]
fn insight_reassignment_moves_add_a_to_b_and_b_to_c_without_changing_totals() {
    let (_dir, mut backend) = setup();
    let mac = vec![2, 0, 0, 0, 0, 1];
    let mut input = batch(1, BASE, 100);
    input
        .device_observations
        .push(netqmon_protocol::v1::DeviceObservation {
            mac: mac.clone(),
            ip: vec![10, 0, 0, 2],
            hostname: "device".into(),
            last_seen_unix_ms: BASE,
            dhcp: None,
        });
    input.flows[0].client_mac = mac.clone();
    let app_a = attributed_app("app-a", 0.7, "tracker_service");
    backend.append_batch(&input, &[app_a], BASE).unwrap();
    assert_insight_total(&backend, [100, 50, 2, 1]);
    let session = backend
        .projection()
        .unwrap()
        .sessions
        .values()
        .next()
        .unwrap();
    assert_eq!(
        session
            .contributions
            .0
            .first_key_value()
            .unwrap()
            .0
            .traffic_role,
        1
    );
    assert_eq!(
        session
            .contributions
            .0
            .first_key_value()
            .unwrap()
            .0
            .transport,
        6
    );
    let expected_device = backend.device_id("gateway", &mac).unwrap();

    let app_b = attributed_app("app-b", 0.8, "ordinary");
    backend
        .reclassify_flow("gateway", &input.flows[0], &app_b, BASE + 1_000)
        .unwrap();
    assert_insight_total(&backend, [100, 50, 2, 1]);
    let app_c = attributed_app("app-c", 0.9, "ordinary");
    backend
        .reclassify_flow("gateway", &input.flows[0], &app_c, BASE + 2_000)
        .unwrap();
    assert_insight_total(&backend, [100, 50, 2, 1]);

    let projection = backend.projection().unwrap();
    let rows: Vec<_> = projection.insights.rows().collect();
    assert_eq!(rows.len(), 1);
    let (_, key, counts) = rows[0];
    assert_eq!(
        backend.resolve(Application, u64::from(key.application)),
        Some("app-c")
    );
    assert_eq!(key.device, expected_device);
    assert_eq!(key.traffic_role, 2);
    assert_eq!(key.transport, 6);
    assert_eq!(
        [counts.upload, counts.download, counts.packets, counts.flows],
        [100, 50, 2, 1]
    );
}

#[test]
fn session_merge_capacity_blocks_reassign_and_later_corrections_stay_consistent() {
    let (_dir, mut backend) = setup();
    let input = batch(1, BASE, 100);
    backend
        .append_batch(&input, &[attributed_app("app-a", 0.7, "ordinary")], BASE)
        .unwrap();
    let projection = backend.projection.as_mut().unwrap();
    projection.insights = InsightMinutes::new(1_440, 2).unwrap();
    let session = projection.sessions.values().next().unwrap();
    let (key, value) = session.contributions.0.first_key_value().unwrap();
    let fact = key.fact(value.total, Tier::Minute, key.minute_start_ms);
    let key_a = insight_key(&session.fact.key, &fact, key.insight_meta()).unwrap();
    projection
        .insights
        .record(
            key_a,
            InsightDelta {
                upload: 1,
                ..InsightDelta::default()
            },
            BASE as i64,
        )
        .unwrap();
    projection
        .insights
        .record(
            key_a,
            InsightDelta {
                upload: 100,
                download: 50,
                packets: 2,
                flows: 1,
            },
            BASE as i64,
        )
        .unwrap();
    let mut blocker = key_a;
    blocker.remote_port += 1;
    projection
        .insights
        .record(
            blocker,
            InsightDelta {
                upload: 1,
                ..InsightDelta::default()
            },
            BASE as i64,
        )
        .unwrap();

    backend
        .reclassify_flow(
            "gateway",
            &input.flows[0],
            &attributed_app("app-b", 0.8, "ordinary"),
            BASE + 1,
        )
        .unwrap();
    let session = backend
        .projection()
        .unwrap()
        .sessions
        .values()
        .next()
        .unwrap();
    assert!(
        session
            .contributions
            .0
            .values()
            .next()
            .unwrap()
            .tracked()
            .is_none()
    );
    backend
        .reclassify_flow(
            "gateway",
            &input.flows[0],
            &attributed_app("app-c", 0.9, "ordinary"),
            BASE + 2,
        )
        .unwrap();
    let projection = backend.projection().unwrap();
    assert!(
        !projection
            .insights
            .rows()
            .any(|(_, key, _)| key.application != key_a.application
                && key.application != blocker.application)
    );
    assert_eq!(projection.insights.total_counts().upload, 102);
    assert!(
        projection
            .sessions
            .values()
            .next()
            .unwrap()
            .contributions
            .0
            .values()
            .next()
            .unwrap()
            .tracked()
            .is_none()
    );
}

#[test]
fn session_merge_propagates_device_change_from_unidentified() {
    let (_dir, mut backend) = setup();
    let attribution = attributed_app("known-app", 0.9, "ordinary");
    let first = batch(1, BASE, 100);
    backend
        .append_batch(&first, &[attribution.clone()], BASE)
        .unwrap();
    let before = backend.projection().unwrap();
    assert_eq!(
        before.sessions.values().next().unwrap().fact.device_id,
        DeviceId::UNIDENTIFIED
    );

    let mac = vec![2, 0, 0, 0, 0, 9];
    let mut second = batch(2, BASE + 1, 0);
    second.flows[0].upload_bytes = 10;
    second.flows[0].download_bytes = 5;
    second.flows[0].packets = 1;
    second.flows[0].first_seen_unix_ms = BASE;
    second.flows[0].last_seen_unix_ms = BASE + 1;
    second.flows[0].client_mac = mac.clone();
    second
        .device_observations
        .push(netqmon_protocol::v1::DeviceObservation {
            mac: mac.clone(),
            ip: vec![10, 0, 0, 2],
            hostname: "identified".into(),
            last_seen_unix_ms: BASE + 1,
            dhcp: None,
        });
    backend
        .append_batch(&second, &[attribution], BASE + 1)
        .unwrap();
    let expected = backend.device_id("gateway", &mac).unwrap();
    let projection = backend.projection().unwrap();
    assert_eq!(
        projection
            .sessions
            .values()
            .next()
            .unwrap()
            .contributions
            .0
            .keys()
            .next()
            .unwrap()
            .device_id,
        expected
    );
    let rows: Vec<_> = projection
        .insights
        .rows()
        .filter(|(_, _, counts)| counts.upload != 0 || counts.flows != 0)
        .collect();
    assert!(rows.iter().all(|(_, key, _)| key.device == expected));
    assert_eq!(
        rows.iter().map(|(_, _, counts)| counts.upload).sum::<i64>(),
        110
    );
    assert_eq!(
        rows.iter().map(|(_, _, counts)| counts.flows).sum::<i64>(),
        2
    );
}

#[test]
fn insight_reassignment_survives_checkpoint_and_journal_tail_replay() {
    let (dir, mut backend) = setup();
    backend.set_test_hot_session_evict_enabled(false);
    let input = batch(1, BASE, 100);
    backend
        .append_batch(&input, &[attributed_app("app-a", 0.7, "ordinary")], BASE)
        .unwrap();
    backend.maintain_traffic(BASE + HOUR, POLICY).unwrap();
    let input_evidence = attributed_app("app-b", 0.8, "ordinary");
    backend
        .reclassify_flow(
            "gateway",
            &input.flows[0],
            &input_evidence,
            BASE + HOUR + 1_000,
        )
        .unwrap();
    let expected = backend.projection().unwrap().insights.total_counts();
    let expected_rows: Vec<_> = backend
        .projection()
        .unwrap()
        .insights
        .rows()
        .map(|(minute, key, value)| (minute, *key, *value))
        .collect();
    assert_insight_total(&backend, [100, 50, 2, 1]);
    drop(backend);

    let reopened = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(
        reopened.projection().unwrap().insights.total_counts(),
        expected
    );
    assert_eq!(
        reopened
            .projection()
            .unwrap()
            .insights
            .rows()
            .map(|(minute, key, value)| (minute, *key, *value))
            .collect::<Vec<_>>(),
        expected_rows
    );
    let session = reopened
        .projection()
        .unwrap()
        .sessions
        .values()
        .next()
        .unwrap();
    let (traffic_role, transport) =
        if let Some((key, _)) = session.contributions.0.first_key_value() {
            (key.traffic_role, key.transport)
        } else {
            let sid = session.session_id(&reopened.ingest).unwrap();
            let cold = reopened
                .contrib_archive
                .pull_session_contributions(&sid, None)
                .unwrap();
            assert_eq!(cold.len(), 1);
            (cold[0].traffic_role, cold[0].transport)
        };
    assert_eq!(traffic_role, 2);
    assert_eq!(transport, 6);
}

#[test]
fn insight_reassignment_past_24_hours_is_counted_and_non_fatal() {
    let (_dir, mut backend) = setup();
    let input = batch(1, BASE, 100);
    backend
        .append_batch(&input, &[attributed_app("app-a", 0.7, "ordinary")], BASE)
        .unwrap();
    let before = backend.projection().unwrap().insights.total_counts();
    let next = attributed_app("app-b", 0.8, "ordinary");
    backend
        .reclassify_flow("gateway", &input.flows[0], &next, BASE + 24 * HOUR + 2)
        .unwrap();
    let insights = &backend.projection().unwrap().insights;
    assert_eq!(insights.total_counts(), before);
    assert_eq!(insights.skipped_corrections(), 1);
    assert!(
        backend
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
            .tracked()
            .is_none()
    );
    let later = attributed_app("app-c", 0.9, "ordinary");
    backend
        .reclassify_flow("gateway", &input.flows[0], &later, BASE + 24 * HOUR + 3)
        .unwrap();
    assert_eq!(
        backend.projection().unwrap().insights.skipped_corrections(),
        1
    );
}

#[test]
fn projection_checkpoint_rejects_stale_version_and_generation_mismatch() {
    let (dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 10);
    let projection = backend.projection().unwrap();
    let state = projection
        .traffic
        .archive_state(projection.traffic.layout, None);
    projection.save(&backend.ingest, 41, state).unwrap();
    let file = dir.path().join("projection-41.json.zst");
    let decoded = zstd::stream::decode_all(fs::File::open(&file).unwrap()).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&decoded).unwrap();
    for (index, replacement, expected_error) in [
        (
            0,
            PROJECTION_VERSION - 1,
            "unsupported projection checkpoint version",
        ),
        (1, 42, "does not match"),
    ] {
        let mut values = value.as_array().unwrap().clone();
        values[index] = serde_json::json!(replacement);
        let mut encoder = zstd::Encoder::new(fs::File::create(&file).unwrap(), 1).unwrap();
        serde_json::to_writer(&mut encoder, &values).unwrap();
        encoder.finish().unwrap();
        let error = Projection::restore(
            &backend.ingest,
            41,
            state,
            projection.traffic.contribution_limit,
        )
        .err()
        .unwrap();
        assert!(error.to_string().contains(expected_error), "{error}");
    }
}

#[test]
fn old_v5_checkpoint_restores_classification_for_hot_and_cold_applications() {
    let old_v5 = concat!(
        "28b52ffd0048941f00c6ffaa23406d9b0374c18350b6afacc7418f5e6c761969",
        "3da79606958977213242df641c453910a3009e009e0070757cde59dc9ec2f58e",
        "59370b99f31450147d437e4f128a444a280cb6f959f81c50041489be21bf2b12",
        "29911229b9fe31d56e596b9e0b7de3869be17b5e59b8de318b7021eab167a277",
        "988aac87edd538a48facc3217d378b7168c9084a66c9686190147db38735e598",
        "f58381c176dc3c13bda3f160e8e86754a0a4c8721489c1023ed8a1480a089e49",
        "498b02fdc390a1b61f8e3daad97148df0f8eac7628931c5802fa6ddc3a8ce1b8",
        "d9c650358cc158b0dfec088834abb1ed770fec1cdce38ead879d43fa5ecf28d1",
        "3b669141163e15fad8ebd0acf74c03ee819d674a893e6e471894b3b8bd8763eb",
        "612789606e3520436e6cafe629a0779872cc7a35acbdb79e49ef30b50d83acf3",
        "bcb38e43b87e5b136996c1da3371dc3e13b71b55c7d59eef7570db255cbf8f9b",
        "f86cede1f40fdc182ad2b0c66f41b028d0c747f552ce76c92c0804324a29a585",
        "3e3e49e975681e0c8a2553a664a2a49c7d8fa1f36498e8ad1d5cdf8e068b8e3d",
        "a3760b5988f5b45bc82ac79e67a26ff7e0463d706340fab69afb50460b7d437e",
        "d12dd8cff4d8429f09ae8ed0b2e8a363d6cbb18eeb3c7f7dbb7d1a1bd536f0c1",
        "f199f4bddc33e9f7455a397abd677466b9de716c50dbb87518649fdff6800091",
        "6635b601343bae771cd7c2e70041c1330d101424524c1445cce2346eaede5bcf",
        "28521d57e366f814903ef6eaa81a909f511445903e3202b9e8df5bad3d9ceab8",
        "0c90aede47755ce71945903e2e83edf690be0159bdb70e65941cd2aba48f9039",
        "c427b3e8e3c390a19c756cf5421569d6acb79a67d2c70786491f9ded8641f6b9",
        "30488a1eee5331b20e0a623dcfa428898258cf935910082c1425599261982881",
        "8cf14cf4f1811b23a394891e5a964c4951926579301c0a7aa84199520a219119",
        "11110913244d3a40828686283d12602008a08996c34812550c314312c8481ee5",
        "91a40ec8cd44e6d592da1fde0eb9c9c6086d754ba06c218c92d13540ec8216a4",
        "93aecdeec9602d0d17a394d6d3b3bb5e46984924f2b2b09adbce1bcb3c90b1e4",
        "45e25259488d16301bffab03720bccce3d777619a1e7148bd1156e47a1d863b5",
        "b9873bc362c3636a3b0f5cd9092873039ae16de34cbdc8b611ea2a6e810fd4ab",
        "395137cf68da57e204eedb0191ccc9ba9b3f8697e3c56f4ffa8daf54bc13b776",
        "3825f98fcc77b330711f57a31b027aca252c782dd9efcd1aa82a3cd5aa1566a1",
        "0894afe2d53d24a0bfdbe9f1a6c5ca891287d79a18e9c088b882c860dfa1d5ba",
        "c5e3cf3e5a776e4b7331d1cd076841fee04766c7baa18104181f97f346f0bed7",
        "dbdce8514317ff4ea4b34e8272aff0e3f430c41bbfd82afe539706010000",
    );
    let checkpoint_bytes: Vec<_> = old_v5
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect();
    let (dir, mut engine) = setup();
    engine.set_test_hot_session_evict_enabled(true);
    for (sequence, at, app, confidence, reason) in [
        (1, BASE, "legacy-cold", 0.75, "cold legacy rule"),
        (2, BASE + HOUR, "legacy-hot", 0.875, "hot legacy rule"),
    ] {
        let attr = FlowAttribution {
            application_id: app.into(),
            application_confidence: confidence,
            confidence,
            reason: reason.into(),
            ..FlowAttribution::default()
        };
        engine
            .append_batch(&batch(sequence, at, 100), &[attr], at)
            .unwrap();
    }
    engine
        .maintain_retention(BASE + HOUR + 1000, POLICY, 7)
        .unwrap();
    assert_eq!(engine.sessions().unwrap().count(), 1);
    assert_eq!(engine.session_counts_summary().unwrap().cold_total_rows, 1);
    drop(engine);
    fs::write(dir.path().join("projection-1.json.zst"), checkpoint_bytes).unwrap();

    let reopened = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(
        reopened
            .session_records()
            .unwrap()
            .map(|row| row.attribution.application_id.as_str())
            .collect::<Vec<_>>(),
        ["legacy-hot"]
    );
    for (app, last_seen_at_ms, confidence, reason) in [
        ("legacy-cold", BASE + 1, 0.75, "cold legacy rule"),
        ("legacy-hot", BASE + HOUR + 1, 0.875, "hot legacy rule"),
    ] {
        assert_eq!(
            reopened.application_classification(app, None).unwrap(),
            Some(AppClassificationSummary {
                last_seen_at_ms,
                confidence,
                reason: reason.into(),
            }),
        );
    }
    assert_eq!(
        reopened
            .recognition_session_summary(ALL)
            .unwrap()
            .groups
            .iter()
            .map(|group| group.count)
            .sum::<u64>(),
        2
    );
}

#[test]
fn classification_reselects_authoritative_cold_winner_after_recall() {
    for keep_older_hot in [false, true] {
        let (dir, mut engine) = setup();
        engine.set_test_hot_session_evict_enabled(true);
        let app_a = |confidence, reason: &str| FlowAttribution {
            application_id: "app-a".into(),
            category_id: "streaming".into(),
            application_confidence: confidence,
            confidence,
            reason: reason.into(),
            ..FlowAttribution::default()
        };
        let older = batch(1, BASE, 100);
        let latest = batch(2, BASE + HOUR, 200);
        engine
            .append_batch(&older, &[app_a(0.8, "remaining cold")], BASE)
            .unwrap();
        engine
            .append_batch(&latest, &[app_a(0.9, "original winner")], BASE + HOUR)
            .unwrap();
        let now = BASE + 2 * HOUR;
        engine.maintain_retention(now, POLICY, 7).unwrap();
        if keep_older_hot {
            let hot = batch(3, BASE - HOUR, 25);
            engine
                .append_batch(&hot, &[app_a(0.7, "older hot")], now)
                .unwrap();
        }
        assert_eq!(
            engine.sessions().unwrap().count(),
            usize::from(keep_older_hot)
        );
        assert_eq!(engine.session_counts_summary().unwrap().cold_total_rows, 2);
        let classify = |engine: &TrafficEngine, app| {
            engine
                .application_classification(app, Some("streaming"))
                .unwrap()
        };
        assert_eq!(
            classify(&engine, "app-a").unwrap().reason,
            "original winner"
        );

        let app_b = FlowAttribution {
            application_id: "app-b".into(),
            ..app_a(0.99, "late evidence")
        };
        engine
            .reclassify_flow("gateway", &latest.flows[0], &app_b, now)
            .unwrap();
        let check =
            |engine: &TrafficEngine| {
                assert_eq!(
                    classify(engine, "app-a"),
                    Some(AppClassificationSummary {
                        last_seen_at_ms: BASE + 1,
                        confidence: 0.8,
                        reason: "remaining cold".into(),
                    })
                );
                assert_eq!(classify(engine, "app-b").unwrap().reason, "late evidence");
                let app_id = engine.dictionary_id(Application, "app-a").unwrap();
                assert!(
                    engine.query_window(ALL).unwrap().iter().any(|fact| {
                        fact.application_id.0 == app_id && fact.upload_bytes >= 100
                    })
                );
            };
        check(&engine);
        drop(engine);
        check(&TrafficEngine::open(dir.path()).unwrap());
    }
}

#[test]
fn v5_classification_backfill_excludes_shadowed_cold_rows() {
    let (dir, mut engine) = setup();
    engine.set_test_hot_session_evict_enabled(true);
    let input = batch(1, BASE, 100);
    let a = FlowAttribution {
        reason: "archived reason".into(),
        ..attributed_app("app-a", 0.8, "streaming")
    };
    let now = BASE + HOUR;
    engine.append_batch(&input, &[a], BASE).unwrap();
    let session_id = session_row_at(&engine, BASE).session_id;
    let archived_reason = |engine: &TrafficEngine| {
        engine
            .session_archive
            .as_ref()
            .unwrap()
            .lookup_session(&session_id)
            .unwrap()
            .unwrap()
            .reason
    };
    engine.maintain_retention(now, POLICY, 7).unwrap();
    assert_eq!(engine.sessions().unwrap().count(), 0);

    let b = FlowAttribution {
        reason: "hot reason".into(),
        ..attributed_app("app-b", 0.99, "streaming")
    };
    engine
        .reclassify_flow("gateway", &input.flows[0], &b, now)
        .unwrap();
    assert_eq!(
        engine.application_classification("app-a", None).unwrap(),
        None
    );
    assert_eq!(archived_reason(&engine), "archived reason");

    let projection = engine.projection.as_mut().unwrap();
    projection.summaries.app_classification = LatestAppClassification::default();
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

    let reopened = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(
        reopened.application_classification("app-a", None).unwrap(),
        None
    );
    assert_eq!(
        reopened
            .application_classification("app-b", None)
            .unwrap()
            .unwrap()
            .reason,
        "hot reason"
    );
    assert_eq!(archived_reason(&reopened), "archived reason");
}

#[test]
fn projection_checkpoint_rejects_duplicate_session_key() {
    let (dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 10);
    let projection = backend.projection().unwrap();
    let state = projection
        .traffic
        .archive_state(projection.traffic.layout, None);
    projection.save(&backend.ingest, 41, state).unwrap();
    let file = dir.path().join("projection-41.json.zst");
    let decoded = zstd::stream::decode_all(fs::File::open(&file).unwrap()).unwrap();
    let mut values: Vec<serde_json::Value> = serde_json::from_slice(&decoded).unwrap();
    let sessions = values[5].as_array_mut().unwrap();
    sessions.push(sessions[0].clone());
    let mut encoder = zstd::Encoder::new(fs::File::create(&file).unwrap(), 1).unwrap();
    serde_json::to_writer(&mut encoder, &values).unwrap();
    encoder.finish().unwrap();
    let error = Projection::restore(
        &backend.ingest,
        41,
        state,
        projection.traffic.contribution_limit,
    )
    .err()
    .unwrap();
    assert!(error.to_string().contains("duplicate session"));
}

#[test]
fn projection_checkpoint_rejects_truncated_compressed_data() {
    let (dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 10);
    let projection = backend.projection().unwrap();
    let state = projection
        .traffic
        .archive_state(projection.traffic.layout, None);
    projection.save(&backend.ingest, 41, state).unwrap();
    let file = dir.path().join("projection-41.json.zst");
    fs::write(file, [0u8, 1, 2, 3]).unwrap();
    assert!(
        Projection::restore(
            &backend.ingest,
            41,
            state,
            projection.traffic.contribution_limit
        )
        .is_err()
    );
}

#[test]
fn projection_restore_rejects_json_and_zstd_tail_damage_and_bad_arity() {
    let (dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 10);
    let projection = backend.projection().unwrap();
    let state = projection
        .traffic
        .archive_state(projection.traffic.layout, None);
    projection.save(&backend.ingest, 41, state).unwrap();
    let file = dir.path().join("projection-41.json.zst");
    let original = zstd::stream::decode_all(fs::File::open(&file).unwrap()).unwrap();
    let restore_fails = |bytes: &[u8]| {
        fs::write(&file, bytes).unwrap();
        Projection::restore(
            &backend.ingest,
            41,
            state,
            projection.traffic.contribution_limit,
        )
        .is_err()
    };

    let mut tail_garbage = original.clone();
    tail_garbage.extend_from_slice(b" garbage");
    let mut encoded = Vec::new();
    zstd::stream::copy_encode(tail_garbage.as_slice(), &mut encoded, 1).unwrap();
    assert!(restore_fails(&encoded));

    let complete = fs::read(&file).unwrap();
    assert!(restore_fails(&complete[..complete.len() - 1]));

    for mutation in 0..2 {
        let mut values: Vec<serde_json::Value> = serde_json::from_slice(&original).unwrap();
        if mutation == 0 {
            values.push(serde_json::json!(null));
        } else {
            values.pop();
        }
        let mut json = Vec::new();
        serde_json::to_writer(&mut json, &values).unwrap();
        let mut compressed = Vec::new();
        zstd::stream::copy_encode(json.as_slice(), &mut compressed, 1).unwrap();
        assert!(restore_fails(&compressed));
    }
}

#[test]
fn tier_assignment_is_mutually_exclusive() {
    let (_dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 10);
    append(&mut backend, 2, BASE + HOUR, 12);
    append(&mut backend, 3, BASE + DAY, 20);
    append(&mut backend, 4, BASE + 2 * DAY, 30);
    let before = totals(&backend.query_window(ALL).unwrap());
    backend.maintain_traffic(NOW, POLICY).unwrap();
    let slices = backend.query_routed(window(BASE, NOW), Tier::Day).unwrap();
    let observed = slices
        .iter()
        .map(|slice| (slice.tier, slice.window, totals(&slice.facts)[0]))
        .collect::<Vec<_>>();
    assert_eq!(
        observed,
        vec![
            (Tier::Day, window(BASE, BASE + DAY), 22),
            (Tier::Hour, window(BASE + DAY, BASE + 2 * DAY), 20),
            (Tier::Minute, window(BASE + 2 * DAY, NOW), 30),
        ]
    );
    assert_eq!(
        slices[0].facts.len(),
        1,
        "two minute contributions form one daily fact"
    );
    assert_eq!(totals(&backend.query_window(ALL).unwrap()), before);
}

#[test]
fn compaction_preserves_totals_and_advances_generation() {
    let (dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 10);
    append(&mut backend, 2, BASE + HOUR, 20);
    backend
        .maintain_traffic(BASE + DAY + 2 * HOUR, POLICY)
        .unwrap();
    let snapshot = backend.archive.snapshot().unwrap().unwrap();
    let generation = snapshot.generation();
    assert_eq!(snapshot.entries_for_query().unwrap().len(), 2);
    let original = snapshot.entries_for_query().unwrap().to_vec();
    drop(snapshot);
    let before = backend.query_window(ALL).unwrap();

    assert!(backend.compact_archive().unwrap());
    let snapshot = backend.archive.snapshot().unwrap().unwrap();
    assert_eq!(snapshot.generation(), generation + 1);
    assert_eq!(snapshot.entries_for_query().unwrap().len(), 1);
    assert_eq!(backend.query_window(ALL).unwrap(), before);
    assert!(original.iter().all(|part| {
        !dir.path()
            .join("traffic-archive")
            .join(&part.filename)
            .exists()
    }));
    assert!(!backend.compact_archive().unwrap());
    let usage = backend.disk_usage().unwrap();
    assert!(usage.traffic_archive_bytes > 0);
    assert_eq!(
        usage.parquet_bytes(),
        usage.traffic_archive_bytes + usage.session_archive_bytes + usage.contrib_archive_bytes
    );
    assert_eq!(
        usage.total_bytes(),
        usage.parquet_bytes() + usage.journal_bytes
    );
}

#[test]
fn compaction_makes_incremental_progress_under_tight_temp_budget() {
    let (_dir, mut backend) = setup();
    for i in 0..6_u64 {
        append(&mut backend, i + 1, BASE + i * HOUR, 10 * (i + 1));
    }
    backend
        .maintain_traffic(BASE + DAY + 7 * HOUR, POLICY)
        .unwrap();
    let before = backend.query_window(ALL).unwrap();
    let snapshot = backend.archive.snapshot().unwrap().unwrap();
    let initial_entries = snapshot.entries_for_query().unwrap().to_vec();
    assert_eq!(initial_entries.len(), 6);
    drop(snapshot);

    // Budget fits 2 parts + 16 KiB overhead, but not all 6 parts at once.
    let pair_budget = 16 * 1024 + initial_entries[0].size_bytes + initial_entries[1].size_bytes + 1;
    let all_budget = 16 * 1024
        + initial_entries
            .iter()
            .map(|part| part.size_bytes)
            .sum::<u64>();
    assert!(
        pair_budget < all_budget,
        "test budget ({pair_budget}) must be tighter than full chunk ({all_budget})"
    );
    backend.set_test_budgets(DEFAULT_HOT_CONTRIB_BUDGET, u64::MAX / 2, pair_budget);

    assert!(backend.compact_archive().unwrap());
    let after_first = backend
        .archive
        .snapshot()
        .unwrap()
        .unwrap()
        .entries_for_query()
        .unwrap()
        .len();
    assert!(
        after_first < 6 && after_first > 1,
        "tight temp budget should compact a subset of parts instead of deadlocking (got {after_first})"
    );
    assert_eq!(backend.query_window(ALL).unwrap(), before);
}

#[test]
fn compaction_rejects_with_storage_full_when_even_two_parts_exceed_temp_budget() {
    let (_dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 10);
    append(&mut backend, 2, BASE + HOUR, 20);
    backend
        .maintain_traffic(BASE + DAY + 2 * HOUR, POLICY)
        .unwrap();
    let before = backend.query_window(ALL).unwrap();

    // Below the 16 KiB per-part overhead, so even 2 parts cannot fit.
    backend.set_test_budgets(DEFAULT_HOT_CONTRIB_BUDGET, u64::MAX / 2, 1024);
    let error = backend.compact_archive().unwrap_err();
    assert_eq!(error.kind(), ErrorKind::StorageFull);
    assert!(
        error.to_string().contains("merge temporary space"),
        "unexpected error: {error}"
    );
    assert_eq!(backend.query_window(ALL).unwrap(), before);
}

#[test]
fn retention_deletes_only_expired_tiers() {
    let (dir, mut backend) = setup();
    for (index, (time, bytes)) in [
        (BASE - DAY, 2),
        (BASE, 4),
        (BASE + DAY, 6),
        (BASE + 2 * DAY, 8),
    ]
    .into_iter()
    .enumerate()
    {
        append(&mut backend, index as u64 + 1, time, bytes);
    }
    backend
        .maintain_traffic(
            NOW,
            TrafficRetention {
                day_days: 4,
                ..POLICY
            },
        )
        .unwrap();
    let snapshot = backend.archive.snapshot().unwrap().unwrap();
    let original = snapshot.entries_for_query().unwrap().to_vec();
    assert_eq!(original.len(), 4);
    drop(snapshot);

    backend.maintain_traffic(NOW, POLICY).unwrap();
    let snapshot = backend.archive.snapshot().unwrap().unwrap();
    assert_eq!(snapshot.entries_for_query().unwrap(), &original[1..]);
    assert!(
        !dir.path()
            .join("traffic-archive")
            .join(&original[0].filename)
            .exists()
    );
    assert_eq!(totals(&backend.query_window(ALL).unwrap()), [18, 9, 6, 3]);
    drop(snapshot);
    drop(backend);

    let mut backend = TrafficEngine::open(dir.path()).unwrap();
    backend
        .maintain_traffic(
            NOW - DAY,
            TrafficRetention {
                day_days: 0,
                ..POLICY
            },
        )
        .unwrap();
    assert!(
        backend
            .query_window(window(BASE - DAY, BASE))
            .unwrap()
            .is_empty()
    );
    assert_eq!(totals(&backend.query_window(ALL).unwrap()), [18, 9, 6, 3]);
}

#[test]
fn dedup_state_survives_traffic_retention() {
    let (dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 10);
    backend.maintain_traffic(NOW + DAY, POLICY).unwrap();
    assert!(backend.query_window(ALL).unwrap().is_empty());
    drop(backend);

    let mut backend = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(
        backend
            .append_batch(&batch(1, BASE, 10), &[], NOW + DAY)
            .unwrap(),
        PersistDisposition::Duplicate,
    );
    assert!(backend.query_window(ALL).unwrap().is_empty());
    assert_eq!(
        backend
            .append_batch(&batch(2, BASE, 10), &[], NOW + DAY)
            .unwrap(),
        PersistDisposition::Accepted,
    );
    assert!(backend.query_window(ALL).unwrap().is_empty());
}

#[test]
fn query_routes_to_hour_tier_after_minute_retention() {
    let (_dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 40_000);
    backend.maintain_traffic(BASE + DAY + HOUR, POLICY).unwrap();
    let historical = window(BASE, BASE + HOUR);
    let routed = backend.query_routed(historical, Tier::Hour).unwrap();
    assert_eq!(routed.len(), 1);
    assert_eq!(routed[0].tier, Tier::Hour);
    assert_eq!(totals(&routed[0].facts), [40_000, 20_000, 2, 1]);
    assert_eq!(
        backend
            .query_routed(historical, Tier::Minute)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        backend
            .query_window(window(BASE + 1, BASE + HOUR))
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
    backend.maintain_traffic(NOW, POLICY).unwrap();
    let daily = backend
        .query_routed(window(BASE, BASE + DAY), Tier::Day)
        .unwrap();
    assert_eq!(daily[0].tier, Tier::Day);
    assert_eq!(daily[0].facts[0].upload_bytes, 40_000);
}

#[test]
fn pinned_generation_blocks_compaction_and_reclaim() {
    let (dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 10);
    append(&mut backend, 2, BASE + HOUR, 20);
    backend
        .maintain_traffic(BASE + DAY + 2 * HOUR, POLICY)
        .unwrap();
    let pin = backend.archive.snapshot().unwrap().unwrap();
    let generation = pin.generation();
    let first_part = dir
        .path()
        .join("traffic-archive")
        .join(&pin.entries_for_query().unwrap()[0].filename);
    assert_eq!(
        backend.compact_archive().unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    assert_eq!(
        backend.archive.snapshot().unwrap().unwrap().generation(),
        generation
    );

    backend.maintain_traffic(NOW + DAY, POLICY).unwrap();
    assert!(backend.query_window(ALL).unwrap().is_empty());
    assert!(first_part.exists());
    let old = backend
        .archive
        .query(&pin, Tier::Hour, window(BASE, BASE + 2 * HOUR))
        .unwrap();
    assert_eq!(totals(&old), [30, 15, 4, 2]);
    drop(pin);
    backend.maintain_traffic(NOW + DAY, POLICY).unwrap();
    assert!(!first_part.exists());
}

#[test]
fn archive_recovers_journaled_evidence_after_failed_manifest_publish() {
    let (dir, mut backend) = setup();
    backend.set_test_hot_session_evict_enabled(false);
    let batch = batch(1, BASE, 40_000);
    backend.append_batch(&batch, &[], BASE).unwrap();
    backend.maintain_traffic(BASE + DAY + HOUR, POLICY).unwrap();
    let before = backend.query_window(ALL).unwrap();
    let snapshot = backend.archive.snapshot().unwrap().unwrap();
    let generation = snapshot.generation();
    drop(snapshot);

    let blocker = dir
        .path()
        .join("traffic-archive")
        .join(format!("manifest-{}.json.tmp", generation + 1));
    fs::create_dir(&blocker).unwrap();
    let attribution = FlowAttribution {
        application_id: "youtube".to_owned(),
        application_confidence: 0.99,
        confidence: 0.99,
        ..FlowAttribution::default()
    };
    backend
        .reclassify_flow(&batch.gateway_id, &batch.flows[0], &attribution, NOW)
        .unwrap();
    assert!(
        backend
            .maintain_traffic(BASE + DAY + 2 * HOUR, POLICY)
            .is_err()
    );
    assert!(backend.test_has_projection());
    assert!(backend.query_window(ALL).is_ok());
    assert_eq!(
        backend.archive.snapshot().unwrap().unwrap().generation(),
        generation
    );
    fs::remove_dir(&blocker).unwrap();
    drop(backend);

    let backend = TrafficEngine::open(dir.path()).unwrap();
    let after = backend.query_window(ALL).unwrap();
    assert_eq!(
        backend.archive.snapshot().unwrap().unwrap().generation(),
        generation
    );
    assert_eq!(totals(&after), totals(&before));
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].bucket_ms, Tier::Hour.bucket_ms());
    assert_eq!(
        backend.resolve(Application, after[0].application_id.0),
        Some("youtube")
    );
}

#[test]
fn session_indexes_survive_archive_retention_and_reclassify() {
    let (_dir, mut backend) = setup();
    let mac_one = vec![2, 0, 0, 0, 0, 1];
    let mac_two = vec![2, 0, 0, 0, 0, 2];
    let first = TelemetryBatch {
        gateway_id: "gateway".into(),
        boot_id: "boot".into(),
        sequence: 1,
        sent_at: BASE,
        device_observations: vec![
            netqmon_protocol::v1::DeviceObservation {
                mac: mac_one.clone(),
                ip: vec![10, 0, 0, 2],
                hostname: "d1".into(),
                last_seen_unix_ms: BASE,
                dhcp: None,
            },
            netqmon_protocol::v1::DeviceObservation {
                mac: mac_two.clone(),
                ip: vec![10, 0, 0, 3],
                hostname: "d2".into(),
                last_seen_unix_ms: BASE,
                dhcp: None,
            },
        ],
        flows: vec![
            FlowDelta {
                ip_version: 4,
                protocol: 6,
                client_ip: vec![10, 0, 0, 2],
                client_port: 10_001,
                remote_ip: vec![192, 0, 2, 1],
                remote_port: 443,
                scope: FlowScope::Internet as i32,
                direction: Direction::Upload as i32,
                lifecycle: FlowLifecycle::Active as i32,
                first_seen_unix_ms: BASE,
                last_seen_unix_ms: BASE + 100,
                client_mac: mac_one.clone(),
                upload_bytes: 50,
                packets: 1,
                ..FlowDelta::default()
            },
            FlowDelta {
                ip_version: 4,
                protocol: 6,
                client_ip: vec![10, 0, 0, 3],
                client_port: 10_002,
                remote_ip: vec![192, 0, 2, 1],
                remote_port: 443,
                scope: FlowScope::Internet as i32,
                direction: Direction::Upload as i32,
                lifecycle: FlowLifecycle::Ended as i32,
                first_seen_unix_ms: BASE + 200,
                last_seen_unix_ms: BASE + 250,
                client_mac: mac_two,
                upload_bytes: 80,
                packets: 1,
                ..FlowDelta::default()
            },
        ],
        ..TelemetryBatch::default()
    };
    let attrs = vec![
        FlowAttribution {
            application_id: "app-one".into(),
            organization_id: "org-one".into(),
            protocol_id: "tls".into(),
            domain: Some("first.example".into()),
            ..FlowAttribution::default()
        },
        FlowAttribution {
            application_id: "unknown".into(),
            organization_id: "org-one".into(),
            protocol_id: "tls".into(),
            domain: Some("second.example".into()),
            ..FlowAttribution::default()
        },
    ];
    assert_eq!(
        backend.append_batch(&first, &attrs, BASE).unwrap(),
        PersistDisposition::Accepted
    );
    let heartbeat = TelemetryBatch {
        gateway_id: "gateway".into(),
        boot_id: "boot".into(),
        sequence: 2,
        sent_at: BASE + 900,
        flows: vec![FlowDelta {
            upload_bytes: 0,
            download_bytes: 0,
            packets: 0,
            lifecycle: FlowLifecycle::Ended as i32,
            last_seen_unix_ms: BASE + 900,
            ..first.flows[0].clone()
        }],
        ..TelemetryBatch::default()
    };
    assert_eq!(
        backend.append_batch(&heartbeat, &[], BASE + 900).unwrap(),
        PersistDisposition::Accepted
    );
    backend
        .reclassify_flow(
            "gateway",
            &first.flows[0],
            &FlowAttribution {
                application_id: "app-reclassified".into(),
                application_confidence: 1.0,
                organization_id: "org-reclassified".into(),
                organization_confidence: 1.0,
                confidence: 1.0,
                ..FlowAttribution::default()
            },
            BASE + 1_000,
        )
        .unwrap();
    backend.maintain_traffic(NOW + 10 * DAY, POLICY).unwrap();
    assert!(backend.query_window(ALL).unwrap().is_empty());

    let d1 = DeviceId(
        backend
            .dictionary_id(Device, &device_value("gateway", &mac_one).unwrap())
            .unwrap(),
    );
    let last_all = backend.device_last_traffic_seen(None).unwrap();
    assert_eq!(last_all.get(&d1).copied(), Some((BASE + 100) as i64));
    let last_in_window = backend
        .device_last_traffic_seen(Some(window(BASE + 200, BASE + 300)))
        .unwrap();
    assert!(!last_in_window.contains_key(&d1));

    let app_id = ApplicationId(
        backend
            .dictionary_id(Application, "app-reclassified")
            .unwrap(),
    );
    let org_id = OrganizationId(
        backend
            .dictionary_id(Organization, "org-reclassified")
            .unwrap(),
    );
    assert_eq!(
        backend
            .application_organizations()
            .unwrap()
            .get(&app_id)
            .copied(),
        Some(org_id)
    );

    let org_stats = backend.organization_session_stats().unwrap();
    assert_eq!(
        org_stats.get(&org_id).copied(),
        Some(FlowGroupSessionStats {
            flows: 1,
            last_seen_ms: Some((BASE + 100) as i64),
            clients: 1,
        })
    );
    let tls_id = ProtocolId(backend.dictionary_id(Protocol, "tls").unwrap());
    let proto_stats = backend.protocol_session_stats().unwrap();
    assert_eq!(
        proto_stats.get(&tls_id).copied(),
        Some(FlowGroupSessionStats {
            flows: 2,
            last_seen_ms: Some((BASE + 250) as i64),
            clients: 2,
        })
    );

    let ip: IpAddr = "192.0.2.1".parse().unwrap();
    let dest = backend.destination_metadata(&[ip]).unwrap();
    assert_eq!(
        dest.get(&ip),
        Some(&DestinationMetadata {
            domain: Some("second.example".into()),
            client_count: 2,
            application: Some("app-reclassified".into()),
        })
    );
}

#[test]
fn traffic_path_does_not_depend_on_legacy_attribution_module() {
    for (name, source) in [
        ("engine/mod.rs", include_str!("../mod.rs")),
        ("engine/maintenance.rs", include_str!("../maintenance.rs")),
        ("engine/projection.rs", include_str!("../projection.rs")),
        ("engine/session.rs", include_str!("../session.rs")),
        (
            "engine/session_query.rs",
            include_str!("../session_query.rs"),
        ),
        ("engine/summaries.rs", include_str!("../summaries.rs")),
        ("query.rs", include_str!("../../query.rs")),
        ("aggregate.rs", include_str!("../../aggregate.rs")),
        ("archive.rs", include_str!("../../archive.rs")),
        ("dedup.rs", include_str!("../../dedup.rs")),
        ("dictionary.rs", include_str!("../../dictionary.rs")),
        ("fact.rs", include_str!("../../fact.rs")),
        ("ingest.rs", include_str!("../../ingest.rs")),
        ("journal.rs", include_str!("../../journal.rs")),
        ("manifest.rs", include_str!("../../manifest.rs")),
        ("seal.rs", include_str!("../../seal.rs")),
        ("store.rs", include_str!("../../store.rs")),
    ] {
        let imports_legacy_attribution = source.lines().any(|line| {
            let trimmed = line.trim();
            (trimmed.starts_with("use ")
                || trimmed.starts_with("pub use ")
                || trimmed.starts_with("mod "))
                && trimmed
                    .split(|c: char| !c.is_alphanumeric() && c != '_')
                    .any(|token| token == "attribution")
        });
        assert!(
            !source.contains("crate::attribution")
                && !source.contains("super::attribution")
                && !source.contains("attribution::")
                && !imports_legacy_attribution,
            "{name} must not depend on the legacy SQLite attribution module"
        );
    }

    let (_dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 100);
    let flow = batch(1, BASE, 100).flows.pop().unwrap();
    let incoming = FlowAttribution {
        application_id: "traffic-app".into(),
        category_id: "cloud".into(),
        organization_id: "traffic-org".into(),
        protocol_id: "tls".into(),
        domain: Some("traffic.example".into()),
        application_confidence: 0.95,
        organization_confidence: 0.90,
        protocol_confidence: 0.85,
        confidence: 0.95,
        reason: "traffic-reclassify".into(),
        evidence_json: r#"[{"source":"test"}]"#.into(),
        ..FlowAttribution::default()
    };
    backend
        .reclassify_flow("gateway", &flow, &incoming, BASE + 10)
        .unwrap();
    backend
        .reclassify_flow("gateway", &flow, &incoming, BASE + 20)
        .unwrap();
    let sessions: Vec<_> = backend.sessions().unwrap().collect();
    assert_eq!(sessions.len(), 1);
    assert_eq!(
        backend.resolve(Application, sessions[0].application_id.0),
        Some("traffic-app")
    );
    assert_eq!(
        backend.resolve(Organization, sessions[0].organization_id.0),
        Some("traffic-org")
    );
}

#[test]
fn contribution_limit_parses_environment_and_rejects_invalid_values() {
    for value in ["0", "-1", "invalid"] {
        let dir = tempfile::tempdir().unwrap();
        let result = TrafficEngine::open_with_contribution_limit(dir.path(), Ok(value.to_owned()));
        assert_eq!(result.err().unwrap().kind(), ErrorKind::InvalidData);
        assert!(!dir.path().join(CONTRIBUTION_LIMIT_FILE).exists());
    }
    let dir = tempfile::tempdir().unwrap();
    TrafficEngine::open_with_contribution_limit(dir.path(), Ok("7".to_owned())).unwrap();
    let path = dir.path().join(CONTRIBUTION_LIMIT_FILE);
    assert_eq!(fs::read_to_string(&path).unwrap(), "7");
    let result = TrafficEngine::open_with_contribution_limit(dir.path(), Ok("8".to_owned()));
    assert_eq!(result.err().unwrap().kind(), ErrorKind::InvalidData);
    assert_eq!(fs::read_to_string(path).unwrap(), "7");
}

#[test]
fn contribution_limit_persists_default_and_reopens_without_environment() {
    let dir = tempfile::tempdir().unwrap();
    for _ in 0..2 {
        let backend = TrafficEngine::open_with_contribution_limit(
            dir.path(),
            Err(std::env::VarError::NotPresent),
        )
        .unwrap();
        assert_eq!(
            backend
                .projection()
                .unwrap()
                .traffic
                .contribution_limit
                .get(),
            4096
        );
        assert_eq!(
            fs::read_to_string(dir.path().join(CONTRIBUTION_LIMIT_FILE)).unwrap(),
            "4096"
        );
    }
}

#[test]
fn contribution_limit_recovers_from_manifest_after_rejecting_conflicts() {
    let dir = tempfile::tempdir().unwrap();
    let mut backend =
        TrafficEngine::open_with_contribution_limit(dir.path(), Ok("7".to_owned())).unwrap();
    backend
        .append_batch(&batch(1, BASE, 10), &[], BASE)
        .unwrap();
    backend.maintain_traffic(NOW, POLICY).unwrap();
    drop(backend);

    let path = dir.path().join(CONTRIBUTION_LIMIT_FILE);
    fs::remove_file(&path).unwrap();
    let result = TrafficEngine::open_with_contribution_limit(dir.path(), Ok("8".to_owned()));
    assert_eq!(result.err().unwrap().kind(), ErrorKind::InvalidData);
    assert!(!path.exists());

    TrafficEngine::open_with_contribution_limit(dir.path(), Err(std::env::VarError::NotPresent))
        .unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), "7");

    fs::write(&path, "8").unwrap();
    let result = TrafficEngine::open_with_contribution_limit(
        dir.path(),
        Err(std::env::VarError::NotPresent),
    );
    assert_eq!(result.err().unwrap().kind(), ErrorKind::InvalidData);
    assert_eq!(fs::read_to_string(path).unwrap(), "8");
}

#[test]
fn contribution_map_does_not_warn_at_legacy_limit() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tracing_subscriber::prelude::*;

    struct Warnings(Arc<AtomicUsize>);
    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Warnings {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            if *event.metadata().level() == tracing::Level::WARN
                && event.metadata().target() == module_path!().trim_end_matches("::tests")
            {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let mut backend =
        TrafficEngine::open_with_contribution_limit(dir.path(), Ok("1".to_owned())).unwrap();
    let warnings = Arc::new(AtomicUsize::new(0));
    let subscriber = tracing_subscriber::registry().with(Warnings(warnings.clone()));
    tracing::subscriber::with_default(subscriber, || {
        let mut input = batch(1, BASE, 10);
        backend.append_batch(&input, &[], BASE).unwrap();
        assert_eq!(warnings.load(Ordering::Relaxed), 0);
        input.flows.push(input.flows[0].clone());
        input.sequence = 2;
        backend.append_batch(&input, &[], BASE).unwrap();
        assert_eq!(warnings.load(Ordering::Relaxed), 0);
    });
}

#[test]
fn contribution_map_combines_same_minute_and_survives_replay() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join(CONTRIBUTION_LIMIT_FILE), "3").unwrap();
    let mut backend = TrafficEngine::open(dir.path()).unwrap();
    let mut input = batch(1, BASE, 10);
    input.flows = vec![input.flows[0].clone(); 100_000];
    backend.append_batch(&input, &[], BASE).unwrap();
    assert_eq!(
        backend.append_batch(&input, &[], BASE).unwrap(),
        PersistDisposition::Duplicate
    );
    let session = backend
        .projection()
        .unwrap()
        .sessions
        .values()
        .next()
        .unwrap();
    assert_eq!(session.contributions.0.len(), 1);
    assert_eq!(
        session
            .contributions
            .0
            .values()
            .next()
            .unwrap()
            .total
            .event_count,
        100_000
    );
    assert_eq!(session.dropped_contributions, 0);
    let attribution = FlowAttribution {
        application_id: "youtube".to_owned(),
        application_confidence: 0.99,
        confidence: 0.99,
        ..FlowAttribution::default()
    };
    backend
        .reclassify_flow(&input.gateway_id, &input.flows[0], &attribution, NOW)
        .unwrap();
    let mut before = backend.query_window(ALL).unwrap();
    before.sort_unstable_by_key(|fact| crate::aggregate::FactAddress::from(fact));
    assert_eq!(totals(&before), [1_000_000, 500_000, 200_000, 100_000]);
    let revised = before
        .iter()
        .find(|fact| backend.resolve(Application, fact.application_id.0) == Some("youtube"))
        .unwrap();
    assert_eq!(revised.flow_count, 100_000);
    drop(backend);

    let backend = TrafficEngine::open(dir.path()).unwrap();
    let mut replayed = backend.query_window(ALL).unwrap();
    replayed.sort_unstable_by_key(|fact| crate::aggregate::FactAddress::from(fact));
    assert_eq!(replayed, before);

    let mut backend = backend;
    backend.maintain_traffic(NOW, POLICY).unwrap();
    let archived = backend.query_window(ALL).unwrap();
    assert_eq!(totals(&archived), totals(&before));
    assert!(
        archived
            .iter()
            .all(|fact| fact.bucket_ms == Tier::Day.bucket_ms())
    );
    let revised = archived
        .iter()
        .find(|fact| backend.resolve(Application, fact.application_id.0) == Some("youtube"))
        .unwrap();
    assert_eq!(revised.flow_count, 100_000);
}

#[test]
fn contributions_follow_the_published_retention_boundary() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join(CONTRIBUTION_LIMIT_FILE), "2").unwrap();
    let mut backend = TrafficEngine::open(dir.path()).unwrap();
    backend.set_test_hot_session_evict_enabled(false);
    let mut input = batch(1, BASE, 10);
    let mut retained = input.flows[0].clone();
    retained.last_seen_unix_ms = BASE + DAY;
    input.flows.push(retained);
    backend.append_batch(&input, &[], BASE).unwrap();

    let contribution_count = |backend: &TrafficEngine| {
        let session = backend
            .projection()
            .unwrap()
            .sessions
            .values()
            .next()
            .unwrap();
        let sid = session.session_id(&backend.ingest).unwrap();
        let cold = backend
            .contrib_archive
            .pull_session_contributions(&sid, None)
            .unwrap();
        session.contributions.0.len() + cold.len()
    };
    backend.maintain_traffic(NOW, POLICY).unwrap();
    assert_eq!(contribution_count(&backend), 2);
    assert_eq!(backend.query_window(ALL).unwrap().len(), 2);

    let attribution = FlowAttribution {
        application_id: "youtube".to_owned(),
        application_confidence: 0.99,
        confidence: 0.99,
        ..FlowAttribution::default()
    };
    backend
        .reclassify_flow(&input.gateway_id, &input.flows[0], &attribution, NOW)
        .unwrap();
    assert!(
        backend
            .query_window(ALL)
            .unwrap()
            .iter()
            .all(|fact| backend.resolve(Application, fact.application_id.0) == Some("youtube"))
    );
    backend.maintain_traffic(NOW + DAY, POLICY).unwrap();
    assert_eq!(contribution_count(&backend), 1);
    let snapshot = backend.archive.snapshot().unwrap().unwrap();
    let state = snapshot.archive().unwrap();
    assert_eq!(state.layout.owner(BASE as i64 + 1), None);
    assert_eq!(state.layout.owner((BASE + DAY) as i64), Some(Tier::Day));

    input.sequence = 2;
    input.flows.truncate(1);
    backend.append_batch(&input, &[], NOW + DAY).unwrap();
    assert_eq!(contribution_count(&backend), 1);
    input.sequence = 3;
    backend.append_batch(&input, &[], NOW + DAY).unwrap();
    assert_eq!(contribution_count(&backend), 1);
    let before = backend.query_window(ALL).unwrap();
    assert_eq!(totals(&before), [10, 5, 2, 1]);
    drop(backend);
    let backend = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(contribution_count(&backend), 1);
    assert_eq!(backend.query_window(ALL).unwrap(), before);
}
