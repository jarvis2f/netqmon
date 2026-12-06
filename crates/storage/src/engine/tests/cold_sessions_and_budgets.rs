use super::*;

#[test]
fn unique_session_count_30d_prunes_partitions_projects_columns_and_dedups_hot_first() {
    let (_hot_dir, mut full_hot) = setup();
    let (_mix_dir, mut mixed) = setup();
    mixed.set_test_hot_session_evict_enabled(true);

    let t0 = BASE;
    let mut seq = 1u64;
    // Populate 30 days with two short sessions and a third spanning three hours each day.
    for day in 0..30u64 {
        let ts = t0 + day * DAY;
        let flows = vec![
            FlowDelta {
                client_port: 10_000 + u32::try_from(day).unwrap(),
                ..traffic_flow(ts + 1_000, ts + 10_000, FlowLifecycle::Ended)
            },
            FlowDelta {
                client_port: 15_000 + u32::try_from(day).unwrap(),
                ..traffic_flow(ts + 1_000, ts + 2_000, FlowLifecycle::Ended)
            },
            FlowDelta {
                client_port: 20_000 + u32::try_from(day).unwrap(),
                remote_ip: vec![192, 0, 2, u8::try_from(10 + day).unwrap()],
                ..traffic_flow(ts + 2_000, ts + 3 * HOUR + 5_000, FlowLifecycle::Ended)
            },
        ];
        let b = TelemetryBatch {
            gateway_id: "gateway".to_owned(),
            boot_id: "boot-30d".to_owned(),
            sequence: seq,
            sent_at: ts + 3 * HOUR + 10_000,
            flows,
            ..TelemetryBatch::default()
        };
        seq += 1;
        full_hot.append_batch(&b, &[], b.sent_at).unwrap();
        mixed.append_batch(&b, &[], b.sent_at).unwrap();
    }

    // Cool & evict all 30 days across 60 hourly partitions.
    let after_30d = t0 + 30 * DAY;
    mixed
        .maintain_retention(
            after_30d,
            TrafficRetention {
                minute_days: 35,
                hour_days: 35,
                day_days: 35,
            },
            0,
        )
        .unwrap();
    assert_eq!(mixed.projection().unwrap().sessions.len(), 0);
    assert_eq!(
        mixed
            .session_archive
            .as_ref()
            .unwrap()
            .total_rows()
            .unwrap(),
        90
    );

    // Add a hot active session overlapping day 29..30, plus a hot re-update of day 29's session
    // (creating hot-first overlap with cold), plus a brand-new hot-only session.
    let hot_overlap_batch = TelemetryBatch {
        gateway_id: "gateway".to_owned(),
        boot_id: "boot-30d".to_owned(),
        sequence: seq,
        sent_at: after_30d + 1_000,
        flows: vec![
            // Same key as day 29's first flow -> updates last_seen in hot while still in cold!
            FlowDelta {
                client_port: 10_029,
                ..traffic_flow(t0 + 29 * DAY + 1_000, after_30d + 500, FlowLifecycle::Ended)
            },
            // New hot-only session.
            FlowDelta {
                client_port: 30_001,
                ..traffic_flow(after_30d - 2_000, after_30d + 900, FlowLifecycle::Active)
            },
        ],
        ..TelemetryBatch::default()
    };
    full_hot
        .append_batch(&hot_overlap_batch, &[], hot_overlap_batch.sent_at)
        .unwrap();
    mixed
        .append_batch(&hot_overlap_batch, &[], hot_overlap_batch.sent_at)
        .unwrap();
    assert_eq!(mixed.projection().unwrap().sessions.len(), 2);

    // Create COW deltas in several partitions, including two stale cold copies
    // on day 15 and a cold row that overlaps the recalled hot row on day 29.
    for day in [12, 15, 18, 29, 15] {
        let cold_archive = SessionArchive::open(mixed.ingest.directory())
            .unwrap()
            .0
            .with_cow_threshold(0);
        let session = mixed
            .session_by_id(&session_id_string(
                &FlowSessionKey {
                    gateway_id: GatewayId(mixed.dictionary_id(Gateway, "gateway").unwrap()),
                    ip_version: IpVersion::V4,
                    protocol: 6,
                    client_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                    client_port: 10_000 + u16::try_from(day).unwrap(),
                    remote_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                    remote_port: 443,
                    direction: Direction::Upload,
                    started_at_ms: t0 + day * DAY + 1_000,
                },
                "gateway",
            ))
            .unwrap()
            .unwrap();
        let session_id = session_id_string(&session.fact.key, "gateway");
        let mut cold_row = cold_archive.lookup_session(&session_id).unwrap().unwrap();
        cold_row.revision += 1;
        let snap = cold_archive.pin_for_query().unwrap().unwrap();
        let state = snap.manifest.state;
        let gen_id = snap.generation();
        drop(snap);
        let updated_manifest = cold_archive
            .cow_replace(Some(gen_id), &[cold_row], &BTreeSet::new(), state)
            .unwrap();
        assert!(!updated_manifest.superseded_sessions.is_empty());
    }

    // 1) Empty / reversed window -> 0, no cold reads.
    let (zero_cnt, zero_stats) = mixed
        .unique_session_count_with_stats(window(t0 + 5 * DAY, t0 + 5 * DAY))
        .unwrap();
    assert_eq!(zero_cnt, 0);
    assert_eq!(zero_stats.parts_scanned, 0);
    assert_eq!(zero_stats.rows_decoded, 0);

    // 2) Interior sub-hour window on day 5: day 5 hour 0 has min_last_seen=ts+2_000 < from_ms=ts+5_000
    //    <= max_last_seen=ts+10_000, forcing a partial boundary 2-column Parquet scan while all other
    //    parts are pruned or fast-counted.
    let w_day5_h0 = window(t0 + 5 * DAY + 5_000, t0 + 5 * DAY + HOUR);
    let expected_day5_h0 = full_hot.unique_session_count(w_day5_h0).unwrap();
    let (actual_day5_h0, stats_day5_h0) = mixed.unique_session_count_with_stats(w_day5_h0).unwrap();
    assert_eq!(actual_day5_h0, expected_day5_h0);
    assert_eq!(actual_day5_h0, 2);
    assert!(stats_day5_h0.parts_pruned >= 58);
    assert_eq!(stats_day5_h0.parts_fast_counted, 1); // day 5 hour 3 part is fully inside [ts+5_000, ts+HOUR)
    assert_eq!(stats_day5_h0.parts_scanned, 1); // day 5 hour 0 boundary check with 2 columns!
    assert_eq!(stats_day5_h0.columns_projected_max, 2);

    // 3) Window spanning day 5..day 10: parts strictly inside [day 5, day 10) use O(1) fast count!
    let w_5_10 = window(t0 + 5 * DAY, t0 + 10 * DAY);
    let expected_5_10 = full_hot.unique_session_count(w_5_10).unwrap();
    let (actual_5_10, stats_5_10) = mixed.unique_session_count_with_stats(w_5_10).unwrap();
    assert_eq!(actual_5_10, expected_5_10);
    assert!(stats_5_10.parts_fast_counted >= 8);
    assert!(stats_5_10.parts_pruned >= 48);
    assert_eq!(stats_5_10.rows_decoded, 0); // all interior row groups fast-counted or pruned!

    // 4) Full 30-day window: deduplicate hot and superseded cold rows via .sidx.
    let w_all = window(t0, after_30d + 10_000);
    let expected_all = full_hot.unique_session_count(w_all).unwrap();
    let (actual_all, stats_all) = mixed.unique_session_count_with_stats(w_all).unwrap();
    assert_eq!(actual_all, expected_all);
    assert_eq!(actual_all, 91); // 90 initial (1 updated in hot) + 1 hot-only
    assert!(stats_all.parts_fast_counted >= 50);
    assert_eq!(stats_all.parts_sidx_deduped, 6);
    assert_eq!(stats_all.rows_decoded, 0);
    assert_eq!(stats_all.columns_projected_max, 0);

    // 5) Corrupting an un-hit cold partition's Parquet file does not break a disjoint window query.
    let day2_part = {
        let snap = mixed
            .session_archive
            .as_ref()
            .unwrap()
            .pin_for_query()
            .unwrap()
            .unwrap();
        let entry = snap
            .manifest
            .entries
            .iter()
            .find(|e| e.hour_bucket_ms == (t0 + 2 * DAY) as i64)
            .unwrap();
        mixed
            .session_archive
            .as_ref()
            .unwrap()
            .directory()
            .join(&entry.filename)
    };
    fs::write(&day2_part, b"corrupted").unwrap();
    assert_eq!(mixed.unique_session_count(w_5_10).unwrap(), expected_5_10);

    // 6) Shrinking retention to 10 days drops older cold partitions and updates unique_session_count.
    mixed
        .maintain_retention(
            after_30d,
            TrafficRetention {
                minute_days: 35,
                hour_days: 35,
                day_days: 35,
            },
            10,
        )
        .unwrap();
    let retained_cnt = mixed.unique_session_count(w_all).unwrap();
    assert!(retained_cnt < expected_all && retained_cnt >= 21);
}

#[test]
fn unique_session_count_30d_repeated_cow_skips_unrelated_partitions_and_bounds_decoded_rows() {
    use crate::cold::session::SESSION_ROW_GROUP_ROWS;

    let (_hot_dir, mut full_hot) = setup();
    let (_mix_dir, mut mixed) = setup();
    full_hot.set_test_hot_session_max_bytes(u64::MAX);
    full_hot.set_test_disk_budgets(Some((u64::MAX, u64::MAX, u64::MAX)));
    mixed.set_test_hot_session_max_bytes(u64::MAX);
    mixed.set_test_hot_session_evict_enabled(true);
    mixed.set_test_disk_budgets(Some((u64::MAX, u64::MAX, u64::MAX)));

    let t0 = BASE;
    let mut seq = 1u64;
    let day15_extra = SESSION_ROW_GROUP_ROWS + 3_000;

    // Populate 30 days:
    // - Each day has 2 short sessions in hour 0 and 1 spanning to hour 3.
    // - Day 15 hour 0 has > SESSION_ROW_GROUP_ROWS (2 row groups) to test row-group fast counting & 2-col boundary projection.
    // - Day 20 hour 0 has a long-lived session whose started_at overlaps Day 10 so global started_at range would falsely match Day 10 COWs.
    for day in 0..30u64 {
        let ts = t0 + day * DAY;
        let mut flows = vec![
            FlowDelta {
                client_port: 10_000 + u32::try_from(day).unwrap(),
                ..traffic_flow(ts + 1_000, ts + 10_000, FlowLifecycle::Ended)
            },
            FlowDelta {
                client_port: 20_000 + u32::try_from(day).unwrap(),
                remote_ip: vec![192, 0, 2, u8::try_from(10 + day).unwrap()],
                ..traffic_flow(ts + 2_000, ts + 3 * HOUR + 5_000, FlowLifecycle::Ended)
            },
        ];
        if day == 15 {
            for idx in 0..day15_extra {
                let offset_ms = u64::try_from(idx).unwrap() + 10;
                flows.push(FlowDelta {
                    client_port: 30_000 + u32::try_from(idx % 30_000).unwrap(),
                    client_ip: vec![
                        10,
                        10,
                        u8::try_from((idx >> 8) & 0xff).unwrap(),
                        u8::try_from(idx & 0xff).unwrap(),
                    ],
                    ..traffic_flow(
                        ts + 1_000 + offset_ms,
                        ts + 10_000 + offset_ms,
                        FlowLifecycle::Ended,
                    )
                });
            }
        }
        if day == 20 {
            flows.push(FlowDelta {
                client_port: 45_000,
                remote_ip: vec![192, 0, 2, 200],
                ..traffic_flow(
                    t0 + 10 * DAY + 500,
                    ts + 2 * HOUR + 5_000,
                    FlowLifecycle::Ended,
                )
            });
        }
        let b = TelemetryBatch {
            gateway_id: "gateway".to_owned(),
            boot_id: "boot-30d-cow".to_owned(),
            sequence: seq,
            sent_at: ts + 3 * HOUR + 10_000,
            flows,
            ..TelemetryBatch::default()
        };
        seq += 1;
        full_hot.append_batch(&b, &[], b.sent_at).unwrap();
        mixed.append_batch(&b, &[], b.sent_at).unwrap();
    }

    let after_30d = t0 + 30 * DAY;
    mixed
        .maintain_retention(
            after_30d,
            TrafficRetention {
                minute_days: 35,
                hour_days: 35,
                day_days: 35,
            },
            0,
        )
        .unwrap();
    assert_eq!(mixed.projection().unwrap().sessions.len(), 0);

    // Repeatedly COW multiple partitions across 30 days (including multi-RG Day 15 and Day 10 whose started_at overlaps Day 20).
    let gw_id = GatewayId(mixed.dictionary_id(Gateway, "gateway").unwrap());
    let cow_targets: &[(u64, u16, Ipv4Addr, u64)] = &[
        (5, 10_005, Ipv4Addr::new(10, 0, 0, 2), 1_000),
        (10, 10_010, Ipv4Addr::new(10, 0, 0, 2), 1_000),
        (10, 10_010, Ipv4Addr::new(10, 0, 0, 2), 1_000),
        (10, 10_010, Ipv4Addr::new(10, 0, 0, 2), 1_000),
        (15, 10_015, Ipv4Addr::new(10, 0, 0, 2), 1_000),
        (15, 30_005, Ipv4Addr::new(10, 10, 0, 5), 1_015),
        (15, 30_005, Ipv4Addr::new(10, 10, 0, 5), 1_015),
        (
            15,
            30_000 + u16::try_from((SESSION_ROW_GROUP_ROWS + 500) % 30_000).unwrap(),
            Ipv4Addr::new(
                10,
                10,
                u8::try_from(((SESSION_ROW_GROUP_ROWS + 500) >> 8) & 0xff).unwrap(),
                u8::try_from((SESSION_ROW_GROUP_ROWS + 500) & 0xff).unwrap(),
            ),
            1_000 + SESSION_ROW_GROUP_ROWS as u64 + 510,
        ),
        (25, 10_025, Ipv4Addr::new(10, 0, 0, 2), 1_000),
        (25, 10_025, Ipv4Addr::new(10, 0, 0, 2), 1_000),
    ];
    for &(day, port, client_ip, start_off) in cow_targets {
        let cold_archive = SessionArchive::open(mixed.ingest.directory())
            .unwrap()
            .0
            .with_cow_threshold(0);
        let key = FlowSessionKey {
            gateway_id: gw_id,
            ip_version: IpVersion::V4,
            protocol: 6,
            client_ip: IpAddr::V4(client_ip),
            client_port: port,
            remote_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            remote_port: 443,
            direction: Direction::Upload,
            started_at_ms: t0 + day * DAY + start_off,
        };
        let sid = session_id_string(&key, "gateway");
        let mut row = cold_archive.lookup_session(&sid).unwrap().unwrap();
        row.revision += 1;
        let snap = cold_archive.pin_for_query().unwrap().unwrap();
        let state = snap.manifest.state;
        let gen_id = snap.generation();
        drop(snap);
        cold_archive
            .cow_replace(Some(gen_id), &[row], &BTreeSet::new(), state)
            .unwrap();
    }
    // Reopen engine so SessionArchive reads manifest from disk cleanly.
    drop(mixed);
    let mut mixed = TrafficEngine::open(_mix_dir.path()).unwrap();
    mixed.set_test_hot_session_max_bytes(u64::MAX);
    mixed.set_test_disk_budgets(Some((u64::MAX, u64::MAX, u64::MAX)));

    let w_all = window(t0, after_30d + 10_000);
    let expected_all = full_hot.unique_session_count(w_all).unwrap();
    let (actual_all, stats_all_1) = mixed.unique_session_count_with_stats(w_all).unwrap();
    assert_eq!(actual_all, expected_all);
    assert_eq!(stats_all_1.rows_decoded, 0);
    assert_eq!(stats_all_1.columns_projected_max, 0);
    // Day 20 overlapped Day 10's started_at range, yet has NO local COW coverage -> fast-counted via row_count!
    // Only the actually COW'd base/delta parts (Day 5 x1, Day 10 x3, Day 15 base + delta2 = 2, Day 25 x2 -> 8) use sidx dedup.
    assert_eq!(stats_all_1.parts_sidx_deduped, 8);
    assert!(stats_all_1.parts_fast_counted >= 55);

    // Repeat query hits partition-local superseded cache with identical stats and zero decoded rows.
    let (actual_all_2, stats_all_2) = mixed.unique_session_count_with_stats(w_all).unwrap();
    assert_eq!(actual_all_2, expected_all);
    assert_eq!(stats_all_2, stats_all_1);

    // Boundary window cutting inside Day 15 row group 0 while row group 1 is interior:
    // row group 1 (with its own COW row!) must be fast-counted without decoding, and row group 0 decodes only 2 columns.
    let day15_ts = t0 + 15 * DAY;
    let w_day15_rg0_boundary = window(day15_ts + 12_000, day15_ts + HOUR);
    let expected_b1 = full_hot.unique_session_count(w_day15_rg0_boundary).unwrap();
    let (actual_b1, stats_b1) = mixed
        .unique_session_count_with_stats(w_day15_rg0_boundary)
        .unwrap();
    assert_eq!(actual_b1, expected_b1);
    assert_eq!(stats_b1.columns_projected_max, 2);
    assert!(stats_b1.row_groups_fast_counted >= 1);
    assert!(stats_b1.rows_decoded <= SESSION_ROW_GROUP_ROWS);

    // Boundary window where Day 15 row group 0 is interior (despite 2 COW rows in rg0!) and row group 1 is boundary:
    let w_day15_rg1_boundary = window(
        day15_ts,
        day15_ts + 1_000 + SESSION_ROW_GROUP_ROWS as u64 + 1_000,
    );
    let expected_b2 = full_hot.unique_session_count(w_day15_rg1_boundary).unwrap();
    let (actual_b2, stats_b2) = mixed
        .unique_session_count_with_stats(w_day15_rg1_boundary)
        .unwrap();
    assert_eq!(actual_b2, expected_b2);
    assert_eq!(stats_b2.columns_projected_max, 2);
    assert!(stats_b2.row_groups_fast_counted >= 1);
    assert!(stats_b2.rows_decoded <= 4_000);
}

#[test]
fn bounded_summaries_match_full_scan_across_eviction_reclassify_and_reopen() {
    let (_hot_dir, mut full_hot) = setup();
    let (evict_dir, mut evicted) = setup();
    full_hot.set_test_hot_session_evict_enabled(false);
    evicted.set_test_hot_session_evict_enabled(true);

    let mac1 = vec![2, 0, 0, 0, 0, 1];
    let mac2 = vec![2, 0, 0, 0, 0, 2];
    let mac3 = vec![2, 0, 0, 0, 0, 3];
    let ip1 = vec![192, 0, 2, 10];
    let ip2 = vec![192, 0, 2, 20];
    let ip6 = vec![0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

    let b1 = TelemetryBatch {
        gateway_id: "gateway".to_owned(),
        boot_id: "boot-sum".to_owned(),
        sequence: 1,
        sent_at: BASE + 1_000,
        device_observations: vec![
            netqmon_protocol::v1::DeviceObservation {
                mac: mac1.clone(),
                ip: vec![10, 0, 0, 11],
                hostname: "d1".into(),
                last_seen_unix_ms: BASE,
                dhcp: None,
            },
            netqmon_protocol::v1::DeviceObservation {
                mac: mac2.clone(),
                ip: vec![10, 0, 0, 12],
                hostname: "d2".into(),
                last_seen_unix_ms: BASE,
                dhcp: None,
            },
            netqmon_protocol::v1::DeviceObservation {
                mac: mac3.clone(),
                ip: vec![10, 0, 0, 13],
                hostname: "d3".into(),
                last_seen_unix_ms: BASE,
                dhcp: None,
            },
        ],
        flows: vec![
            FlowDelta {
                client_port: 1001,
                client_mac: mac1.clone(),
                remote_ip: ip1.clone(),
                ..traffic_flow(BASE, BASE + 100, FlowLifecycle::Active)
            },
            FlowDelta {
                client_port: 1002,
                client_mac: mac2.clone(),
                remote_ip: ip1.clone(),
                ..traffic_flow(BASE + 10, BASE + 200, FlowLifecycle::Ended)
            },
            FlowDelta {
                ip_version: 6,
                client_ip: vec![0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                client_port: 1003,
                client_mac: mac3.clone(),
                remote_ip: ip6.clone(),
                ..traffic_flow(BASE + 20, BASE + 250, FlowLifecycle::Ended)
            },
        ],
        ..TelemetryBatch::default()
    };
    let attrs1 = vec![
        FlowAttribution {
            application_id: "app-a".into(),
            organization_id: "org-z".into(),
            protocol_id: "tls".into(),
            domain: Some("alpha.example".into()),
            application_confidence: 0.7,
            organization_confidence: 0.7,
            protocol_confidence: 0.9,
            confidence: 0.7,
            ..FlowAttribution::default()
        },
        FlowAttribution {
            application_id: "app-b".into(),
            organization_id: "org-b".into(),
            protocol_id: "quic".into(),
            domain: Some("beta.example".into()),
            application_confidence: 0.9,
            organization_confidence: 0.9,
            protocol_confidence: 0.9,
            confidence: 0.9,
            ..FlowAttribution::default()
        },
        FlowAttribution {
            application_id: "app-a".into(),
            organization_id: "org-a".into(),
            protocol_id: "tls".into(),
            domain: Some("v6.example".into()),
            application_confidence: 0.9,
            organization_confidence: 0.9,
            protocol_confidence: 0.9,
            confidence: 0.9,
            ..FlowAttribution::default()
        },
    ];
    full_hot.append_batch(&b1, &attrs1, BASE + 1_000).unwrap();
    evicted.append_batch(&b1, &attrs1, BASE + 1_000).unwrap();

    // Multi-delta update on flow 1001 + new flow 1004 to ip2.
    let mut f1_cont = b1.flows[0].clone();
    f1_cont.last_seen_unix_ms = BASE + 500;
    f1_cont.lifecycle = FlowLifecycle::Ended as i32;
    let b2 = TelemetryBatch {
        gateway_id: "gateway".to_owned(),
        boot_id: "boot-sum".to_owned(),
        sequence: 2,
        sent_at: BASE + 2_000,
        flows: vec![
            f1_cont,
            FlowDelta {
                client_port: 1004,
                client_mac: vec![],
                remote_ip: ip2.clone(),
                ..traffic_flow(BASE + 300, BASE + 600, FlowLifecycle::Ended)
            },
        ],
        ..TelemetryBatch::default()
    };
    let attrs2 = vec![
        attrs1[0].clone(),
        FlowAttribution {
            application_id: "app-c".into(),
            organization_id: "org-c".into(),
            protocol_id: "http".into(),
            domain: Some("gamma.example".into()),
            application_confidence: 0.9,
            organization_confidence: 0.9,
            protocol_confidence: 0.9,
            confidence: 0.9,
            ..FlowAttribution::default()
        },
    ];
    full_hot.append_batch(&b2, &attrs2, BASE + 2_000).unwrap();
    evicted.append_batch(&b2, &attrs2, BASE + 2_000).unwrap();

    // Reclassify flow 1001 with higher confidence, replacing org-z -> org-a and domain alpha -> reclassified.
    let reclass_attr = FlowAttribution {
        application_id: "app-a".into(),
        organization_id: "org-a".into(),
        protocol_id: "tls".into(),
        domain: Some("a-reclassified.example".into()),
        application_confidence: 1.0,
        organization_confidence: 1.0,
        protocol_confidence: 1.0,
        confidence: 1.0,
        ..FlowAttribution::default()
    };
    full_hot
        .reclassify_flow("gateway", &b1.flows[0], &reclass_attr, BASE + 3_000)
        .unwrap();
    evicted
        .reclassify_flow("gateway", &b1.flows[0], &reclass_attr, BASE + 3_000)
        .unwrap();

    // Expire traffic rollup tiers and evict all sessions to cold in `evicted` (while keeping flow_sessions_days=0).
    let far_future = NOW + 10 * DAY;
    full_hot.maintain_traffic(far_future, POLICY).unwrap();
    evicted.maintain_traffic(far_future, POLICY).unwrap();
    assert!(evicted.query_window(ALL).unwrap().is_empty());
    assert_eq!(evicted.projection().unwrap().sessions.len(), 0);
    assert_eq!(full_hot.projection().unwrap().sessions.len(), 4);

    // Add one fresh hot session on ip1 so hot + cold are both represented.
    let b3 = TelemetryBatch {
        gateway_id: "gateway".to_owned(),
        boot_id: "boot-sum".to_owned(),
        sequence: 3,
        sent_at: far_future + 1_000,
        flows: vec![FlowDelta {
            client_port: 1005,
            client_mac: mac1.clone(),
            remote_ip: ip1.clone(),
            ..traffic_flow(far_future, far_future + 500, FlowLifecycle::Active)
        }],
        ..TelemetryBatch::default()
    };
    let attrs3 = vec![FlowAttribution {
        application_id: "app-b".into(),
        organization_id: "org-b".into(),
        protocol_id: "quic".into(),
        domain: Some("latest-ip1.example".into()),
        application_confidence: 0.95,
        organization_confidence: 0.95,
        protocol_confidence: 0.95,
        confidence: 0.95,
        ..FlowAttribution::default()
    }];
    full_hot
        .append_batch(&b3, &attrs3, far_future + 1_000)
        .unwrap();
    evicted
        .append_batch(&b3, &attrs3, far_future + 1_000)
        .unwrap();

    let query_ips: Vec<IpAddr> = vec![
        "192.0.2.10".parse().unwrap(),
        "192.0.2.20".parse().unwrap(),
        "2001:db8::1".parse().unwrap(),
        "192.0.2.99".parse().unwrap(),
    ];
    let resolve_app_orgs = |eng: &TrafficEngine| -> BTreeMap<String, String> {
        eng.application_organizations()
            .unwrap()
            .into_iter()
            .map(|(a, o)| {
                (
                    eng.resolve(Application, a.0).unwrap().to_owned(),
                    eng.resolve(Organization, o.0).unwrap().to_owned(),
                )
            })
            .collect()
    };
    let resolve_org_stats = |eng: &TrafficEngine| -> BTreeMap<String, FlowGroupSessionStats> {
        eng.organization_session_stats()
            .unwrap()
            .into_iter()
            .map(|(o, s)| (eng.resolve(Organization, o.0).unwrap().to_owned(), s))
            .collect()
    };
    let resolve_proto_stats = |eng: &TrafficEngine| -> BTreeMap<String, FlowGroupSessionStats> {
        eng.protocol_session_stats()
            .unwrap()
            .into_iter()
            .map(|(p, s)| (eng.resolve(Protocol, p.0).unwrap().to_owned(), s))
            .collect()
    };

    assert_eq!(resolve_app_orgs(&evicted), resolve_app_orgs(&full_hot));
    assert_eq!(resolve_org_stats(&evicted), resolve_org_stats(&full_hot));
    assert_eq!(
        resolve_proto_stats(&evicted),
        resolve_proto_stats(&full_hot)
    );
    assert_eq!(
        evicted.destination_metadata(&query_ips).unwrap(),
        full_hot.destination_metadata(&query_ips).unwrap()
    );

    // Persist v5 checkpoint (within 30m stale-open grace) and reopen; summaries must survive identically without scanning cold Parquet.
    evicted
        .maintain_retention(far_future + 20 * 60_000, POLICY, 0)
        .unwrap();
    drop(evicted);
    let mut reopened = TrafficEngine::open(evict_dir.path()).unwrap();
    reopened.set_test_hot_session_evict_enabled(true);
    assert_eq!(resolve_app_orgs(&reopened), resolve_app_orgs(&full_hot));
    assert_eq!(resolve_org_stats(&reopened), resolve_org_stats(&full_hot));
    assert_eq!(
        resolve_proto_stats(&reopened),
        resolve_proto_stats(&full_hot)
    );
    assert_eq!(
        reopened.destination_metadata(&query_ips).unwrap(),
        full_hot.destination_metadata(&query_ips).unwrap()
    );

    // Advancing past 30m stale-open grace removes stale open b3 in both full_hot and reopened identically.
    full_hot
        .maintain_retention(far_future + 2 * HOUR, POLICY, 0)
        .unwrap();
    reopened
        .maintain_retention(far_future + 2 * HOUR, POLICY, 0)
        .unwrap();
    assert_eq!(resolve_org_stats(&reopened), resolve_org_stats(&full_hot));
    assert_eq!(
        resolve_proto_stats(&reopened),
        resolve_proto_stats(&full_hot)
    );
    assert_eq!(
        reopened.destination_metadata(&query_ips).unwrap(),
        full_hot.destination_metadata(&query_ips).unwrap()
    );

    // Bounded capacity & deterministic eviction test: cap summaries at 2 entries / 2 devices.
    let (_cap_dir, mut capped) = setup();
    capped.set_test_summary_limits(2, 2, 2, 2).unwrap();
    for i in 0..4u32 {
        let ts = BASE + u64::from(i) * 1_000;
        let mac = vec![2, 0, 0, 0, 0, u8::try_from(10 + i).unwrap()];
        let batch_i = TelemetryBatch {
            gateway_id: "gateway".to_owned(),
            boot_id: "boot-cap".to_owned(),
            sequence: u64::from(i) + 1,
            sent_at: ts + 100,
            device_observations: vec![netqmon_protocol::v1::DeviceObservation {
                mac: mac.clone(),
                ip: vec![10, 0, 1, u8::try_from(10 + i).unwrap()],
                hostname: format!("d{i}"),
                last_seen_unix_ms: ts,
                dhcp: None,
            }],
            flows: vec![FlowDelta {
                client_port: 40_000 + i,
                client_mac: mac,
                remote_ip: vec![192, 0, 2, u8::try_from(100 + i).unwrap()],
                ..traffic_flow(ts, ts + 50, FlowLifecycle::Ended)
            }],
            ..TelemetryBatch::default()
        };
        let attr_i = FlowAttribution {
            application_id: format!("cap-app-{i}"),
            organization_id: format!("cap-org-{i}"),
            protocol_id: format!("cap-proto-{i}"),
            domain: Some(format!("cap-{i}.example")),
            application_confidence: 0.9,
            organization_confidence: 0.9,
            protocol_confidence: 0.9,
            confidence: 0.9,
            ..FlowAttribution::default()
        };
        capped.append_batch(&batch_i, &[attr_i], ts + 100).unwrap();
    }
    let app_orgs = capped.application_organizations().unwrap();
    assert_eq!(app_orgs.len(), 2);
    assert!(app_orgs.contains_key(&ApplicationId(
        capped.dictionary_id(Application, "cap-app-2").unwrap()
    )));
    assert!(app_orgs.contains_key(&ApplicationId(
        capped.dictionary_id(Application, "cap-app-3").unwrap()
    )));
    assert_eq!(capped.organization_session_stats().unwrap().len(), 2);
    assert_eq!(capped.protocol_session_stats().unwrap().len(), 2);
    let dests = capped
        .destination_metadata(&[
            "192.0.2.100".parse().unwrap(),
            "192.0.2.101".parse().unwrap(),
            "192.0.2.102".parse().unwrap(),
            "192.0.2.103".parse().unwrap(),
        ])
        .unwrap();
    assert_eq!(
        dests[&"192.0.2.100".parse::<IpAddr>().unwrap()],
        DestinationMetadata::default()
    );
    assert_eq!(
        dests[&"192.0.2.101".parse::<IpAddr>().unwrap()],
        DestinationMetadata::default()
    );
    assert_eq!(
        dests[&"192.0.2.102".parse::<IpAddr>().unwrap()]
            .domain
            .as_deref(),
        Some("cap-2.example")
    );
    assert_eq!(
        dests[&"192.0.2.103".parse::<IpAddr>().unwrap()]
            .domain
            .as_deref(),
        Some("cap-3.example")
    );
}

#[test]
fn budgets_are_consistent_and_reject_pre_write_across_all_write_entrypoints() {
    assert_eq!(DEFAULT_HOT_SESSION_BUDGET, 4 * 1024 * 1024);
    assert_eq!(DEFAULT_HOT_CONTRIB_BUDGET, 4 * 1024 * 1024);
    assert_eq!(DEFAULT_COLD_CONTRIB_BUDGET, 4 * 1024 * 1024 * 1024);
    assert_eq!(DEFAULT_CONTRIB_TEMP_BUDGET, 256 * 1024 * 1024);

    // 1) Env vars configure the exact 4MiB / 512MiB / 64MiB / 4MiB budgets consistently.
    const CHILD_DIR: &str = "NETQMON_P2B_6C_BUDGET_ENV_DIR";
    if let Some(path) = std::env::var_os(CHILD_DIR) {
        let engine = TrafficEngine::open(Path::new(&path)).unwrap();
        assert_eq!(engine.hot_session_max_bytes().unwrap(), 4_194_304);
        assert_eq!(
            engine.budget_limits().unwrap(),
            (4_194_304, 536_870_912, 67_108_864)
        );
        return;
    }
    let env_dir = tempfile::tempdir().unwrap();
    let test = format!(
        "{}::budgets_are_consistent_and_reject_pre_write_across_all_write_entrypoints",
        module_path!().split_once("::").unwrap().1
    );
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &test])
        .env(CHILD_DIR, env_dir.path())
        .env(HOT_SESSION_BUDGET_ENV, (4 * 1024 * 1024).to_string())
        .env(HOT_CONTRIB_BUDGET_ENV, (4 * 1024 * 1024).to_string())
        .env(COLD_DISK_BUDGET_ENV, (512 * 1024 * 1024).to_string())
        .env(COMPACT_TEMP_BUDGET_ENV, (64 * 1024 * 1024).to_string())
        .output()
        .unwrap();
    assert!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    // 2) append_agent_batch and reclassify_flow enforce cold/temp budgets (including sessions-archive!)
    //    and hot session / hot contrib budgets pre-write without touching journal.
    let (_dir, mut engine) = setup();
    engine.set_test_hot_session_evict_enabled(true);
    let mut b1 = batch(1, BASE, 100);
    b1.flows[0].lifecycle = FlowLifecycle::Active as i32;
    assert_eq!(
        engine.append_agent_batch(&b1, &[], BASE + 10).unwrap(),
        PersistDisposition::Accepted
    );
    let ack = engine.ingest.acknowledged_through();

    // Put a temp file inside sessions-archive and set temp limit = 0 -> both append_agent_batch & reclassify_flow reject pre-write!
    let sess_tmp = engine
        .session_archive
        .as_ref()
        .unwrap()
        .directory()
        .join("spart-test.parquet.tmp");
    fs::write(&sess_tmp, b"tmp-bytes").unwrap();
    engine.set_test_budgets(DEFAULT_HOT_CONTRIB_BUDGET, DEFAULT_COLD_CONTRIB_BUDGET, 0);

    let b2 = batch(2, BASE + 20, 200);
    let agent_err = engine.append_agent_batch(&b2, &[], BASE + 20).unwrap_err();
    assert_eq!(agent_err.kind(), ErrorKind::StorageFull);
    assert!(agent_err.to_string().contains("CapacityExhausted"));
    assert_eq!(engine.ingest.acknowledged_through(), ack);

    let reclass_attr = FlowAttribution {
        application_id: "youtube".into(),
        application_confidence: 0.95,
        confidence: 0.95,
        evidence_json: format!(r#"[{{"note":"{}"}}]"#, "x".repeat(4096)),
        ..FlowAttribution::default()
    };
    let reclass_err = engine
        .reclassify_flow("gateway", &b1.flows[0], &reclass_attr, BASE + 30)
        .unwrap_err();
    assert_eq!(reclass_err.kind(), ErrorKind::StorageFull);
    assert!(reclass_err.to_string().contains("CapacityExhausted"));
    assert_eq!(engine.ingest.acknowledged_through(), ack);
    fs::remove_file(&sess_tmp).unwrap();

    // Cold disk usage in sessions-archive above limit -> rejected pre-write.
    let sess_cold = engine
        .session_archive
        .as_ref()
        .unwrap()
        .directory()
        .join("spart-test.parquet");
    fs::write(&sess_cold, b"cold-bytes").unwrap();
    engine.set_test_budgets(DEFAULT_HOT_CONTRIB_BUDGET, 1, DEFAULT_CONTRIB_TEMP_BUDGET);
    let cold_err = engine.append_agent_batch(&b2, &[], BASE + 20).unwrap_err();
    assert_eq!(cold_err.kind(), ErrorKind::StorageFull);
    assert!(cold_err.to_string().contains("CapacityExhausted"));
    assert_eq!(engine.ingest.acknowledged_through(), ack);
    fs::remove_file(&sess_cold).unwrap();

    // Hot session budget exceeded during reclassify_flow (via large evidence_json) -> rejected pre-write!
    engine.set_test_budgets(
        DEFAULT_HOT_CONTRIB_BUDGET,
        DEFAULT_COLD_CONTRIB_BUDGET,
        DEFAULT_CONTRIB_TEMP_BUDGET,
    );
    let current_sess_bytes = engine.hot_sessions_bytes().unwrap();
    engine.set_test_hot_session_max_bytes(current_sess_bytes + 64);
    let reclass_hot_err = engine
        .reclassify_flow("gateway", &b1.flows[0], &reclass_attr, BASE + 30)
        .unwrap_err();
    assert_eq!(reclass_hot_err.kind(), ErrorKind::StorageFull);
    assert!(reclass_hot_err.to_string().contains("CapacityExhausted"));
    assert_eq!(engine.ingest.acknowledged_through(), ack);

    // Restoring default 4MiB hot session budget allows both reclassify_flow and append_agent_batch to succeed!
    engine.set_test_hot_session_max_bytes(DEFAULT_HOT_SESSION_BUDGET);
    engine
        .reclassify_flow("gateway", &b1.flows[0], &reclass_attr, BASE + 30)
        .unwrap();
    assert_eq!(
        engine.append_agent_batch(&b2, &[], BASE + 40).unwrap(),
        PersistDisposition::Accepted
    );
}

#[test]
#[ignore = "24h session pagination P95 benchmark"]
fn benchmark_24h_session_pagination_p95() {
    let (_dir, mut engine) = setup();
    // Add 350 hot sessions at the tail of the 24h window first so "gateway" is interned.
    let hot_base = BASE + 24 * HOUR;
    let hot_flows: Vec<FlowDelta> = (0..350u32)
        .map(|i| FlowDelta {
            client_port: 55_000 + u32::from(i % 10_000),
            client_ip: vec![
                10,
                99,
                u8::try_from(i >> 8).unwrap(),
                u8::try_from(i & 0xff).unwrap(),
            ],
            ..traffic_flow(
                hot_base + u64::from(i),
                hot_base + u64::from(i) + 100,
                FlowLifecycle::Active,
            )
        })
        .collect();
    let hot_batch = TelemetryBatch {
        gateway_id: "gateway".to_owned(),
        boot_id: "boot-24h".to_owned(),
        sequence: 1,
        sent_at: hot_base + 1_000,
        flows: hot_flows,
        ..TelemetryBatch::default()
    };
    engine
        .append_batch(&hot_batch, &[], hot_batch.sent_at)
        .unwrap();

    let gw_id = engine.dictionary_id(Gateway, "gateway").unwrap();
    let mut cold_rows = Vec::with_capacity(24 * 1_500);
    for hour in 0..24u64 {
        let hour_ts = BASE + hour * HOUR;
        for idx in 0..1_500u64 {
            let ls = hour_ts + (idx * 2_000) % HOUR;
            let key = FlowSessionKey {
                gateway_id: GatewayId(gw_id),
                ip_version: IpVersion::V4,
                protocol: 6,
                client_ip: IpAddr::V4(Ipv4Addr::new(
                    10,
                    u8::try_from(hour).unwrap(),
                    u8::try_from((idx >> 8) & 0xff).unwrap(),
                    u8::try_from(idx & 0xff).unwrap(),
                )),
                client_port: u16::try_from(10_000 + (idx % 50_000)).unwrap(),
                remote_ip: IpAddr::V4(Ipv4Addr::new(
                    192,
                    0,
                    2,
                    u8::try_from((idx % 200) + 1).unwrap(),
                )),
                remote_port: 443,
                direction: Direction::Upload,
                started_at_ms: ls - 500,
            };
            cold_rows.push(ColdSessionRow {
                session_id: session_id_string(&key, "gateway"),
                gateway_id: gw_id,
                ip_version: 4,
                protocol: 6,
                client_ip: vec![
                    10,
                    u8::try_from(hour).unwrap(),
                    u8::try_from((idx >> 8) & 0xff).unwrap(),
                    u8::try_from(idx & 0xff).unwrap(),
                ],
                client_port: key.client_port,
                remote_ip: vec![192, 0, 2, u8::try_from((idx % 200) + 1).unwrap()],
                remote_port: 443,
                direction: Direction::Upload as u8,
                started_at_ms: i64::try_from(key.started_at_ms).unwrap(),
                last_seen_at_ms: i64::try_from(ls).unwrap(),
                ended_at_ms: Some(i64::try_from(ls).unwrap()),
                lifecycle: FlowLifecycle::Ended as u8,
                scope: FlowScope::Internet as u8,
                policy_boot_id: None,
                policy_flow_id: None,
                device_id: 0,
                application_id: 0,
                category_id: 0,
                organization_id: 0,
                protocol_id: 0,
                domain_id: 0,
                upload_bytes: 1_024,
                download_bytes: 2_048,
                packets: 10,
                revision: 1,
                path_type: 1,
                nat: 0,
                source_segment: "lan".to_owned(),
                destination_segment: "wan".to_owned(),
                traffic_role: String::new(),
                reason: String::new(),
                evidence_json: String::new(),
                app_conf: 0.0,
                org_conf: 0.0,
                proto_conf: 0.0,
                conf: 0.0,
                traffic_event_count: 1,
                dropped_contributions: 0,
            });
        }
    }
    crate::cold::session::sort_session_rows(&mut cold_rows);
    let archive = engine.session_archive.as_ref().unwrap();
    let gen_id = archive.pin_for_query().unwrap().map(|p| p.generation());
    archive
        .cow_replace(
            gen_id,
            &cold_rows,
            &BTreeSet::new(),
            crate::cold::manifest::SessionArchiveState {
                sessions_retained_from_ms: 0,
                through: None,
                checkpoint: None,
            },
        )
        .unwrap();

    let qe = crate::query::QueryEngine::new(crate::query::QueryLimits::default()).unwrap();
    let budget = qe.session_scan_budget();
    let w_24h = Some((BASE, hot_base + 10_000));
    let mut latencies_us = Vec::with_capacity(60);

    // First page + consecutive cursor pages descending, then middle cursor pages ascending.
    let mut cursor: Option<(i64, String)> = None;
    for _ in 0..30 {
        let start = std::time::Instant::now();
        let page = engine
            .session_page(
                &budget,
                w_24h,
                cursor.as_ref().map(|(t, id)| (*t, id.as_str())),
                true,
                50,
            )
            .unwrap();
        latencies_us.push(start.elapsed().as_micros());
        assert_eq!(page.len(), 50);
        cursor = page.last().map(|r| record_cursor(&engine, r));
    }

    let mid_row = &cold_rows[cold_rows.len() / 2];
    cursor = Some((mid_row.last_seen_at_ms, mid_row.session_id.clone()));
    for _ in 0..30 {
        let start = std::time::Instant::now();
        let page = engine
            .session_page(
                &budget,
                w_24h,
                cursor.as_ref().map(|(t, id)| (*t, id.as_str())),
                false,
                50,
            )
            .unwrap();
        latencies_us.push(start.elapsed().as_micros());
        assert_eq!(page.len(), 50);
        cursor = page.last().map(|r| record_cursor(&engine, r));
    }

    latencies_us.sort_unstable();
    let p50_ms = latencies_us[latencies_us.len() / 2] as f64 / 1_000.0;
    let p95_idx = (latencies_us.len() * 95).div_ceil(100) - 1;
    let p95_ms = latencies_us[p95_idx] as f64 / 1_000.0;
    let max_ms = *latencies_us.last().unwrap() as f64 / 1_000.0;
    eprintln!(
        "benchmark_24h_session_pagination_p95: cold_rows={} hot_rows=350 pages={} p50={:.3}ms p95={:.3}ms max={:.3}ms",
        cold_rows.len(),
        latencies_us.len(),
        p50_ms,
        p95_ms,
        max_ms
    );
    assert!(
        p95_ms <= 50.0,
        "24h session pagination P95 {p95_ms:.3}ms exceeded 50ms budget"
    );
}

#[test]
fn device_last_traffic_seen_survives_cold_eviction_windows_and_reopen_without_cold_scan() {
    let mac1 = vec![2, 0, 0, 0, 0, 0x11];
    let mac2 = vec![2, 0, 0, 0, 0, 0x22];

    // Keep a hot-only reference for comparison with the evicted engine.
    let (_hot_dir, mut hot_default) = setup();
    hot_default.set_test_hot_session_evict_enabled(false);
    let (evict_dir, mut evicted) = setup();
    if !hot_session_evict_enabled() {
        evicted.set_test_hot_session_evict_enabled(true);
    }

    let b1 = TelemetryBatch {
        gateway_id: "gateway".to_owned(),
        boot_id: "boot-dev-ts".to_owned(),
        sequence: 1,
        sent_at: BASE + 1_000,
        device_observations: vec![
            netqmon_protocol::v1::DeviceObservation {
                mac: mac1.clone(),
                ip: vec![10, 0, 0, 11],
                hostname: "dev1".into(),
                last_seen_unix_ms: BASE,
                dhcp: None,
            },
            netqmon_protocol::v1::DeviceObservation {
                mac: mac2.clone(),
                ip: vec![10, 0, 0, 12],
                hostname: "dev2".into(),
                last_seen_unix_ms: BASE,
                dhcp: None,
            },
        ],
        flows: vec![
            FlowDelta {
                client_port: 41_001,
                client_ip: vec![10, 0, 0, 11],
                client_mac: mac1.clone(),
                ..traffic_flow(BASE, BASE + 100, FlowLifecycle::Ended)
            },
            FlowDelta {
                client_port: 41_002,
                client_ip: vec![10, 0, 0, 12],
                client_mac: mac2.clone(),
                ..traffic_flow(BASE + 10, BASE + 250, FlowLifecycle::Ended)
            },
        ],
        ..TelemetryBatch::default()
    };
    hot_default.append_batch(&b1, &[], BASE + 1_000).unwrap();
    evicted.append_batch(&b1, &[], BASE + 1_000).unwrap();

    // Second batch at BASE + 10_000: d1 gets a second traffic session AND a zero-byte Ended
    // heartbeat at BASE + 50_000 (which must NOT advance device_last_traffic_seen).
    let b2 = TelemetryBatch {
        gateway_id: "gateway".to_owned(),
        boot_id: "boot-dev-ts".to_owned(),
        sequence: 2,
        sent_at: BASE + 50_000,
        flows: vec![
            FlowDelta {
                client_port: 41_003,
                client_ip: vec![10, 0, 0, 11],
                client_mac: mac1.clone(),
                ..traffic_flow(BASE + 10_000, BASE + 10_500, FlowLifecycle::Ended)
            },
            FlowDelta {
                client_port: 41_001,
                client_ip: vec![10, 0, 0, 11],
                client_mac: mac1.clone(),
                upload_bytes: 0,
                download_bytes: 0,
                packets: 0,
                lifecycle: FlowLifecycle::Ended as i32,
                first_seen_unix_ms: BASE,
                last_seen_unix_ms: BASE + 50_000,
                ..b1.flows[0].clone()
            },
        ],
        ..TelemetryBatch::default()
    };
    hot_default.append_batch(&b2, &[], BASE + 50_000).unwrap();
    evicted.append_batch(&b2, &[], BASE + 50_000).unwrap();

    let d1_evicted = evicted.device_id("gateway", &mac1).unwrap();
    let d2_evicted = evicted.device_id("gateway", &mac2).unwrap();
    let sid_d1_old = session_id_string(
        &evicted
            .projection()
            .unwrap()
            .sessions
            .keys()
            .copied()
            .find(|k| k.client_port == 41_001)
            .unwrap(),
        "gateway",
    );

    // Cool the eligible sessions while retaining their daily traffic history.
    let far_future = BASE + 10 * DAY;
    let app_policy = TrafficRetention {
        day_days: 30,
        ..POLICY
    };
    hot_default
        .maintain_traffic(far_future, app_policy)
        .unwrap();
    evicted.maintain_traffic(far_future, app_policy).unwrap();

    // Default false keeps all 3 sessions hot; explicit true evicts all 3 to cold.
    assert_eq!(hot_default.projection().unwrap().sessions.len(), 3);
    assert_eq!(evicted.projection().unwrap().sessions.len(), 0);
    assert_eq!(
        evicted.session_counts_summary().unwrap(),
        SessionCountsSummary {
            hot_len: 0,
            hot_active: 0,
            cold_total_rows: 3,
            total_sessions: 3,
        }
    );
    assert!(evicted.session_by_id(&sid_d1_old).unwrap().is_some());
    let qe = crate::query::QueryEngine::new(crate::query::QueryLimits::default()).unwrap();
    let budget = qe.session_scan_budget();
    assert_eq!(
        evicted
            .session_page(&budget, None, None, true, 10)
            .unwrap()
            .len(),
        3
    );

    // Add one live active session for d2 at far_future so both cold and hot contribute.
    let b3 = TelemetryBatch {
        gateway_id: "gateway".to_owned(),
        boot_id: "boot-dev-ts".to_owned(),
        sequence: 3,
        sent_at: far_future + 1_000,
        flows: vec![FlowDelta {
            client_port: 41_004,
            client_ip: vec![10, 0, 0, 12],
            client_mac: mac2.clone(),
            ..traffic_flow(far_future, far_future + 500, FlowLifecycle::Active)
        }],
        ..TelemetryBatch::default()
    };
    hot_default
        .append_batch(&b3, &[], far_future + 1_000)
        .unwrap();
    evicted.append_batch(&b3, &[], far_future + 1_000).unwrap();

    let assert_device_timestamps = |eng: &TrafficEngine| {
        let d1 = eng.device_id("gateway", &mac1).unwrap();
        let d2 = eng.device_id("gateway", &mac2).unwrap();
        let all = eng.device_last_traffic_seen(None).unwrap();
        assert_eq!(all.get(&d1).copied(), Some((BASE + 10_500) as i64));
        assert_eq!(all.get(&d2).copied(), Some((far_future + 500) as i64));

        // Window covering only the evicted earliest sessions [BASE, BASE + 500)
        let w_early = eng
            .device_last_traffic_seen(Some(window(BASE, BASE + 500)))
            .unwrap();
        assert_eq!(w_early.get(&d1).copied(), Some((BASE + 100) as i64));
        assert_eq!(w_early.get(&d2).copied(), Some((BASE + 250) as i64));

        // Window covering d1's second evicted session [BASE + 5_000, BASE + 20_000)
        let w_mid = eng
            .device_last_traffic_seen(Some(window(BASE + 5_000, BASE + 20_000)))
            .unwrap();
        assert_eq!(w_mid.get(&d1).copied(), Some((BASE + 10_500) as i64));
        assert!(!w_mid.contains_key(&d2));

        // Window covering only the zero-byte heartbeat [BASE + 40_000, BASE + 60_000) -> empty
        let w_zero = eng
            .device_last_traffic_seen(Some(window(BASE + 40_000, BASE + 60_000)))
            .unwrap();
        assert!(w_zero.is_empty());

        // Window covering only the hot active session [far_future, far_future + 1_000)
        let w_hot = eng
            .device_last_traffic_seen(Some(window(far_future, far_future + 1_000)))
            .unwrap();
        assert!(!w_hot.contains_key(&d1));
        assert_eq!(w_hot.get(&d2).copied(), Some((far_future + 500) as i64));
    };

    let app = hot_default
        .sessions()
        .unwrap()
        .next()
        .unwrap()
        .application_id;
    let assert_app_counts = |engine: &TrafficEngine| {
        assert_eq!(
            engine.application_client_counts(None).unwrap().get(&app),
            Some(&2)
        );
        for (from, to, expected) in [
            (BASE, BASE + 250, 1),
            (BASE, BASE + 251, 2),
            (BASE + 250, BASE + 251, 1),
            (BASE + 40_000, BASE + 60_000, 0),
            (far_future, far_future + 1_000, 1),
        ] {
            assert_eq!(
                engine
                    .application_client_count(app, Some(window(from, to)))
                    .unwrap(),
                expected
            );
        }
    };

    assert_device_timestamps(&hot_default);
    assert_device_timestamps(&evicted);
    assert_app_counts(&hot_default);
    assert_app_counts(&evicted);

    // Checkpoint and reopen: cold-evicted device timestamps survive without scanning cold Parquet.
    evicted
        .maintain_retention(far_future + 2_000, app_policy, 0)
        .unwrap();
    drop(evicted);
    let mut reopened = TrafficEngine::open(evict_dir.path()).unwrap();
    reopened.set_test_hot_session_evict_enabled(true);
    assert_eq!(
        reopened.session_counts_summary().unwrap(),
        SessionCountsSummary {
            hot_len: 1,
            hot_active: 1,
            cold_total_rows: 3,
            total_sessions: 4,
        }
    );
    assert!(reopened.session_by_id(&sid_d1_old).unwrap().is_some());
    assert_eq!(
        reopened
            .session_page(&budget, None, None, true, 10)
            .unwrap()
            .len(),
        4
    );
    assert_device_timestamps(&reopened);
    assert_app_counts(&reopened);
    let rebuilds_before_recall = reopened.app_client_rebuild_count();

    // A traffic delta for the same lifetime supersedes its old cold timestamp.
    let late_delta = TelemetryBatch {
        sequence: 4,
        sent_at: far_future + 1_500,
        flows: vec![FlowDelta {
            last_seen_unix_ms: far_future + 1_500,
            ..b1.flows[1].clone()
        }],
        ..b3
    };
    reopened
        .append_batch(&late_delta, &[], far_future + 1_500)
        .unwrap();
    assert_eq!(
        reopened
            .application_client_count(app, Some(window(BASE + 250, BASE + 251)))
            .unwrap(),
        0
    );
    assert_eq!(
        reopened.app_client_rebuild_count(),
        rebuilds_before_recall,
        "a recall must be shadowed by the hot filter without rebuilding the cold cache"
    );
    reopened
        .maintain_traffic(far_future + 2_000, POLICY)
        .unwrap();
    assert_eq!(reopened.application_client_count(app, None).unwrap(), 1);

    // Verify DeviceLastTrafficSummary bounding evicts oldest entries cleanly.
    let mut summary = DeviceLastTrafficSummary::default();
    summary.max_per_device = 2;
    summary.max_total_entries = 3;
    summary.record(d1_evicted, 100);
    summary.record(d1_evicted, 200);
    summary.record(d1_evicted, 300);
    assert_eq!(
        summary.entries[&d1_evicted]
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        vec![200, 300]
    );
    summary.record(d2_evicted, 250);
    summary.record(d2_evicted, 350);
    assert_eq!(summary.order.len(), 3);
    assert!(
        !summary
            .entries
            .get(&d1_evicted)
            .is_some_and(|s| s.contains(&200))
    );
}

#[test]
fn hot_session_budget_setter_supports_zero_unlimited_high_and_default_4mib() {
    // 1) Default production hot session budget remains 4 MiB.
    assert_eq!(DEFAULT_HOT_SESSION_BUDGET, 4 * 1024 * 1024);

    let (_dir, mut engine) = setup();
    engine.set_test_hot_session_evict_enabled(true);
    assert_eq!(
        engine.hot_session_max_bytes().unwrap(),
        DEFAULT_HOT_SESSION_BUDGET
    );

    // 2) Setting 0 enforces immediate pre-write rejection without touching journal.
    engine.set_test_hot_session_max_bytes(0);
    let b1 = batch(1, BASE, 100);
    let err = engine.append_batch(&b1, &[], BASE).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::StorageFull);
    assert!(err.to_string().contains("CapacityExhausted"));
    assert_eq!(engine.ingest.acknowledged_through(), None);

    // 3) Setting u64::MAX (unlimited) allows large single batches and 16 MiB payloads.
    engine.set_test_hot_session_max_bytes(u64::MAX);
    let mut big_payload = batch(1, BASE, 100);
    big_payload.flows[0].source_segment = "x".repeat(16 * 1024 * 1024);
    assert_eq!(
        engine.append_batch(&big_payload, &[], BASE).unwrap(),
        PersistDisposition::Accepted
    );

    // 4) Setting a high value (64 MiB) also allows large batches of new sessions.
    engine.set_test_hot_session_max_bytes(64 * 1024 * 1024);
    let many_flows: Vec<FlowDelta> = (0..5_000u32)
        .map(|i| FlowDelta {
            client_port: 20_000 + (i % 40_000),
            client_ip: vec![
                10,
                2,
                u8::try_from(i >> 8).unwrap(),
                u8::try_from(i & 0xff).unwrap(),
            ],
            ..traffic_flow(BASE + 1_000, BASE + 1_500, FlowLifecycle::Ended)
        })
        .collect();
    let many_batch = TelemetryBatch {
        gateway_id: "gateway".to_owned(),
        boot_id: "boot-budget".to_owned(),
        sequence: 2,
        sent_at: BASE + 1_000,
        flows: many_flows,
        ..TelemetryBatch::default()
    };
    assert_eq!(
        engine.append_batch(&many_batch, &[], BASE + 1_000).unwrap(),
        PersistDisposition::Accepted
    );

    // 5) Restoring 4 MiB default rejects an un-evictable batch that exceeds 4 MiB.
    engine.set_test_hot_session_max_bytes(DEFAULT_HOT_SESSION_BUDGET);
    let ack_before = engine.ingest.acknowledged_through();
    let mut over_4mib = batch(3, BASE + 2_000, 100);
    over_4mib.flows[0].client_port = 55_555;
    over_4mib.flows[0].source_segment = "y".repeat(5 * 1024 * 1024);
    let err = engine
        .append_batch(&over_4mib, &[], BASE + 2_000)
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::StorageFull);
    assert!(err.to_string().contains("CapacityExhausted"));
    assert_eq!(engine.ingest.acknowledged_through(), ack_before);
}

#[test]
fn maintain_retention_post_commit_faults_preserve_projection_and_retry_in_same_process() {
    let make_flow = |port: u16, ts: u64, upload: u64| FlowDelta {
        client_port: u32::from(port),
        upload_bytes: upload,
        download_bytes: upload * 2,
        packets: 10,
        ..traffic_flow(ts.saturating_sub(1_000), ts, FlowLifecycle::Ended)
    };
    let find_id = |engine: &TrafficEngine, port: u16| {
        let fact = engine
            .sessions()
            .unwrap()
            .find(|s| s.key.client_port == port)
            .unwrap();
        session_id_string(&fact.key, "gateway")
    };

    // 1) Sessions manifest commits (30 -> 1), then traffic checkpoint fails:
    //    PostCommit error, projection stays intact, watermark advances, same-process retry succeeds.
    {
        let (_dir, mut engine) = setup();
        let now = BASE + 20 * DAY;
        let old_ts = now - 10 * DAY;
        let recent_ts = now - 2 * HOUR;
        let b1 = TelemetryBatch {
            gateway_id: "gateway".to_owned(),
            boot_id: "boot-post-1".to_owned(),
            sequence: 1,
            sent_at: now - 120_000,
            flows: vec![
                make_flow(41_001, old_ts, 1_100),
                make_flow(41_002, recent_ts, 2_200),
            ],
            ..TelemetryBatch::default()
        };
        engine.append_batch(&b1, &[], now - 120_000).unwrap();
        let id_old = find_id(&engine, 41_001);
        let id_recent = find_id(&engine, 41_002);
        engine.maintain_retention_detailed(now, POLICY, 30).unwrap();
        let b2 = TelemetryBatch {
            gateway_id: "gateway".to_owned(),
            boot_id: "boot-post-1b".to_owned(),
            sequence: 2,
            sent_at: now,
            flows: vec![make_flow(41_003, now - 5 * DAY, 1_300)],
            ..TelemetryBatch::default()
        };
        engine.append_batch(&b2, &[], now).unwrap();

        let next_gen = engine.test_next_archive_generation().unwrap();
        let blocker = engine
            .test_archive_dir()
            .join(format!("manifest-{next_gen}.json.tmp"));
        fs::create_dir(&blocker).unwrap();

        let err = engine
            .maintain_retention_detailed(now, POLICY, 1)
            .unwrap_err();
        assert_eq!(err.stage, RetentionCommitStage::PostCommit);
        assert!(engine.last_retention_error_was_post_commit());
        assert!(engine.test_has_projection());
        assert!(
            engine.test_sessions_retained_from_ms().unwrap() >= i64::try_from(now - DAY).unwrap()
        );
        assert!(engine.session_by_id(&id_old).unwrap().is_none());
        assert!(engine.session_by_id(&id_recent).unwrap().is_some());

        fs::remove_dir(blocker).unwrap();
        engine.maintain_retention_detailed(now, POLICY, 1).unwrap();
        assert!(!engine.last_retention_error_was_post_commit());
        assert!(engine.session_by_id(&id_old).unwrap().is_none());
        assert!(engine.session_by_id(&id_recent).unwrap().is_some());
    }

    // 2) Writes between failed rotations must be checkpointed before publishing a new base.
    {
        let (dir, mut engine) = setup();
        let now = BASE + 20 * DAY;
        let old_ts = now - 10 * DAY;
        let recent_ts = now - 2 * HOUR;
        let b1 = TelemetryBatch {
            gateway_id: "gateway".to_owned(),
            boot_id: "boot-post-2".to_owned(),
            sequence: 1,
            sent_at: now - 120_000,
            flows: vec![
                make_flow(42_001, old_ts, 3_100),
                make_flow(42_002, recent_ts, 4_200),
            ],
            ..TelemetryBatch::default()
        };
        engine.append_batch(&b1, &[], now - 120_000).unwrap();
        let id_recent = find_id(&engine, 42_002);
        engine.maintain_retention_detailed(now, POLICY, 30).unwrap();
        let b2 = TelemetryBatch {
            gateway_id: "gateway".to_owned(),
            boot_id: "boot-post-2b".to_owned(),
            sequence: 2,
            sent_at: now,
            flows: vec![make_flow(42_003, now - 5 * DAY, 3_300)],
            ..TelemetryBatch::default()
        };
        engine.append_batch(&b2, &[], now).unwrap();

        let next_seq = engine.test_next_ingest_seq();
        let blocker = engine
            .test_ingest_dir()
            .join(format!("ingest-base-{next_seq}.json.tmp"));
        fs::create_dir(&blocker).unwrap();
        engine.test_force_rotate_once();

        let err = engine
            .maintain_retention_detailed(now, POLICY, 1)
            .unwrap_err();
        assert_eq!(err.stage, RetentionCommitStage::PostCommit);
        assert!(engine.last_retention_error_was_post_commit());
        assert!(engine.test_has_projection());
        assert!(engine.ingest.base_through().is_none());

        fs::remove_dir(blocker).unwrap();
        let checkpoint_before = TrafficEngine::checkpoint_through(&engine.archive).unwrap();
        let layout_before = engine.projection().unwrap().traffic.layout;
        append(&mut engine, 3, now - HOUR, 1_500);
        let latest = engine.ingest.acknowledged_through();
        assert!(latest > checkpoint_before);
        let next_gen = engine.test_next_archive_generation().unwrap();
        let checkpoint_blocker = engine
            .test_archive_dir()
            .join(format!("manifest-{next_gen}.json.tmp"));
        let next_seq = engine.test_next_ingest_seq();
        let base = engine
            .test_ingest_dir()
            .join(format!("ingest-base-{next_seq}.json"));
        fs::create_dir(&checkpoint_blocker).unwrap();
        let err = engine
            .maintain_retention_detailed(now, POLICY, 1)
            .unwrap_err();
        assert_eq!(err.stage, RetentionCommitStage::PostCommit);
        assert!(engine.last_retention_error_was_post_commit());
        assert!(engine.pending_retention_rotate);
        assert!(!base.exists());
        assert_eq!(
            TrafficEngine::checkpoint_through(&engine.archive).unwrap(),
            checkpoint_before
        );

        fs::remove_dir(checkpoint_blocker).unwrap();
        let rotation_blocker = base.with_extension("json.tmp");
        fs::create_dir(&rotation_blocker).unwrap();
        let err = engine
            .maintain_retention_detailed(now, POLICY, 1)
            .unwrap_err();
        assert_eq!(err.stage, RetentionCommitStage::PostCommit);
        assert!(engine.last_retention_error_was_post_commit());
        assert!(engine.pending_retention_rotate);
        assert!(!base.exists());
        assert_eq!(
            TrafficEngine::checkpoint_through(&engine.archive).unwrap(),
            latest
        );
        assert_eq!(engine.projection().unwrap().traffic.layout, layout_before);

        fs::remove_dir(rotation_blocker).unwrap();
        engine.maintain_retention_detailed(now, POLICY, 1).unwrap();
        assert_eq!(engine.ingest.base_through(), latest);
        assert!(engine.session_by_id(&id_recent).unwrap().is_some());
        let counts = engine.session_counts_summary().unwrap();
        drop(engine);
        let reopened = TrafficEngine::open(dir.path()).unwrap();
        assert_eq!(reopened.ingest.base_through(), latest);
        assert_eq!(reopened.session_counts_summary().unwrap(), counts);
        assert!(reopened.session_by_id(&id_recent).unwrap().is_some());
    }

    // 3) Sessions manifest + traffic checkpoint + rotate commit, then reclaim fails:
    //    PostCommit error, projection stays intact, same-process retry completes reclaim.
    {
        let (_dir, mut engine) = setup();
        let now = BASE + 20 * DAY;
        let old_ts = now - 10 * DAY;
        let recent_ts = now - 2 * HOUR;
        let b1 = TelemetryBatch {
            gateway_id: "gateway".to_owned(),
            boot_id: "boot-post-3".to_owned(),
            sequence: 1,
            sent_at: now - 120_000,
            flows: vec![
                make_flow(43_001, old_ts, 5_100),
                make_flow(43_002, recent_ts, 6_200),
            ],
            ..TelemetryBatch::default()
        };
        engine.append_batch(&b1, &[], now - 120_000).unwrap();
        let id_recent = find_id(&engine, 43_002);
        engine.maintain_retention_detailed(now, POLICY, 30).unwrap();
        let b2 = TelemetryBatch {
            gateway_id: "gateway".to_owned(),
            boot_id: "boot-post-3b".to_owned(),
            sequence: 2,
            sent_at: now,
            flows: vec![make_flow(43_003, now - 5 * DAY, 5_300)],
            ..TelemetryBatch::default()
        };
        engine.append_batch(&b2, &[], now).unwrap();

        let blocker = engine
            .test_ingest_dir()
            .join("projection-999999.json.zst.tmp");
        fs::create_dir(&blocker).unwrap();

        let err = engine
            .maintain_retention_detailed(now, POLICY, 1)
            .unwrap_err();
        assert_eq!(err.stage, RetentionCommitStage::PostCommit);
        assert!(engine.test_has_projection());
        assert!(engine.session_by_id(&id_recent).unwrap().is_some());

        fs::remove_dir(blocker).unwrap();
        engine.maintain_retention_detailed(now, POLICY, 1).unwrap();
        assert!(engine.session_by_id(&id_recent).unwrap().is_some());
    }

    // 4) Pre-commit failure (sessions manifest blocked):
    //    PreCommit error, watermark unchanged, old session stays visible, retry succeeds.
    {
        let (_dir, mut engine) = setup();
        let now = BASE + 20 * DAY;
        let old_ts = now - 10 * DAY;
        let recent_ts = now - 2 * HOUR;
        let b1 = TelemetryBatch {
            gateway_id: "gateway".to_owned(),
            boot_id: "boot-pre-4".to_owned(),
            sequence: 1,
            sent_at: now - 120_000,
            flows: vec![
                make_flow(44_001, old_ts, 7_100),
                make_flow(44_002, recent_ts, 8_200),
            ],
            ..TelemetryBatch::default()
        };
        engine.append_batch(&b1, &[], now - 120_000).unwrap();
        let id_old = find_id(&engine, 44_001);
        engine.maintain_retention_detailed(now, POLICY, 30).unwrap();
        let wm_before = engine.test_sessions_retained_from_ms().unwrap();

        let next_session_gen = engine.test_next_session_generation().unwrap().unwrap();
        let blocker = engine
            .test_session_archive_dir()
            .unwrap()
            .join(format!("manifest-{next_session_gen}.json.tmp"));
        fs::create_dir(&blocker).unwrap();

        let err = engine
            .maintain_retention_detailed(now, POLICY, 1)
            .unwrap_err();
        assert_eq!(err.stage, RetentionCommitStage::PreCommit);
        assert!(!engine.last_retention_error_was_post_commit());
        assert!(engine.test_has_projection());
        assert_eq!(engine.test_sessions_retained_from_ms().unwrap(), wm_before);
        assert!(engine.session_by_id(&id_old).unwrap().is_some());

        fs::remove_dir(blocker).unwrap();
        engine.maintain_retention_detailed(now, POLICY, 1).unwrap();
        assert!(engine.session_by_id(&id_old).unwrap().is_none());
    }
}

#[test]
fn retention_without_cold_sessions_preserves_visibility_until_manifest_rename() {
    const CHILD: &str = "NETQMON_TEST_RETENTION_WITHOUT_COLD_SESSIONS";
    if std::env::var_os(CHILD).is_none() {
        let module = module_path!().split_once("::").unwrap().1;
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("{module}::retention_without_cold_sessions_preserves_visibility_until_manifest_rename")])
            .env(CHILD, "1")
            .env("NETQMON_COLD_SESSIONS", "false")
            .output()
            .unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    let (dir, mut engine) = setup();
    assert!(engine.session_archive.is_none());
    let now = BASE + 10 * DAY;
    append(&mut engine, 1, BASE, 100);
    let key = engine.sessions().unwrap().next().unwrap().key;
    let id = session_id_string(&key, "gateway");
    assert!(engine.archive.snapshot().unwrap().is_none());

    // The first publication has no previous checkpoint to compare against.
    crate::manifest::FAIL_NEXT_MANIFEST_SYNC.set(true);
    let err = engine
        .maintain_retention_detailed(now, POLICY, 30)
        .unwrap_err();
    assert_eq!(err.stage, RetentionCommitStage::PostCommit);
    assert!(crate::manifest::was_renamed(
        engine.archive.directory(),
        &err.error
    ));
    assert!(engine.pending_retention_manifest_sync);
    engine.maintain_retention_detailed(now, POLICY, 30).unwrap();
    assert!(!engine.pending_retention_manifest_sync);
    let counts = engine.session_counts_summary().unwrap();
    let unique = engine.unique_session_count(ALL).unwrap();
    let projection = engine.projection().unwrap();
    let summaries = serde_json::to_value(&projection.summaries).unwrap();
    let last_seen_index = projection.sessions_by_last_seen.clone();
    let remote_ip_index = projection.sessions_by_remote_ip.clone();
    assert_eq!(unique, 1);
    let next_gen = engine.test_next_archive_generation().unwrap();
    let blocker = engine
        .test_archive_dir()
        .join(format!("manifest-{next_gen}.json.tmp"));
    fs::create_dir(&blocker).unwrap();
    let err = engine
        .maintain_retention_detailed(now, POLICY, 1)
        .unwrap_err();
    assert_eq!(err.stage, RetentionCommitStage::PreCommit);
    assert!(!engine.last_retention_error_was_post_commit());
    assert!(engine.session_by_id(&id).unwrap().is_some());
    assert_eq!(engine.sessions().unwrap().count(), 1);
    assert_eq!(engine.session_counts_summary().unwrap(), counts);
    assert_eq!(engine.unique_session_count(ALL).unwrap(), unique);
    let projection = engine.projection().unwrap();
    assert_eq!(
        serde_json::to_value(&projection.summaries).unwrap(),
        summaries
    );
    assert_eq!(projection.sessions_by_last_seen, last_seen_index);
    assert_eq!(projection.sessions_by_remote_ip, remote_ip_index);

    fs::remove_dir(blocker).unwrap();
    drop(engine);
    let mut engine = TrafficEngine::open(dir.path()).unwrap();
    assert!(engine.session_by_id(&id).unwrap().is_some());
    assert_eq!(engine.session_counts_summary().unwrap(), counts);
    assert_eq!(engine.unique_session_count(ALL).unwrap(), unique);

    crate::manifest::FAIL_NEXT_MANIFEST_SYNC.set(true);
    let err = engine
        .maintain_retention_detailed(now, POLICY, 1)
        .unwrap_err();
    assert_eq!(err.stage, RetentionCommitStage::PostCommit);
    assert!(engine.pending_retention_manifest_sync);
    assert!(engine.session_by_id(&id).unwrap().is_none());
    assert_eq!(engine.unique_session_count(ALL).unwrap(), 0);
    engine.maintain_retention_detailed(now, POLICY, 1).unwrap();
    assert!(!engine.pending_retention_manifest_sync);
    drop(engine);
    let reopened = TrafficEngine::open(dir.path()).unwrap();
    assert!(reopened.session_by_id(&id).unwrap().is_none());
    assert_eq!(reopened.unique_session_count(ALL).unwrap(), 0);
}

#[test]
fn dictionary_tombstones_survive_reopen() {
    let (dir, mut engine) = setup();
    let mut old = batch(1, BASE, 10);
    old.flows[0].policy_flow_id = "expired-policy".to_owned();
    engine.append_batch(&old, &[], BASE).unwrap();
    let now = BASE + 2 * DAY;
    let recent = batch(2, now - 1_000, 20);
    engine.append_batch(&recent, &[], now - 1_000).unwrap();
    engine.maintain_retention(now, POLICY, 1).unwrap();
    let kind = crate::dictionary::DictionaryKind::PolicyFlow;
    assert!(engine.dictionary_id(kind, "expired-policy").is_none());
    drop(engine);
    let reopened = TrafficEngine::open(dir.path()).unwrap();
    assert!(reopened.dictionary_id(kind, "expired-policy").is_none());
}

#[test]
fn dictionary_tombstones_allow_reinterning_after_reopen() {
    let (dir, mut engine) = setup();
    let mut old = batch(1, BASE, 10);
    old.flows[0].policy_flow_id = "reused-policy".to_owned();
    engine.append_batch(&old, &[], BASE).unwrap();
    let now = BASE + 2 * DAY;
    let recent = batch(2, now - 1_000, 20);
    engine.append_batch(&recent, &[], now - 1_000).unwrap();
    engine.maintain_retention(now, POLICY, 1).unwrap();
    let kind = crate::dictionary::DictionaryKind::PolicyFlow;
    assert!(engine.dictionary_id(kind, "reused-policy").is_none());

    let mut reused = batch(3, now, 30);
    reused.flows[0].policy_flow_id = "reused-policy".to_owned();
    engine.append_batch(&reused, &[], now).unwrap();
    drop(engine);

    let reopened = TrafficEngine::open(dir.path()).unwrap();
    assert!(reopened.dictionary_id(kind, "reused-policy").is_some());
}
