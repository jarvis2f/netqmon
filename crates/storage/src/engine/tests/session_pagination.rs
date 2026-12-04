use super::*;

#[test]
fn session_page_merges_hot_and_cold_with_hot_first_dedup_and_bidirectional_pagination() {
    let (_dir, mut engine) = setup();

    // 4 older sessions that will cool into sessions-archive, plus 1 that stays
    // in both cold and hot (updated in hot after archiving -> hot must win!).
    // Include ties at the exact same last_seen_at_ms across cold and hot.
    let cooled_a = FlowDelta {
        client_port: 20_001,
        upload_bytes: 100,
        ..traffic_flow(BASE, BASE + 100, FlowLifecycle::Ended)
    };
    let cooled_tie_1 = FlowDelta {
        client_port: 20_002,
        upload_bytes: 200,
        ..traffic_flow(BASE, BASE + 200, FlowLifecycle::Ended)
    };
    let cooled_tie_2 = FlowDelta {
        client_port: 20_004,
        upload_bytes: 300,
        ..traffic_flow(BASE, BASE + 200, FlowLifecycle::Ended)
    };
    let overlap_cold = FlowDelta {
        client_port: 20_003,
        upload_bytes: 400,
        ..traffic_flow(BASE + 10, BASE + 200, FlowLifecycle::Ended)
    };
    let cooled_later = FlowDelta {
        client_port: 20_005,
        upload_bytes: 500,
        ..traffic_flow(BASE + 20, BASE + 350, FlowLifecycle::Ended)
    };

    let batch1 = TelemetryBatch {
        gateway_id: "gateway".to_owned(),
        boot_id: "boot-1".to_owned(),
        sequence: 1,
        sent_at: BASE + 400,
        flows: vec![
            cooled_a,
            cooled_tie_1,
            cooled_tie_2,
            overlap_cold.clone(),
            cooled_later,
        ],
        ..TelemetryBatch::default()
    };
    assert_eq!(
        engine.append_batch(&batch1, &[], BASE + 400).unwrap(),
        PersistDisposition::Accepted
    );

    // Maintain at BASE + HOUR so all 5 ended sessions are archived into cold
    // and evicted from hot, keeping 1 active anchor session hot.
    let hot_anchor_time = BASE + HOUR;
    let hot_top = FlowDelta {
        client_port: 20_008,
        upload_bytes: 800,
        ..traffic_flow(
            hot_anchor_time - 1_000,
            hot_anchor_time,
            FlowLifecycle::Active,
        )
    };
    let batch2 = TelemetryBatch {
        gateway_id: "gateway".to_owned(),
        boot_id: "boot-1".to_owned(),
        sequence: 2,
        sent_at: hot_anchor_time,
        flows: vec![hot_top],
        ..TelemetryBatch::default()
    };
    assert_eq!(
        engine.append_batch(&batch2, &[], hot_anchor_time).unwrap(),
        PersistDisposition::Accepted
    );

    engine.projection.as_mut().unwrap().max_sessions = 1;
    engine
        .maintain_retention(hot_anchor_time, POLICY, 7)
        .unwrap();

    // Now add hot sessions tying cold timestamps (BASE+200, BASE+300) and re-touch
    // `overlap_cold` (client_port 20_003) in hot with new traffic and a newer last_seen
    // (BASE + 300), so it exists in BOTH cold and hot!
    let hot_tie = FlowDelta {
        client_port: 20_006,
        upload_bytes: 600,
        ..traffic_flow(BASE + 5, BASE + 200, FlowLifecycle::Active)
    };
    let hot_mid = FlowDelta {
        client_port: 20_007,
        upload_bytes: 700,
        ..traffic_flow(BASE + 15, BASE + 300, FlowLifecycle::Active)
    };
    let overlap_hot_update = FlowDelta {
        client_port: 20_003,
        upload_bytes: 999,
        ..traffic_flow(BASE + 10, BASE + 300, FlowLifecycle::Ended)
    };
    let batch3 = TelemetryBatch {
        gateway_id: "gateway".to_owned(),
        boot_id: "boot-1".to_owned(),
        sequence: 3,
        sent_at: hot_anchor_time + 10,
        flows: vec![hot_tie, hot_mid, overlap_hot_update],
        ..TelemetryBatch::default()
    };
    assert_eq!(
        engine
            .append_batch(&batch3, &[], hot_anchor_time + 10)
            .unwrap(),
        PersistDisposition::Accepted
    );

    let overlap_id = {
        let s = engine
            .projection()
            .unwrap()
            .sessions
            .values()
            .find(|s| s.fact.key.client_port == 20_003)
            .unwrap();
        s.session_id(&engine.ingest).unwrap()
    };
    assert!(
        engine
            .session_archive
            .as_ref()
            .unwrap()
            .lookup_session(&overlap_id)
            .unwrap()
            .is_some(),
        "overlap session must still exist in cold archive"
    );

    // Expected deduplicated logical sessions (8 total: 4 cold-only + 4 hot including overlap):
    // (BASE + 100, 20_001) - cold
    // (BASE + 200, 20_002) - cold
    // (BASE + 200, 20_004) - cold
    // (BASE + 200, 20_006) - hot
    // (BASE + 300, 20_003) - hot (deduped! cold copy at BASE+200 must NOT appear; upload_bytes=400+999=1399)
    // (BASE + 300, 20_007) - hot
    // (BASE + 350, 20_005) - cold
    // (hot_anchor_time, 20_008) - hot
    let query_engine =
        crate::query::QueryEngine::new(crate::query::QueryLimits::default()).unwrap();
    let budget = query_engine.session_scan_budget();

    // Paginate forward in pages of 2 across hot/cold boundaries.
    let mut asc_all = Vec::new();
    let mut cursor: Option<(i64, String)> = None;
    loop {
        let page = engine
            .session_page(
                &budget,
                None,
                cursor.as_ref().map(|(t, id)| (*t, id.as_str())),
                false,
                2,
            )
            .unwrap();
        if page.is_empty() {
            break;
        }
        assert!(page.len() <= 2);
        cursor = Some(record_cursor(&engine, page.last().unwrap()));
        asc_all.extend(page);
    }

    assert_eq!(asc_all.len(), 8);
    let asc_keys: Vec<(u64, u16)> = asc_all
        .iter()
        .map(|r| (r.fact.last_seen_at_ms, r.fact.key.client_port))
        .collect();
    assert_eq!(
        asc_keys,
        vec![
            (BASE + 100, 20_001),
            (BASE + 200, 20_002),
            (BASE + 200, 20_004),
            (BASE + 200, 20_006),
            (BASE + 300, 20_003),
            (BASE + 300, 20_007),
            (BASE + 350, 20_005),
            (hot_anchor_time, 20_008),
        ]
    );
    // Hot-first verification for the overlapped session (20_003):
    let overlap_rec = asc_all
        .iter()
        .find(|r| r.fact.key.client_port == 20_003)
        .unwrap();
    assert_eq!(overlap_rec.fact.upload_bytes, 1_399);
    assert!(overlap_rec.contributions.is_some());

    // Paginate backward in pages of 3: timestamps descending, same-timestamp IDs ascending.
    let mut desc_all = Vec::new();
    let mut desc_cursor: Option<(i64, String)> = None;
    loop {
        let page = engine
            .session_page(
                &budget,
                None,
                desc_cursor.as_ref().map(|(t, id)| (*t, id.as_str())),
                true,
                3,
            )
            .unwrap();
        if page.is_empty() {
            break;
        }
        assert!(page.len() <= 3);
        desc_cursor = Some(record_cursor(&engine, page.last().unwrap()));
        desc_all.extend(page);
    }

    assert_eq!(desc_all.len(), 8);
    let desc_keys: Vec<(u64, u16)> = desc_all
        .iter()
        .map(|r| (r.fact.last_seen_at_ms, r.fact.key.client_port))
        .collect();
    assert_eq!(
        desc_keys,
        vec![
            (hot_anchor_time, 20_008),
            (BASE + 350, 20_005),
            (BASE + 300, 20_003),
            (BASE + 300, 20_007),
            (BASE + 200, 20_002),
            (BASE + 200, 20_004),
            (BASE + 200, 20_006),
            (BASE + 100, 20_001),
        ]
    );
}

#[test]
fn session_page_handles_window_cursor_boundaries_and_empty_pages() {
    let (_dir, mut engine) = setup();

    // 3 sessions at BASE+100, BASE+200, BASE+300 (first 2 archived to cold, 3rd kept hot).
    let f1 = FlowDelta {
        client_port: 21_001,
        ..traffic_flow(BASE, BASE + 100, FlowLifecycle::Ended)
    };
    let f2 = FlowDelta {
        client_port: 21_002,
        ..traffic_flow(BASE + 10, BASE + 200, FlowLifecycle::Ended)
    };
    let f3 = FlowDelta {
        client_port: 21_003,
        ..traffic_flow(BASE + HOUR - 500, BASE + HOUR, FlowLifecycle::Active)
    };
    let batch = TelemetryBatch {
        gateway_id: "gateway".to_owned(),
        boot_id: "boot".to_owned(),
        sequence: 1,
        sent_at: BASE + HOUR,
        flows: vec![f1, f2, f3],
        ..TelemetryBatch::default()
    };
    assert_eq!(
        engine.append_batch(&batch, &[], BASE + HOUR).unwrap(),
        PersistDisposition::Accepted
    );
    engine.projection.as_mut().unwrap().max_sessions = 1;
    engine.maintain_retention(BASE + HOUR, POLICY, 7).unwrap();

    let qe = crate::query::QueryEngine::new(crate::query::QueryLimits::default()).unwrap();
    let budget = qe.session_scan_budget();

    // limit = 0 and inverted/empty windows return empty.
    assert!(
        engine
            .session_page(&budget, None, None, false, 0)
            .unwrap()
            .is_empty()
    );
    assert!(
        engine
            .session_page(&budget, Some((BASE + 200, BASE + 200)), None, false, 10)
            .unwrap()
            .is_empty()
    );
    assert!(
        engine
            .session_page(&budget, Some((BASE + 300, BASE + 200)), None, true, 10)
            .unwrap()
            .is_empty()
    );

    // Half-open window [BASE+100, BASE+200) includes BASE+100 and excludes BASE+200.
    let w_page = engine
        .session_page(&budget, Some((BASE + 100, BASE + 200)), None, false, 10)
        .unwrap();
    assert_eq!(w_page.len(), 1);
    assert_eq!(w_page[0].fact.key.client_port, 21_001);

    // Cursor before window start (ascending) still starts from window start.
    let before_win = engine
        .session_page(
            &budget,
            Some((BASE + 200, BASE + HOUR + 1)),
            Some((i64::try_from(BASE).unwrap(), "zzz")),
            false,
            10,
        )
        .unwrap();
    assert_eq!(
        before_win
            .iter()
            .map(|r| r.fact.key.client_port)
            .collect::<Vec<_>>(),
        vec![21_002, 21_003]
    );

    // Cursor after window end (descending) starts from window end.
    let after_win_desc = engine
        .session_page(
            &budget,
            Some((BASE + 100, BASE + 201)),
            Some((i64::try_from(BASE + HOUR + 10).unwrap(), "aaa")),
            true,
            10,
        )
        .unwrap();
    assert_eq!(
        after_win_desc
            .iter()
            .map(|r| r.fact.key.client_port)
            .collect::<Vec<_>>(),
        vec![21_002, 21_001]
    );

    // Cursor past the trailing boundary returns empty.
    assert!(
        engine
            .session_page(
                &budget,
                Some((BASE + 100, BASE + 200)),
                Some((i64::try_from(BASE + 200).unwrap(), "")),
                false,
                10,
            )
            .unwrap()
            .is_empty()
    );
    assert!(
        engine
            .session_page(
                &budget,
                Some((BASE + 100, BASE + 200)),
                Some((i64::try_from(BASE + 99).unwrap(), "")),
                true,
                10,
            )
            .unwrap()
            .is_empty()
    );

    // Exact last item cursor returns empty page.
    let all = engine.session_page(&budget, None, None, false, 10).unwrap();
    let last_cur = record_cursor(&engine, all.last().unwrap());
    assert!(
        engine
            .session_page(
                &budget,
                None,
                Some((last_cur.0, last_cur.1.as_str())),
                false,
                10,
            )
            .unwrap()
            .is_empty()
    );

    // Advancing cold retention hides expired cold sessions even if window covers them.
    let later = BASE + 2 * DAY;
    let keep_hot = FlowDelta {
        client_port: 21_003,
        ..traffic_flow(BASE + HOUR - 500, later, FlowLifecycle::Active)
    };
    let batch_keep = TelemetryBatch {
        gateway_id: "gateway".to_owned(),
        boot_id: "boot".to_owned(),
        sequence: 2,
        sent_at: later,
        flows: vec![keep_hot],
        ..TelemetryBatch::default()
    };
    assert_eq!(
        engine.append_batch(&batch_keep, &[], later).unwrap(),
        PersistDisposition::Accepted
    );
    engine.maintain_retention(later, POLICY, 1).unwrap();
    let after_ret = engine.session_page(&budget, None, None, false, 10).unwrap();
    assert_eq!(
        after_ret
            .iter()
            .map(|r| r.fact.key.client_port)
            .collect::<Vec<_>>(),
        vec![21_003]
    );
}

#[test]
fn session_page_prunes_row_groups_and_uses_sidx_without_decoding_unhit_groups() {
    let (_dir, mut engine) = setup();

    // Intern "gateway" via one live hot session at BASE + 2 * HOUR.
    append_flow(
        &mut engine,
        1,
        BASE + 2 * HOUR,
        traffic_flow(
            BASE + 2 * HOUR - 500,
            BASE + 2 * HOUR,
            FlowLifecycle::Active,
        ),
    );
    let gw_id = engine
        .dictionary_id(DictionaryKind::Gateway, "gateway")
        .unwrap();

    // Build 16,420 cold rows across 2 row groups (16,384 + 36):
    // - RG 0 (0..16,384): first 16,000 rows have increasing last_seen BASE..BASE+15_999,
    //   and last 384 rows share exact timestamp BASE + 20_000.
    // - RG 1 (16,384..16,420): all 36 rows share the same timestamp BASE + 20_000.
    let tie_ts = i64::try_from(BASE + 20_000).unwrap();
    let mut cold_rows = Vec::with_capacity(16_420);
    for i in 0..16_420u64 {
        let last_seen = if i < 16_000 {
            i64::try_from(BASE + i).unwrap()
        } else {
            tie_ts
        };
        let key = FlowSessionKey {
            gateway_id: GatewayId(gw_id),
            ip_version: IpVersion::V4,
            protocol: 6,
            client_ip: IpAddr::V4(Ipv4Addr::new(
                10,
                1,
                u8::try_from((i >> 8) & 0xff).unwrap(),
                u8::try_from(i & 0xff).unwrap(),
            )),
            client_port: u16::try_from(30_000 + (i % 20_000)).unwrap(),
            remote_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            remote_port: 443,
            direction: Direction::Upload,
            started_at_ms: BASE + i,
        };
        let sid = session_id_string(&key, "gateway");
        cold_rows.push(crate::cold::session::ColdSessionRow {
            session_id: sid,
            gateway_id: gw_id,
            ip_version: 4,
            protocol: 6,
            client_ip: vec![
                10,
                1,
                u8::try_from((i >> 8) & 0xff).unwrap(),
                u8::try_from(i & 0xff).unwrap(),
            ],
            client_port: key.client_port,
            remote_ip: vec![192, 0, 2, 10],
            remote_port: 443,
            direction: Direction::Upload as u8,
            started_at_ms: i64::try_from(key.started_at_ms).unwrap(),
            last_seen_at_ms: last_seen,
            ended_at_ms: Some(last_seen),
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
            upload_bytes: 128,
            download_bytes: 256,
            packets: 2,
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
    crate::cold::session::sort_session_rows(&mut cold_rows);

    let archive = engine.session_archive.as_ref().unwrap();
    let generation = archive.pin_for_query().unwrap().map(|p| p.generation());
    archive
        .cow_replace(
            generation,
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

    // 1) Ascending cursor at row 16,389 (inside RG 1 where all rows have last_seen == tie_ts).
    // Even though RG 0 also has max_last_seen == tie_ts, `.sidx` locates row 16,389 in RG 1,
    // pruning RG 0 completely and skipping offsets 0..=5 in RG 1!
    let probe_row = &cold_rows[16_389];
    assert_eq!(probe_row.last_seen_at_ms, tie_ts);
    let (page, stats) = engine
        .session_page_with_stats(
            &budget,
            Some((BASE, BASE + 2 * HOUR)),
            Some((tie_ts, probe_row.session_id.as_str())),
            false,
            10,
        )
        .unwrap();
    assert_eq!(stats.row_groups_total, 2);
    assert_eq!(stats.row_groups_pruned, 1);
    assert_eq!(stats.row_groups_decoded, 1);
    assert_eq!(stats.sidx_hits, 1);
    assert!(
        stats.rows_decoded <= 10,
        "expected <= 10 rows decoded via .sidx offset skip, got {}",
        stats.rows_decoded
    );
    assert_eq!(page.len(), 10);
    for (idx, rec) in page.iter().enumerate() {
        let gw = engine
            .resolve(DictionaryKind::Gateway, rec.fact.key.gateway_id.0)
            .unwrap();
        assert_eq!(
            session_id_string(&rec.fact.key, gw),
            cold_rows[16_390 + idx].session_id
        );
    }

    // 2) Descending query starting at BASE + 100 (`window = [BASE, BASE + 100)`):
    // RG 1 has min_last_seen == tie_ts > BASE + 100, so RG 1 is pruned by Min/Max stats!
    let (desc_page, desc_stats) = engine
        .session_page_with_stats(&budget, Some((BASE, BASE + 100)), None, true, 5)
        .unwrap();
    assert_eq!(desc_stats.row_groups_total, 2);
    assert_eq!(desc_stats.row_groups_pruned, 1);
    assert_eq!(desc_stats.row_groups_decoded, 1);
    assert_eq!(desc_page.len(), 5);
    assert_eq!(
        desc_page
            .iter()
            .map(|r| r.fact.last_seen_at_ms)
            .collect::<Vec<_>>(),
        vec![BASE + 99, BASE + 98, BASE + 97, BASE + 96, BASE + 95]
    );

    // 3) Descending cursor inside RG 1 at tie_ts, spanning across RG 1 (30 remaining tie_ts rows)
    // into RG 0 (rows < tie_ts): verify exact tie order (id ASC) then timestamp DESC.
    let (desc_cross, _) = engine
        .session_page_with_stats(
            &budget,
            Some((BASE, BASE + 2 * HOUR)),
            Some((tie_ts, probe_row.session_id.as_str())),
            true,
            35,
        )
        .unwrap();
    assert_eq!(desc_cross.len(), 35);
    for idx in 0..30 {
        let gw = engine
            .resolve(
                DictionaryKind::Gateway,
                desc_cross[idx].fact.key.gateway_id.0,
            )
            .unwrap();
        assert_eq!(
            session_id_string(&desc_cross[idx].fact.key, gw),
            cold_rows[16_390 + idx].session_id
        );
    }
    assert_eq!(
        desc_cross[30..35]
            .iter()
            .map(|r| r.fact.last_seen_at_ms)
            .collect::<Vec<_>>(),
        vec![
            BASE + 15_999,
            BASE + 15_998,
            BASE + 15_997,
            BASE + 15_996,
            BASE + 15_995,
        ]
    );
}

#[test]
fn filtered_cold_page_charges_materialization_for_each_batch_in_one_row_group() {
    use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;

    let (_dir, mut engine) = setup();
    let attribution = FlowAttribution {
        application_id: "target".into(),
        application_confidence: 1.0,
        ..FlowAttribution::default()
    };
    engine
        .append_batch(&batch(1, BASE, 10), &[attribution], BASE)
        .unwrap();
    let session = engine
        .projection()
        .unwrap()
        .sessions
        .values()
        .next()
        .unwrap();
    let template = cold_session_row(session).unwrap();
    let mut rows = Vec::new();
    for i in 0..130 {
        let mut row = template.clone();
        let at = BASE + 10 + i;
        let key = FlowSessionKey {
            started_at_ms: at,
            ..session.fact.key
        };
        row.session_id = session_id_string(&key, "gateway");
        row.started_at_ms = at as i64;
        row.last_seen_at_ms = at as i64;
        row.ended_at_ms = Some(at as i64);
        if i != 0 && i != 64 {
            row.application_id = 0;
            // Give the group substantial compressed data away from the two
            // selected rows so one materialization fits the byte allowance.
            row.source_segment = (0..64)
                .map(|salt| format!("{:016x}", xxh3_64(format!("{i}/{salt}").as_bytes())))
                .collect();
        }
        rows.push(row);
    }
    let archive = engine.session_archive.as_ref().unwrap();
    archive
        .cow_replace(
            None,
            &rows,
            &BTreeSet::new(),
            SessionArchiveState {
                sessions_retained_from_ms: 0,
                through: None,
                checkpoint: None,
            },
        )
        .unwrap();
    let filter = SessionPageFilter {
        application_id: Some(SessionDictMatch::Exact(template.application_id)),
        ..SessionPageFilter::default()
    };
    let budget = QueryEngine::new(QueryLimits::default())
        .unwrap()
        .session_scan_budget();
    let snapshot = archive.pin_for_query().unwrap().unwrap();
    let (plans, _) = archive
        .plan_page_row_groups(&snapshot, 0, None, None, false, 2, &budget, Some(filter))
        .unwrap();
    assert_eq!(plans.len(), 1);
    let plan = &plans[0];
    assert_eq!(plan.batch_size, 64);
    let group_bytes = ParquetRecordBatchReaderBuilder::try_new(File::open(&plan.part_path).unwrap())
        .unwrap()
        .metadata()
        .row_group(0)
        .compressed_size() as u64;
    let mut reader = archive
        .open_filtered_row_group_reader(plan, filter, &budget)
        .unwrap();
    let materialization_budget = QueryEngine::new(QueryLimits {
        scan_bytes: group_bytes * 2 - 1,
        ..QueryLimits::default()
    })
    .unwrap()
    .session_scan_budget();
    let first = reader.next_batch(&budget).unwrap().unwrap();
    assert_eq!(first[0].row_offset, 0);
    let materialized = reader
        .materialize_offsets(&[first[0].row_offset], &materialization_budget)
        .unwrap();
    assert_eq!(materialized[0].session_id, rows[0].session_id);
    let second = reader.next_batch(&budget).unwrap().unwrap();
    assert_eq!(second[0].row_offset, 64);
    assert!(matches!(
        reader.materialize_offsets(&[second[0].row_offset], &materialization_budget),
        Err(QueryError::ScanBudget("session bytes"))
    ));

    // The second match shares a batch with rows past the window end.
    let page = engine
        .session_page_filtered(
            &budget,
            Some((BASE + 10, BASE + 80)),
            None,
            false,
            2,
            filter,
        )
        .unwrap();
    assert_eq!(
        page.iter()
            .map(|row| row.fact.last_seen_at_ms)
            .collect::<Vec<_>>(),
        [BASE + 10, BASE + 74],
    );
}

#[test]
fn session_page_charges_cold_footer_index_verification_and_prefetched_batches() {
    use crate::query::{QueryEngine, QueryLimits};
    use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;

    let (_dir, mut engine) = setup();
    append(&mut engine, 1, BASE, 10);
    let mut input = batch(2, BASE + 100, 20);
    input.flows[0].source_segment = "long segment ".repeat(1024);
    engine.append_batch(&input, &[], BASE + 100).unwrap();
    append(&mut engine, 3, BASE + 200, 30);
    engine.set_test_hot_session_evict_enabled(true);
    engine.maintain_retention(BASE + HOUR, POLICY, 7).unwrap();

    let archive = engine.session_archive.as_ref().unwrap();
    let snapshot = archive.pin_for_query().unwrap().unwrap();
    let entry = &snapshot.manifest.entries[0];
    let part_path = archive.directory().join(&entry.filename);
    let sidecar_path = archive.directory().join(&entry.index_filename);
    let mut part = File::open(&part_path).unwrap();
    use std::io::{Read, Seek, SeekFrom};
    part.seek(SeekFrom::End(-8)).unwrap();
    let mut footer = [0; 8];
    part.read_exact(&mut footer).unwrap();
    let footer_bytes = u64::from(u32::from_le_bytes(footer[..4].try_into().unwrap())) + 8;
    let group_bytes = ParquetRecordBatchReaderBuilder::try_new(part)
        .unwrap()
        .metadata()
        .row_group(0)
        .compressed_size() as u64;
    let budget = |scan_bytes| {
        QueryEngine::new(QueryLimits {
            scan_bytes,
            ..QueryLimits::default()
        })
        .unwrap()
        .session_scan_budget()
    };
    let is_byte_error = |result: Result<Vec<OwnedSessionRecord>, QueryError>| {
        assert!(
            matches!(result, Err(QueryError::ScanBudget("session bytes"))),
            "{result:?}"
        );
    };

    // The requested window is between cold rows in the same row group.
    let gap = Some((BASE + 20, BASE + 30));
    assert!(
        engine
            .session_page(&budget(u64::MAX), gap, None, false, 1)
            .unwrap()
            .is_empty()
    );
    is_byte_error(engine.session_page(&budget(footer_bytes), gap, None, false, 1));

    let first_page = engine
        .session_page(&budget(u64::MAX), None, None, false, 1)
        .unwrap();
    let (time, id) = record_cursor(&engine, &first_page[0]);
    is_byte_error(engine.session_page(
        &budget(footer_bytes + 8),
        None,
        Some((time, &id)),
        false,
        1,
    ));

    // Ascending only Arrow-decodes the first small row. Descending prefetches
    // the entire batch before sorting, including the large middle row that
    // the single-result page never returns.
    let small_page_bytes = footer_bytes + group_bytes + 8192;
    let request = budget(small_page_bytes);
    assert_eq!(
        engine
            .session_page(&request, None, None, false, 1)
            .unwrap()
            .len(),
        1
    );
    is_byte_error(engine.session_page(&request, None, None, false, 1));
    is_byte_error(engine.session_page(&budget(small_page_bytes), None, None, true, 1));

    let row_budget = QueryEngine::new(QueryLimits {
        scan_rows: 2,
        ..QueryLimits::default()
    })
    .unwrap()
    .session_scan_budget();
    assert!(matches!(
        engine.session_page(&row_budget, None, None, true, 1),
        Err(QueryError::ScanBudget("session rows"))
    ));

    // Change identity without changing contents to force the digest cache
    // to re-read both files before planning the same request.
    let changed = std::time::UNIX_EPOCH + std::time::Duration::from_secs(12345);
    File::options()
        .write(true)
        .open(&part_path)
        .unwrap()
        .set_modified(changed)
        .unwrap();
    File::options()
        .write(true)
        .open(&sidecar_path)
        .unwrap()
        .set_modified(changed)
        .unwrap();
    is_byte_error(engine.session_page(
        &budget(entry.size_bytes + entry.index_size_bytes - 1),
        gap,
        None,
        false,
        1,
    ));
    // The successful Parquet verification can be reused on the next call,
    // while the sidecar still needs its own read and the plan still needs its footer.
    is_byte_error(engine.session_page(
        &budget(entry.index_size_bytes + footer_bytes - 1),
        gap,
        None,
        false,
        1,
    ));
    assert!(
        engine
            .session_page(&budget(u64::MAX), gap, None, false, 1)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn session_page_enforces_scan_budget_rows_and_bytes() {
    let (_dir, mut engine) = setup();
    let now = BASE + HOUR;
    let flows: Vec<FlowDelta> = (0..10u32)
        .map(|i| FlowDelta {
            client_port: 40_000 + i,
            ..traffic_flow(
                BASE + u64::from(i),
                BASE + 100 + u64::from(i),
                FlowLifecycle::Ended,
            )
        })
        .collect();
    let batch = TelemetryBatch {
        gateway_id: "gateway".to_owned(),
        boot_id: "boot".to_owned(),
        sequence: 1,
        sent_at: now,
        flows,
        ..TelemetryBatch::default()
    };
    assert_eq!(
        engine.append_batch(&batch, &[], now).unwrap(),
        PersistDisposition::Accepted
    );
    // Keep 2 sessions hot and archive 8 to cold.
    engine.projection.as_mut().unwrap().max_sessions = 2;
    engine.maintain_retention(now, POLICY, 7).unwrap();

    // Row budget: 3 rows allowed -> limit=2 succeeds, limit=5 fails with ScanBudget("session rows").
    let row_qe = crate::query::QueryEngine::new(crate::query::QueryLimits {
        hot_scan_rows: 3,
        scan_rows: 3,
        ..crate::query::QueryLimits::default()
    })
    .unwrap();
    let ok_page = engine
        .session_page(&row_qe.session_scan_budget(), None, None, false, 2)
        .unwrap();
    assert_eq!(ok_page.len(), 2);

    let row_err = engine
        .session_page(&row_qe.session_scan_budget(), None, None, false, 5)
        .unwrap_err();
    assert!(
        matches!(
            row_err,
            crate::query::QueryError::ScanBudget("session rows")
        ),
        "unexpected error: {row_err:?}"
    );

    // Byte budget: small scan_bytes fails with ScanBudget("session bytes").
    let byte_qe = crate::query::QueryEngine::new(crate::query::QueryLimits {
        scan_bytes: 512,
        ..crate::query::QueryLimits::default()
    })
    .unwrap();
    let byte_err = engine
        .session_page(&byte_qe.session_scan_budget(), None, None, false, 10)
        .unwrap_err();
    assert!(
        matches!(
            byte_err,
            crate::query::QueryError::ScanBudget("session bytes")
        ),
        "unexpected error: {byte_err:?}"
    );

    // Expired deadline returns TimedOut.
    let timeout_qe = crate::query::QueryEngine::new(crate::query::QueryLimits {
        timeout: std::time::Duration::from_nanos(1),
        ..crate::query::QueryLimits::default()
    })
    .unwrap();
    let expired_budget = timeout_qe.session_scan_budget();
    std::thread::sleep(std::time::Duration::from_millis(2));
    let timeout_err = engine
        .session_page(&expired_budget, None, None, false, 2)
        .unwrap_err();
    assert!(
        matches!(timeout_err, crate::query::QueryError::TimedOut),
        "unexpected error: {timeout_err:?}"
    );
}

#[test]
fn session_page_matches_last_seen_baseline_across_hot_and_partial_cold_cooling() {
    let (_hot_dir, mut hot_only) = setup();
    let (_mix_dir, mut mixed) = setup();
    hot_only.set_test_hot_session_evict_enabled(false);
    mixed.set_test_hot_session_evict_enabled(false);

    let now = BASE + HOUR;
    let mut flows = Vec::new();
    for i in 0..12u32 {
        // Group timestamps so several sessions share last_seen_at_ms; active sessions
        // stay within the live window (`now - 1_000`) so `maintain_retention` keeps them.
        let (last_seen, lifecycle) = if i >= 9 {
            (now - 1_000, FlowLifecycle::Active)
        } else {
            (BASE + u64::from(i / 3) * 1_000, FlowLifecycle::Ended)
        };
        flows.push(FlowDelta {
            client_port: 50_000 + i,
            upload_bytes: 100 + u64::from(i),
            ..traffic_flow(BASE + u64::from(i), last_seen, lifecycle)
        });
    }
    let batch = TelemetryBatch {
        gateway_id: "gateway".to_owned(),
        boot_id: "boot".to_owned(),
        sequence: 1,
        sent_at: now,
        flows,
        ..TelemetryBatch::default()
    };
    assert_eq!(
        hot_only.append_batch(&batch, &[], now).unwrap(),
        PersistDisposition::Accepted
    );
    assert_eq!(
        mixed.append_batch(&batch, &[], now).unwrap(),
        PersistDisposition::Accepted
    );

    // Keep 6 sessions hot (3 active + 3 ended already archived in cold!) and evict 6 to cold.
    // This leaves 3 ended sessions present in BOTH hot (with contributions) and cold at the same last_seen!
    mixed.projection.as_mut().unwrap().max_sessions = 6;
    mixed.maintain_retention(now, POLICY, 7).unwrap();
    assert_eq!(mixed.projection().unwrap().sessions.len(), 6);
    assert!(
        mixed
            .session_archive
            .as_ref()
            .unwrap()
            .total_rows()
            .unwrap()
            >= 6
    );

    let qe = crate::query::QueryEngine::new(crate::query::QueryLimits::default()).unwrap();
    let budget = qe.session_scan_budget();

    for descending in [false, true] {
        let expected_ids: Vec<(i64, String)> = hot_only
            .last_seen_session_records(&budget, None, descending, None)
            .unwrap()
            .map(|res| {
                let (id, rec) = res.unwrap();
                (
                    i64::try_from(rec.fact.last_seen_at_ms).unwrap(),
                    id.to_owned(),
                )
            })
            .collect();
        assert_eq!(expected_ids.len(), 12);

        let mut paged_ids = Vec::new();
        let mut cursor: Option<(i64, String)> = None;
        loop {
            let page = mixed
                .session_page(
                    &budget,
                    None,
                    cursor.as_ref().map(|(t, id)| (*t, id.as_str())),
                    descending,
                    4,
                )
                .unwrap();
            if page.is_empty() {
                break;
            }
            for rec in &page {
                paged_ids.push(record_cursor(&mixed, rec));
            }
            cursor = paged_ids.last().cloned();
        }
        assert_eq!(paged_ids, expected_ids);
    }
}

#[test]
fn hot_session_evict_defaults_to_true_and_can_be_disabled() {
    if matches!(
        std::env::var(HOT_SESSION_EVICT_ENV).as_deref(),
        Ok("false" | "0")
    ) {
        assert!(!hot_session_evict_enabled());
    }
    if std::env::var_os(HOT_SESSION_EVICT_ENV).is_some()
        || std::env::var_os(HOT_SESSION_BUDGET_ENV).is_some()
    {
        let test = format!(
            "{}::hot_session_evict_defaults_to_true_and_can_be_disabled",
            module_path!().split_once("::").unwrap().1
        );
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &test])
            .env_remove(HOT_SESSION_EVICT_ENV)
            .env_remove(HOT_SESSION_BUDGET_ENV)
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
    assert!(hot_session_evict_enabled());

    let (dir, mut engine) = setup();
    assert!(engine.hot_session_evict_enabled());
    assert!(engine.hot_session_budget_active());
    assert_eq!(
        engine.hot_session_max_bytes().unwrap(),
        DEFAULT_HOT_SESSION_BUDGET
    );

    let now = BASE + HOUR;
    append_flow(
        &mut engine,
        1,
        BASE,
        traffic_flow(BASE, BASE + 10, FlowLifecycle::Ended),
    );
    append_flow(
        &mut engine,
        2,
        now - 10_000,
        FlowDelta {
            client_port: 12_346,
            ..traffic_flow(now - 10_000, now - 5_000, FlowLifecycle::Ended)
        },
    );
    engine.maintain_retention(now, POLICY, 7).unwrap();
    assert_eq!(engine.projection().unwrap().sessions.len(), 1);
    assert_eq!(
        engine
            .session_archive
            .as_ref()
            .unwrap()
            .total_rows()
            .unwrap(),
        1
    );

    engine.set_test_hot_session_evict_enabled(false);
    assert!(!engine.hot_session_evict_enabled());
    assert!(!engine.hot_session_budget_active());
    engine.maintain_retention(now + 120_000, POLICY, 7).unwrap();
    assert_eq!(engine.projection().unwrap().sessions.len(), 1);
    assert_eq!(
        engine
            .session_archive
            .as_ref()
            .unwrap()
            .total_rows()
            .unwrap(),
        2
    );

    drop(engine);
    let reopened = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(reopened.projection().unwrap().sessions.len(), 1);
}

#[test]
fn hot_session_evict_removes_eligible_cold_sessions_cleans_indexes_and_persists_across_reopen() {
    const CHILD_DIR: &str = "NETQMON_P2B_6A2_EVICT_ENV_DIR";
    if let Some(path) = std::env::var_os(CHILD_DIR) {
        let mut engine = TrafficEngine::open(Path::new(&path)).unwrap();
        assert!(engine.hot_session_evict_enabled());
        assert_eq!(engine.hot_session_max_bytes().unwrap(), 8 * 1024 * 1024);
        let now = BASE + HOUR;
        append_flow(
            &mut engine,
            1,
            BASE,
            traffic_flow(BASE, BASE + 10, FlowLifecycle::Ended),
        );
        engine.maintain_retention(now, POLICY, 7).unwrap();
        assert_eq!(engine.projection().unwrap().sessions.len(), 0);
        assert_eq!(
            engine.session_counts_summary().unwrap(),
            SessionCountsSummary {
                hot_len: 0,
                hot_active: 0,
                cold_total_rows: 1,
                total_sessions: 1,
            }
        );
        return;
    }

    let (dir, mut engine) = setup();
    engine.set_test_hot_session_evict_enabled(true);
    let now = BASE + HOUR;

    // 1) Ended > 60s without policy_flow, sharing remote_ip 192.0.2.1 with hot recent session.
    let cold_plain = FlowDelta {
        client_port: 20_001,
        ..traffic_flow(BASE, BASE + 100, FlowLifecycle::Ended)
    };
    // 2) Ended > 60s with historical policy_flow (already removed from sessions_by_policy_flow),
    //    using its own unique remote_ip 192.0.2.202.
    let cold_ended_policy = FlowDelta {
        client_port: 20_002,
        remote_ip: vec![192, 0, 2, 202],
        policy_flow_id: "pf-ended".to_owned(),
        ..traffic_flow(BASE + 1_000, BASE + 1_100, FlowLifecycle::Ended)
    };
    // 3) Ended < 60s -> must stay hot.
    let hot_recent_ended = FlowDelta {
        client_port: 20_003,
        ..traffic_flow(now - 20_000, now - 10_000, FlowLifecycle::Ended)
    };
    // 4) Ended > 60s but receives recent Evidence within 60s -> must stay hot.
    let hot_recent_evidence = FlowDelta {
        client_port: 20_004,
        remote_ip: vec![192, 0, 2, 204],
        ..traffic_flow(BASE + 2_000, BASE + 2_100, FlowLifecycle::Ended)
    };
    // 5) Un-ended active session with policy_flow_id (within 30m grace -> keep hot).
    let hot_active_policy = FlowDelta {
        client_port: 20_005,
        remote_ip: vec![192, 0, 2, 205],
        policy_flow_id: "pf-active".to_owned(),
        ..traffic_flow(now - 500_000, now - 200_000, FlowLifecycle::Active)
    };
    // 6) Un-ended active session without policy_flow_id (within 30m grace -> keep hot).
    let hot_active_plain = FlowDelta {
        client_port: 20_006,
        remote_ip: vec![192, 0, 2, 206],
        ..traffic_flow(now - 600_000, now - 300_000, FlowLifecycle::Active)
    };

    let batch_in = TelemetryBatch {
        gateway_id: "gateway".to_owned(),
        boot_id: "boot-6a2".to_owned(),
        sequence: 1,
        sent_at: now,
        flows: vec![
            cold_plain,
            cold_ended_policy,
            hot_recent_ended,
            hot_recent_evidence.clone(),
            hot_active_policy,
            hot_active_plain,
        ],
        ..TelemetryBatch::default()
    };
    assert_eq!(
        engine.append_batch(&batch_in, &[], now).unwrap(),
        PersistDisposition::Accepted
    );
    engine
        .reclassify_flow(
            "gateway",
            &hot_recent_evidence,
            &FlowAttribution {
                application_id: "late-app".to_owned(),
                application_confidence: 0.95,
                confidence: 0.95,
                ..FlowAttribution::default()
            },
            now - 10_000,
        )
        .unwrap();

    let key_for_port = |eng: &TrafficEngine, port: u16| -> FlowSessionKey {
        eng.projection()
            .unwrap()
            .sessions
            .keys()
            .copied()
            .find(|k| k.client_port == port)
            .unwrap()
    };
    let k_cold_plain = key_for_port(&engine, 20_001);
    let k_cold_ended_policy = key_for_port(&engine, 20_002);
    let k_hot_recent_ended = key_for_port(&engine, 20_003);
    let k_hot_recent_evidence = key_for_port(&engine, 20_004);
    let k_hot_active_policy = key_for_port(&engine, 20_005);
    let k_hot_active_plain = key_for_port(&engine, 20_006);

    let id_cold_plain = session_id_string(&k_cold_plain, "gateway");
    let id_cold_ended_policy = session_id_string(&k_cold_ended_policy, "gateway");
    let expected_cold_plain = engine.session_by_id(&id_cold_plain).unwrap().unwrap();
    let expected_cold_policy = engine
        .session_by_id(&id_cold_ended_policy)
        .unwrap()
        .unwrap();

    engine.maintain_retention(now, POLICY, 7).unwrap();

    // Cold-written eligible sessions removed from hot projection + all derived indexes.
    let proj = engine.projection().unwrap();
    assert_eq!(proj.sessions.len(), 4);
    assert!(!proj.sessions.contains_key(&k_cold_plain));
    assert!(!proj.sessions.contains_key(&k_cold_ended_policy));
    assert!(proj.sessions.contains_key(&k_hot_recent_ended));
    assert!(proj.sessions.contains_key(&k_hot_recent_evidence));
    assert!(proj.sessions.contains_key(&k_hot_active_policy));
    assert!(proj.sessions.contains_key(&k_hot_active_plain));

    assert_eq!(proj.sessions_by_last_seen.len(), 4);
    assert!(
        !proj
            .sessions_by_last_seen
            .values()
            .any(|k| *k == k_cold_plain || *k == k_cold_ended_policy)
    );
    assert!(
        !proj
            .sessions_by_remote_ip
            .contains_key(&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 202)))
    );
    let shared_ip_keys = &proj.sessions_by_remote_ip[&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))];
    assert_eq!(shared_ip_keys, &[k_hot_recent_ended]);
    assert_eq!(proj.sessions_by_policy_flow.len(), 1);
    assert!(
        proj.sessions_by_policy_flow
            .values()
            .any(|k| *k == k_hot_active_policy)
    );

    // Legacy hot-only APIs are unchanged and only observe the 4 hot sessions.
    assert_eq!(engine.sessions().unwrap().count(), 4);
    assert_eq!(engine.session_records().unwrap().count(), 4);

    // New cold-capable APIs still return the 2 cold records + 4 hot records.
    let got_cold_plain = engine.session_by_id(&id_cold_plain).unwrap().unwrap();
    assert_eq!(got_cold_plain.fact, expected_cold_plain.fact);
    assert_eq!(got_cold_plain.attribution, expected_cold_plain.attribution);
    assert_eq!(got_cold_plain.contributions, None);
    let got_cold_policy = engine
        .session_by_id(&id_cold_ended_policy)
        .unwrap()
        .unwrap();
    assert_eq!(got_cold_policy.fact, expected_cold_policy.fact);
    assert_eq!(got_cold_policy.contributions, None);

    assert_eq!(
        engine.session_counts_summary().unwrap(),
        SessionCountsSummary {
            hot_len: 4,
            hot_active: 2,
            cold_total_rows: 2,
            total_sessions: 6,
        }
    );

    let budget = crate::query::QueryEngine::new(crate::query::QueryLimits::default())
        .unwrap()
        .session_scan_budget();
    let asc_page = engine.session_page(&budget, None, None, false, 16).unwrap();
    let desc_page = engine.session_page(&budget, None, None, true, 16).unwrap();
    assert_eq!(asc_page.len(), 6);
    assert_eq!(desc_page.len(), 6);
    let asc_ports: Vec<u16> = asc_page.iter().map(|r| r.fact.key.client_port).collect();
    assert_eq!(
        asc_ports,
        vec![20_001, 20_002, 20_004, 20_006, 20_005, 20_003]
    );
    let desc_ports: Vec<u16> = desc_page.iter().map(|r| r.fact.key.client_port).collect();
    assert_eq!(
        desc_ports,
        vec![20_003, 20_005, 20_006, 20_004, 20_002, 20_001]
    );

    // Restart consistency: evicted sessions stay out of hot projection and counts/pages match.
    drop(engine);
    let mut reopened = TrafficEngine::open(dir.path()).unwrap();
    reopened.set_test_hot_session_evict_enabled(true);
    let reopened_proj = reopened.projection().unwrap();
    assert_eq!(reopened_proj.sessions.len(), 4);
    assert!(!reopened_proj.sessions.contains_key(&k_cold_plain));
    assert!(!reopened_proj.sessions.contains_key(&k_cold_ended_policy));
    assert_eq!(reopened_proj.sessions_by_last_seen.len(), 4);
    assert_eq!(reopened_proj.sessions_by_policy_flow.len(), 1);
    assert_eq!(
        reopened.session_counts_summary().unwrap(),
        SessionCountsSummary {
            hot_len: 4,
            hot_active: 2,
            cold_total_rows: 2,
            total_sessions: 6,
        }
    );
    assert_eq!(
        reopened.session_by_id(&id_cold_plain).unwrap().unwrap(),
        got_cold_plain
    );
    assert_eq!(
        reopened
            .session_page(&budget, None, None, false, 16)
            .unwrap(),
        asc_page
    );

    // Advance past 60s for hot_recent_ended and hot_recent_evidence: both cool & evict,
    // while active sessions remain hot.
    reopened
        .maintain_retention(now + 60_001, POLICY, 7)
        .unwrap();
    assert_eq!(reopened.projection().unwrap().sessions.len(), 2);
    assert_eq!(
        reopened.session_counts_summary().unwrap(),
        SessionCountsSummary {
            hot_len: 2,
            hot_active: 2,
            cold_total_rows: 4,
            total_sessions: 6,
        }
    );

    // Also verify real env var switching via child process.
    let env_dir = tempfile::tempdir().unwrap();
    let test = format!(
        "{}::hot_session_evict_removes_eligible_cold_sessions_cleans_indexes_and_persists_across_reopen",
        module_path!().split_once("::").unwrap().1
    );
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &test])
        .env(CHILD_DIR, env_dir.path())
        .env(HOT_SESSION_EVICT_ENV, "true")
        .env(HOT_SESSION_BUDGET_ENV, (8 * 1024 * 1024).to_string())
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
fn hot_session_evict_budget_triggers_cooling_on_admission_and_retains_un_evictable_over_limit() {
    let (dir, mut engine) = setup();
    engine.set_test_hot_session_evict_enabled(true);

    // 1) Admission triggers synchronous cooling + hot unloading when projected bytes exceed budget.
    append_flow(
        &mut engine,
        1,
        BASE,
        FlowDelta {
            client_port: 30_001,
            ..traffic_flow(BASE, BASE + 10, FlowLifecycle::Ended)
        },
    );
    let one_session_bytes = engine.hot_sessions_bytes().unwrap();
    assert!(one_session_bytes > 0);
    let cold_id = engine
        .projection()
        .unwrap()
        .sessions
        .values()
        .next()
        .unwrap()
        .session_id(&engine.ingest)
        .unwrap();

    // Limit fits 1 session, so admitting a 2nd session > 60s later triggers cooling + hot eviction
    // before committing batch 2.
    engine.set_test_hot_session_max_bytes(one_session_bytes);
    let now = BASE + 120_000;
    append_flow(
        &mut engine,
        2,
        now,
        FlowDelta {
            client_port: 30_002,
            ..traffic_flow(now - 5_000, now - 1_000, FlowLifecycle::Ended)
        },
    );
    assert_eq!(engine.projection().unwrap().sessions.len(), 1);
    assert_eq!(
        engine.session_counts_summary().unwrap(),
        SessionCountsSummary {
            hot_len: 1,
            hot_active: 0,
            cold_total_rows: 1,
            total_sessions: 2,
        }
    );
    assert!(engine.session_by_id(&cold_id).unwrap().is_some());

    // 2) If hot sessions still exceed budget after cooling (active or < 60s),
    //    reject pre-write with StorageFull without touching the journal, and accept on retry.
    let ack_before = engine.ingest.acknowledged_through();
    engine.set_test_hot_session_max_bytes(1);
    let rejected = TelemetryBatch {
        gateway_id: "gateway".to_owned(),
        boot_id: "boot".to_owned(),
        sequence: 3,
        sent_at: now + 1_000,
        flows: vec![FlowDelta {
            client_port: 30_003,
            ..traffic_flow(now, now + 500, FlowLifecycle::Active)
        }],
        ..TelemetryBatch::default()
    };
    let err = engine
        .append_batch(&rejected, &[], now + 1_000)
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::StorageFull);
    assert!(err.to_string().contains("CapacityExhausted"));
    assert_eq!(engine.ingest.acknowledged_through(), ack_before);
    assert_eq!(engine.projection().unwrap().sessions.len(), 1);

    engine.set_test_hot_session_max_bytes(DEFAULT_HOT_SESSION_BUDGET);
    assert_eq!(
        engine.append_batch(&rejected, &[], now + 1_000).unwrap(),
        PersistDisposition::Accepted
    );
    append_flow(
        &mut engine,
        4,
        now + 2_000,
        FlowDelta {
            client_port: 30_004,
            ..traffic_flow(now + 100, now + 600, FlowLifecycle::Active)
        },
    );
    assert_eq!(engine.projection().unwrap().sessions.len(), 3);
    assert!(engine.hot_sessions_bytes().unwrap() <= DEFAULT_HOT_SESSION_BUDGET);

    engine.maintain_retention(now + 3_000, POLICY, 7).unwrap();
    assert_eq!(engine.projection().unwrap().sessions.len(), 3);
    assert_eq!(
        engine.session_counts_summary().unwrap(),
        SessionCountsSummary {
            hot_len: 3,
            hot_active: 2,
            cold_total_rows: 1,
            total_sessions: 4,
        }
    );

    drop(engine);
    let reopened = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(reopened.projection().unwrap().sessions.len(), 3);
    assert_eq!(reopened.session_counts_summary().unwrap().total_sessions, 4);
}

#[test]
fn hot_session_evict_preserves_hot_sessions_on_cold_or_checkpoint_failure_and_when_cold_disabled() {
    const CHILD_DIR: &str = "NETQMON_P2B_6A2_COLD_DISABLED_DIR";
    if let Some(path) = std::env::var_os(CHILD_DIR) {
        let mut engine = TrafficEngine::open(Path::new(&path)).unwrap();
        assert!(engine.session_archive.is_none());
        assert!(engine.hot_session_evict_enabled());
        append_flow(
            &mut engine,
            1,
            BASE,
            traffic_flow(BASE, BASE + 10, FlowLifecycle::Ended),
        );
        engine
            .maintain_retention(BASE + 120_000, POLICY, 7)
            .unwrap();
        assert_eq!(engine.projection().unwrap().sessions.len(), 1);
        return;
    }

    // 1) Cold session manifest publication failure keeps hot sessions and derived indexes intact.
    {
        let (_dir, mut engine) = setup();
        engine.set_test_hot_session_evict_enabled(true);
        append_flow(
            &mut engine,
            1,
            BASE,
            traffic_flow(BASE, BASE + 10, FlowLifecycle::Ended),
        );
        let now = BASE + 120_000;
        let blocker = engine
            .session_archive
            .as_ref()
            .unwrap()
            .directory()
            .join("manifest-1.json.tmp");
        fs::create_dir(&blocker).unwrap();

        assert!(engine.maintain_retention(now, POLICY, 7).is_err());
        assert_eq!(engine.projection().unwrap().sessions.len(), 1);
        assert_eq!(engine.projection().unwrap().sessions_by_last_seen.len(), 1);
        assert_eq!(engine.sessions().unwrap().count(), 1);

        fs::remove_dir(blocker).unwrap();
        engine.maintain_retention(now, POLICY, 7).unwrap();
        assert_eq!(engine.projection().unwrap().sessions.len(), 0);
        assert_eq!(
            engine
                .session_archive
                .as_ref()
                .unwrap()
                .total_rows()
                .unwrap(),
            1
        );
    }

    // 2) Projection/traffic checkpoint failure after cold manifest write does not drop hot
    //    sessions across reopen; retrying maintain completes eviction cleanly.
    {
        let (dir, mut engine) = setup();
        engine.set_test_hot_session_evict_enabled(true);
        append_flow(
            &mut engine,
            1,
            BASE,
            traffic_flow(BASE, BASE + 10, FlowLifecycle::Ended),
        );
        let now = BASE + 120_000;
        let blocker = engine.archive.directory().join("manifest-1.json.tmp");
        fs::create_dir(&blocker).unwrap();
        assert!(engine.maintain_retention(now, POLICY, 7).is_err());
        fs::remove_dir(blocker).unwrap();
        drop(engine);

        let mut reopened = TrafficEngine::open(dir.path()).unwrap();
        reopened.set_test_hot_session_evict_enabled(true);
        assert_eq!(reopened.projection().unwrap().sessions.len(), 1);
        assert_eq!(
            reopened.projection().unwrap().sessions_by_last_seen.len(),
            1
        );
        reopened.maintain_retention(now, POLICY, 7).unwrap();
        assert_eq!(reopened.projection().unwrap().sessions.len(), 0);
        assert_eq!(
            reopened.session_counts_summary().unwrap().cold_total_rows,
            1
        );
    }

    // 3) Unwritten session (skipped by retention floor) is not deleted by hot-eviction.
    {
        let (_dir, mut engine) = setup();
        engine.set_test_hot_session_evict_enabled(true);
        let now = BASE + 2 * DAY;
        append(&mut engine, 1, BASE, 10);
        let mut end = batch(2, BASE, 0);
        end.flows[0].packets = 0;
        end.flows[0].last_seen_unix_ms = now - 10_000;
        engine.append_batch(&end, &[], now - 10_000).unwrap();
        engine.maintain_retention(now, POLICY, 1).unwrap();
        // Cold archive skipped BASE (last_seen < now - 1d), while evict_sessions kept it
        // because ended_at_ms >= now - 1d. Unwritten to cold => must remain hot.
        assert_eq!(engine.projection().unwrap().sessions.len(), 1);
        assert_eq!(
            engine
                .session_archive
                .as_ref()
                .unwrap()
                .total_rows()
                .unwrap(),
            0
        );
    }

    // 4) NETQMON_COLD_SESSIONS=false with NETQMON_HOT_SESSION_EVICT=true never deletes hot.
    {
        let dir = tempfile::tempdir().unwrap();
        let test = format!(
            "{}::hot_session_evict_preserves_hot_sessions_on_cold_or_checkpoint_failure_and_when_cold_disabled",
            module_path!().split_once("::").unwrap().1
        );
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &test])
            .env(CHILD_DIR, dir.path())
            .env("NETQMON_COLD_SESSIONS", "false")
            .env(HOT_SESSION_EVICT_ENV, "true")
            .output()
            .unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn unique_session_count_excludes_the_cold_copy_when_hot_is_outside_the_window() {
    use crate::cold::manifest::SessionArchiveState;

    let (_dir, mut engine) = setup();
    append(&mut engine, 1, BASE, 10);
    let mut stale = session_row_at(&engine, BASE);
    // Model a pre-fix projection where the hot last-seen value regressed.
    stale.last_seen_at_ms = (BASE + HOUR + 10) as i64;
    stale.ended_at_ms = Some(stale.last_seen_at_ms);
    let mut neighbor_key = engine.sessions().unwrap().next().unwrap().key;
    neighbor_key.client_port += 1;
    let neighbor = ColdSessionRow {
        session_id: session_id_string(&neighbor_key, "gateway"),
        client_port: neighbor_key.client_port,
        last_seen_at_ms: (BASE + HOUR + 1) as i64,
        ended_at_ms: Some((BASE + HOUR + 1) as i64),
        ..stale.clone()
    };
    engine
        .session_archive
        .as_ref()
        .unwrap()
        .cow_replace(
            None,
            &[stale, neighbor],
            &BTreeSet::new(),
            SessionArchiveState::default(),
        )
        .unwrap();

    for (from, expected) in [(BASE + HOUR, 1), (BASE + HOUR + 2, 0)] {
        let to = BASE + 2 * HOUR;
        assert_eq!(
            engine.unique_session_count(window(from, to)).unwrap(),
            expected
        );
        let query_engine =
            crate::query::QueryEngine::new(crate::query::QueryLimits::default()).unwrap();
        let page = engine
            .session_page(
                &query_engine.session_scan_budget(),
                Some((from, to)),
                None,
                false,
                10,
            )
            .unwrap();
        assert_eq!(page.len() as u64, expected);
    }
    assert_eq!(engine.unique_session_count(ALL).unwrap(), 2);
}
