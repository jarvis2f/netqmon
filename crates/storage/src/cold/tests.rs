use std::collections::BTreeSet;
use std::fs;
use std::io::{self, ErrorKind};
#[cfg(unix)]
use std::sync::Arc;

use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::metadata::RowGroupMetaData;

use crate::cold::contrib::{
    ColdContribRow, ContribArchive, compute_contrib_dict_refs, lookup_in_cidx,
    seal_contrib_part_with_hasher, sort_contrib_rows,
};
use crate::cold::manifest::{
    ColdDictRefs, ColdManifest, ColdManifestStore, ContribArchiveState, HOUR_MS,
    SessionArchiveState,
};
use crate::cold::session::{
    ColdSessionRow, SessionArchive, SessionScanQuery, compute_session_dict_refs, lookup_in_sidx,
    seal_session_part_with_hasher, sort_session_rows,
};
use crate::cold::xxh3::xxh3_64;

fn make_session(gw: u64, started_at_ms: i64, last_seen_at_ms: i64, seq_id: u64) -> ColdSessionRow {
    let session_id = format!(
        "gw{gw}:4:6:[c0,0,2,{n}]:{p}:[c6,33,64,1]:443:1:{started_at_ms}",
        n = (seq_id % 250) + 1,
        p = 10_000 + (seq_id % 50_000),
    );
    ColdSessionRow {
        session_id,
        gateway_id: gw,
        ip_version: 4,
        protocol: 6,
        client_ip: vec![192, 0, 2, ((seq_id % 250) + 1) as u8],
        client_port: (10_000 + (seq_id % 50_000)) as u16,
        remote_ip: vec![198, 51, 100, 1],
        remote_port: 443,
        direction: 1,
        started_at_ms,
        last_seen_at_ms,
        ended_at_ms: if seq_id % 2 == 0 {
            Some(last_seen_at_ms)
        } else {
            None
        },
        lifecycle: 2,
        scope: 1,
        policy_boot_id: if seq_id % 3 == 0 { Some(7) } else { None },
        policy_flow_id: if seq_id % 3 == 0 {
            Some(seq_id + 1)
        } else {
            None
        },
        device_id: 100 + (seq_id % 10),
        application_id: 200 + (seq_id % 5),
        category_id: 300,
        organization_id: 400,
        protocol_id: 500,
        domain_id: if seq_id % 4 == 0 {
            0
        } else {
            600 + (seq_id % 3)
        },
        upload_bytes: 1_000 + seq_id,
        download_bytes: 2_000 + seq_id,
        packets: 10 + (seq_id % 20),
        revision: 1,
        path_type: 1,
        nat: 0,
        source_segment: "lan".to_owned(),
        destination_segment: "wan".to_owned(),
        traffic_role: "client".to_owned(),
        reason: "sni".to_owned(),
        evidence_json: format!("[{{\"id\":{seq_id}}}]"),
        app_conf: 0.95,
        org_conf: 0.9,
        proto_conf: 0.85,
        conf: 0.95,
        traffic_event_count: 5,
        dropped_contributions: 0,
    }
}

#[cfg(unix)]
#[test]
fn manifest_cache_reuses_parsed_data_without_reusing_the_file_pin() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _) = ColdManifestStore::<ContribArchiveState>::open(dir.path()).unwrap();
    let first = ColdManifest::new(
        1,
        1,
        vec![],
        ContribArchiveState::default(),
        Default::default(),
    );
    store.commit_cas(None, &first, false).unwrap();
    assert_eq!(store.generation_hint(), Some(1));

    let pin = store.pin_for_query().unwrap().unwrap();
    let same = store.pin_for_query().unwrap().unwrap();
    assert!(Arc::ptr_eq(&pin.manifest, &same.manifest));
    drop(same);

    let second = ColdManifest::new(
        2,
        1,
        vec![],
        ContribArchiveState::default(),
        Default::default(),
    );
    assert_eq!(
        store.commit_cas(Some(1), &second, true).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    assert_eq!(
        store.generation_hint(),
        Some(1),
        "a failed commit must not advance the hint"
    );
    drop(pin);
    store.commit_cas(Some(1), &second, true).unwrap();
    assert_eq!(store.generation_hint(), Some(2));
    assert_eq!(store.pin_for_query().unwrap().unwrap().generation(), 2);
    store.reclaim(1, &[]).unwrap();
    assert!(!store.directory().join("manifest-1.json").exists());

    fs::write(store.directory().join("manifest-2.json"), b"invalid").unwrap();
    assert!(matches!(
        store.pin_for_query(),
        Err(error) if error.kind() == ErrorKind::InvalidData
    ));
}

fn make_contrib(
    gw: u64,
    session_id: &str,
    minute_start_ms: i64,
    app_id: u64,
    upload: u64,
) -> ColdContribRow {
    ColdContribRow {
        session_key_hash: xxh3_64(session_id.as_bytes()),
        session_id: session_id.to_owned(),
        minute_start_ms,
        min_event_at_ms: minute_start_ms + 1_000,
        max_event_at_ms: minute_start_ms + 45_000,
        gateway_id: gw,
        scope: 1,
        direction: 1,
        protocol: 6,
        ip_version: 4,
        device_id: 10,
        application_id: app_id,
        category_id: 20,
        organization_id: 30,
        protocol_id: 40,
        domain_id: 50,
        remote_ip_id: 60,
        upload_bytes: upload,
        download_bytes: upload * 2,
        packets: 12,
        flow_count: 1,
        traffic_role: 1,
        transport: 6,
        insight_tracked: true,
        contrib_version: 1,
    }
}

fn flip_middle_byte(path: &std::path::Path) {
    let mut bytes = fs::read(path).unwrap();
    let idx = bytes.len() / 2;
    bytes[idx] ^= 0x01;
    fs::write(path, bytes).unwrap();
}

fn truncate_by_half(path: &std::path::Path) {
    let bytes = fs::read(path).unwrap();
    fs::write(path, &bytes[..bytes.len() / 2]).unwrap();
}

#[test]
fn session_row_group_pruning_zstd1_and_sidx_point_lookup() {
    let dir = tempfile::tempdir().unwrap();
    let (archive, initial) = SessionArchive::open(dir.path()).unwrap();
    assert!(initial.is_none());

    let hour = 10 * HOUR_MS;
    // 35,000 rows -> 3 row groups (16,384 + 16,384 + 2,232) within the same hour.
    let total = 35_000usize;
    let mut rows = Vec::with_capacity(total);
    for i in 0..total {
        let last_seen = hour + ((i as i64) * 100);
        let started = hour + ((i as i64) * 50);
        rows.push(make_session(1, started, last_seen, i as u64));
    }

    let manifest = archive
        .cow_replace(
            None,
            &rows,
            &BTreeSet::new(),
            SessionArchiveState {
                sessions_retained_from_ms: 0,
                through: Some(100),
                checkpoint: Some(1),
            },
        )
        .unwrap();
    assert_eq!(manifest.generation, 1);
    assert_eq!(manifest.total_rows, total as u64);
    assert_eq!(manifest.entries.len(), 1);
    let entry = &manifest.entries[0];
    assert!(entry.filename.starts_with("spart-1-"));
    assert!(entry.index_filename.starts_with("sidx-1-"));

    // Verify ZSTD-1 compression and 16,384 row group sizing.
    let reader = ParquetRecordBatchReaderBuilder::try_new(
        fs::File::open(archive.directory().join(&entry.filename)).unwrap(),
    )
    .unwrap();
    let groups = reader.metadata().row_groups();
    assert_eq!(groups.len(), 3);
    assert_eq!(groups[0].num_rows(), 16_384);
    assert_eq!(groups[1].num_rows(), 16_384);
    assert_eq!(groups[2].num_rows(), 2_232);
    assert!(
        groups
            .iter()
            .flat_map(RowGroupMetaData::columns)
            .all(|col| { col.compression() == Compression::ZSTD(ZstdLevel::try_new(1).unwrap()) })
    );

    // Row-group pruning: query window covering only the 3rd row group (>= 32,768 * 100).
    let rg3_start = hour + 33_000 * 100;
    let rg3_end = hour + 35_000 * 100;
    let scan = archive
        .scan_sessions(SessionScanQuery {
            from_ms: rg3_start,
            to_ms: rg3_end,
            gateway_id: None,
            ascending: true,
            offset: 10,
            limit: 25,
        })
        .unwrap();
    assert_eq!(scan.stats.parts_examined, 1);
    assert_eq!(scan.stats.row_groups_total, 3);
    assert_eq!(scan.stats.row_groups_decoded, 1);
    assert_eq!(scan.stats.row_groups_skipped, 2);
    assert_eq!(scan.total_matched, 2_000);
    assert_eq!(scan.rows.len(), 25);
    assert_eq!(scan.rows[0], rows[33_010]);
    assert_eq!(scan.rows[24], rows[33_034]);

    // Descending scan pagination.
    let desc = archive
        .scan_sessions(SessionScanQuery {
            from_ms: rg3_start,
            to_ms: rg3_end,
            gateway_id: Some(1),
            ascending: false,
            offset: 0,
            limit: 3,
        })
        .unwrap();
    assert_eq!(desc.rows[0], rows[34_999]);
    assert_eq!(desc.rows[1], rows[34_998]);
    assert_eq!(desc.rows[2], rows[34_997]);

    // .sidx O(log N) point lookup across all 3 row groups + miss.
    for probe_idx in [0, 16_383, 16_384, 32_767, 32_768, 34_999] {
        let found = archive
            .lookup_session(&rows[probe_idx].session_id)
            .unwrap()
            .expect("session should be found");
        assert_eq!(found, rows[probe_idx]);
    }
    assert!(
        archive
            .lookup_session("gw1:4:6:[c0,0,2,1]:1:[c6,33,64,1]:443:1:0")
            .unwrap()
            .is_none()
    );

    // dict_refs verification.
    let mut visited = Vec::new();
    archive
        .visit_dict_refs(|refs| visited.push(refs.clone()))
        .unwrap();
    assert_eq!(visited.len(), 1);
    assert_eq!(visited[0], compute_session_dict_refs(&rows));
}

#[test]
fn visit_window_streams_pruned_rows_without_global_map() {
    let dir = tempfile::tempdir().unwrap();
    let (archive, initial) = SessionArchive::open(dir.path()).unwrap();
    assert!(initial.is_none());

    let hour = 10 * HOUR_MS;
    let total = 35_000usize;
    let mut rows = Vec::with_capacity(total);
    for i in 0..total {
        let last_seen = hour + ((i as i64) * 100);
        let started = hour + ((i as i64) * 50);
        rows.push(make_session(1, started, last_seen, i as u64));
    }
    archive
        .cow_replace(
            None,
            &rows,
            &BTreeSet::new(),
            SessionArchiveState {
                sessions_retained_from_ms: 0,
                through: Some(100),
                checkpoint: Some(1),
            },
        )
        .unwrap();

    let from = hour + 33_000 * 100;
    let to = hour + 35_000 * 100;
    let mut seen = Vec::new();
    let stats = archive
        .visit_window(
            SessionScanQuery {
                from_ms: from,
                to_ms: to,
                gateway_id: None,
                ascending: true,
                offset: 0,
                limit: usize::MAX,
            },
            &mut |row| {
                seen.push(row.session_id.clone());
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(seen.len(), 2_000);
    assert_eq!(stats.row_groups_total, 3);
    assert_eq!(stats.row_groups_decoded, 1);
    assert_eq!(stats.row_groups_skipped, 2);
    assert_eq!(seen.first(), Some(&rows[33_000].session_id));
    assert_eq!(seen.last(), Some(&rows[34_999].session_id));

    // Gateway mismatch prunes the only part and yields no callbacks.
    let mut mismatched = 0usize;
    let stats = archive
        .visit_window(
            SessionScanQuery {
                from_ms: from,
                to_ms: to,
                gateway_id: Some(9),
                ascending: true,
                offset: 0,
                limit: usize::MAX,
            },
            &mut |_| {
                mismatched += 1;
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(mismatched, 0);
    assert_eq!(stats.parts_skipped, 1);
}

#[test]
fn sidx_handles_explicit_hash_collisions_across_row_groups() {
    let dir = tempfile::tempdir().unwrap();
    let hour = 2 * HOUR_MS;
    // 16,400 rows -> 2 row groups; inject a constant colliding hash for all rows.
    let mut rows: Vec<ColdSessionRow> = (0..16_400)
        .map(|i| make_session(1, hour + (i as i64), hour + (i as i64) * 10, i as u64))
        .collect();
    sort_session_rows(&mut rows);

    let colliding_hasher = |_: &str| 0xDEAD_BEEF_CAFE_BABEu64;
    let entry =
        seal_session_part_with_hasher(dir.path(), 1, false, &rows, colliding_hasher).unwrap();
    let sidx_path = dir.path().join(&entry.index_filename);

    // Every colliding ID resolves to its exact (row_group, row_offset).
    assert_eq!(
        lookup_in_sidx(&sidx_path, 0xDEAD_BEEF_CAFE_BABE, &rows[0].session_id).unwrap(),
        Some((0, 0))
    );
    assert_eq!(
        lookup_in_sidx(&sidx_path, 0xDEAD_BEEF_CAFE_BABE, &rows[16_383].session_id).unwrap(),
        Some((0, 16_383))
    );
    assert_eq!(
        lookup_in_sidx(&sidx_path, 0xDEAD_BEEF_CAFE_BABE, &rows[16_384].session_id).unwrap(),
        Some((1, 0))
    );
    assert_eq!(
        lookup_in_sidx(&sidx_path, 0xDEAD_BEEF_CAFE_BABE, &rows[16_399].session_id).unwrap(),
        Some((1, 15))
    );
    // Missing ID with the same colliding hash returns None.
    assert_eq!(
        lookup_in_sidx(&sidx_path, 0xDEAD_BEEF_CAFE_BABE, "gw1:nonexistent:0").unwrap(),
        None
    );
}

#[test]
fn session_cow_small_and_large_pin_isolation_cas_and_two_phase_reclaim() {
    let dir = tempfile::tempdir().unwrap();
    let (archive, _) = SessionArchive::open(dir.path()).unwrap();
    let archive = archive.with_cow_threshold(5);
    let hour = 5 * HOUR_MS;

    // Gen 1: small partition (3 rows <= cow_threshold 5).
    let mut rows_g1 = vec![
        make_session(1, hour + 10, hour + 100, 1),
        make_session(1, hour + 20, hour + 200, 2),
        make_session(1, hour + 30, hour + 300, 3),
    ];
    let g1 = archive
        .cow_replace(
            None,
            &rows_g1,
            &BTreeSet::new(),
            SessionArchiveState {
                sessions_retained_from_ms: 0,
                through: Some(1),
                checkpoint: None,
            },
        )
        .unwrap();
    assert_eq!(g1.generation, 1);
    let g1_part = g1.entries[0].filename.clone();

    // Pin Gen 1 for an active reader.
    let reader_g1 = archive.pin_for_query().unwrap().unwrap();
    assert_eq!(reader_g1.generation(), 1);

    // CAS mismatch rejected.
    let cas_err = archive
        .cow_replace(
            None,
            &rows_g1,
            &BTreeSet::new(),
            SessionArchiveState::default(),
        )
        .unwrap_err();
    assert_eq!(cas_err.kind(), ErrorKind::AlreadyExists);

    // Gen 2: COW update row[1] and remove row[2] -> rewrites small part.
    let mut updated = rows_g1[1].clone();
    updated.upload_bytes = 999_999;
    updated.revision = 2;
    let removed_id = rows_g1[2].session_id.clone();
    let g2 = archive
        .cow_replace(
            Some(1),
            &[updated.clone()],
            &BTreeSet::from([removed_id.clone()]),
            SessionArchiveState {
                sessions_retained_from_ms: 0,
                through: Some(2),
                checkpoint: None,
            },
        )
        .unwrap();
    assert_eq!(g2.generation, 2);
    assert_eq!(g2.total_rows, 2);

    // Old pinned reader still sees Gen 1 (3 rows, old upload_bytes), new reader sees Gen 2!
    let old_row = SessionArchive::lookup_in_snapshot(
        archive.directory(),
        archive.store(),
        &reader_g1,
        &rows_g1[1].session_id,
    )
    .unwrap()
    .unwrap();
    assert_eq!(old_row.upload_bytes, rows_g1[1].upload_bytes);
    assert!(
        SessionArchive::lookup_in_snapshot(
            archive.directory(),
            archive.store(),
            &reader_g1,
            &removed_id,
        )
        .unwrap()
        .is_some()
    );

    let new_row = archive
        .lookup_session(&rows_g1[1].session_id)
        .unwrap()
        .unwrap();
    assert_eq!(new_row.upload_bytes, 999_999);
    assert!(archive.lookup_session(&removed_id).unwrap().is_none());

    // Reclaim while Gen 1 is pinned keeps manifest-1.json and g1_part; with_unpinned skips.
    archive.store().reclaim(1, &[]).unwrap();
    assert!(archive.directory().join("manifest-1.json").exists());
    assert!(archive.directory().join(&g1_part).exists());
    let mut ran_unpinned = false;
    archive
        .store()
        .with_unpinned_generations(|_| {
            ran_unpinned = true;
            Ok(())
        })
        .unwrap();
    assert!(!ran_unpinned);

    // Drop Gen 1 pin -> reclaim removes manifest-1.json and old spart/sidx!
    drop(reader_g1);
    archive
        .store()
        .with_unpinned_generations(|m| {
            ran_unpinned = true;
            assert_eq!(m.unwrap().generation, 2);
            Ok(())
        })
        .unwrap();
    assert!(ran_unpinned);
    archive.store().reclaim(1, &[]).unwrap();
    assert!(!archive.directory().join("manifest-1.json").exists());
    assert!(!archive.directory().join(&g1_part).exists());

    // Gen 3: large partition (> cow_threshold=5) -> 8 rows in hour + 100ms..
    rows_g1.clear();
    let hour2 = 6 * HOUR_MS;
    let large_rows: Vec<ColdSessionRow> = (0..8)
        .map(|i| make_session(1, hour2 + i, hour2 + 10 + i * 10, 100 + i as u64))
        .collect();
    let g3 = archive
        .cow_replace(
            Some(2),
            &large_rows,
            &BTreeSet::new(),
            SessionArchiveState {
                sessions_retained_from_ms: 0,
                through: Some(3),
                checkpoint: None,
            },
        )
        .unwrap();
    assert_eq!(g3.generation, 3);

    // Pin Gen 3 while Gen 4 writes a COW delta part (`-cow-`) + superseded masking!
    let reader_g3 = archive.pin_for_query().unwrap().unwrap();
    let mut delta_row = large_rows[3].clone();
    delta_row.upload_bytes = 777_777;
    delta_row.revision = 5;
    let large_removed = large_rows[6].session_id.clone();
    let g4 = archive
        .cow_replace(
            Some(3),
            &[delta_row.clone()],
            &BTreeSet::from([large_removed.clone()]),
            SessionArchiveState {
                sessions_retained_from_ms: 0,
                through: Some(4),
                checkpoint: None,
            },
        )
        .unwrap();
    assert_eq!(g4.generation, 4);
    assert!(g4.entries.iter().any(|e| e.is_cow_delta));
    assert!(g4.superseded_sessions.contains_key(&delta_row.session_id));
    assert!(g4.superseded_sessions.contains_key(&large_removed));

    // Gen 3 reader sees old upload_bytes and removed row; Gen 4 sees updated & masked!
    assert_eq!(
        SessionArchive::lookup_in_snapshot(
            archive.directory(),
            archive.store(),
            &reader_g3,
            &delta_row.session_id,
        )
        .unwrap()
        .unwrap()
        .upload_bytes,
        large_rows[3].upload_bytes
    );
    assert_eq!(
        archive
            .lookup_session(&delta_row.session_id)
            .unwrap()
            .unwrap()
            .upload_bytes,
        777_777
    );
    assert!(archive.lookup_session(&large_removed).unwrap().is_none());

    // Scan deduplicates and masks superseded rows properly (7 surviving rows in hour2).
    let scan_h2 = archive
        .scan_sessions(SessionScanQuery {
            from_ms: hour2,
            to_ms: hour2 + HOUR_MS,
            gateway_id: None,
            ascending: true,
            offset: 0,
            limit: 50,
        })
        .unwrap();
    assert_eq!(scan_h2.total_matched, 7);
    assert_eq!(
        scan_h2
            .rows
            .iter()
            .find(|r| r.session_id == delta_row.session_id)
            .unwrap()
            .upload_bytes,
        777_777
    );
    assert!(!scan_h2.rows.iter().any(|r| r.session_id == large_removed));

    // `visit_window` must match the deduplicating scan on both the small-partition
    // rewrite (hour) and the large-partition COW-delta (hour2) states.
    let assert_visit_matches_scan = |from_ms: i64, to_ms: i64| {
        let scan = archive
            .scan_sessions(SessionScanQuery {
                from_ms,
                to_ms,
                gateway_id: None,
                ascending: true,
                offset: 0,
                limit: usize::MAX,
            })
            .unwrap();
        let mut visited = Vec::new();
        let stats = archive
            .visit_window(
                SessionScanQuery {
                    from_ms,
                    to_ms,
                    gateway_id: None,
                    ascending: true,
                    offset: 0,
                    limit: usize::MAX,
                },
                &mut |row| {
                    visited.push((row.session_id.clone(), row.upload_bytes));
                    Ok(())
                },
            )
            .unwrap();
        let mut expected: Vec<_> = scan
            .rows
            .iter()
            .map(|r| (r.session_id.clone(), r.upload_bytes))
            .collect();
        expected.sort();
        visited.sort();
        assert_eq!(visited, expected);
        assert_eq!(stats.rows_decoded, scan.stats.rows_decoded);
        assert_eq!(stats.parts_examined, scan.stats.parts_examined);
    };
    assert_visit_matches_scan(hour, hour + HOUR_MS);
    assert_visit_matches_scan(hour2, hour2 + HOUR_MS);

    // Compact fails with WouldBlock when current (Gen 4) is pinned;
    // when only old Gen 3 is pinned, compact publishes Gen 5 while reclaim preserves Gen 3!
    let reader_g4 = archive.pin_for_query().unwrap().unwrap();
    assert_eq!(archive.compact().unwrap_err().kind(), ErrorKind::WouldBlock);
    drop(reader_g4);

    assert!(archive.compact().unwrap());
    assert!(archive.directory().join("manifest-3.json").exists());
    drop(reader_g3);
    archive.store().reclaim(1, &[]).unwrap();
    assert!(!archive.directory().join("manifest-3.json").exists());

    let after_compact = archive.pin_for_query().unwrap().unwrap();
    assert!(
        !after_compact
            .manifest
            .entries
            .iter()
            .any(|e| e.is_cow_delta)
    );
    assert!(after_compact.manifest.superseded_sessions.is_empty());
    drop(after_compact);

    // Monotonic retention enforcement: dropping hour (5*HOUR_MS) retains only hour2 (6*HOUR_MS).
    let g_ret = archive.apply_retention(Some(5), hour2, Some(5)).unwrap();
    assert_eq!(g_ret.state.sessions_retained_from_ms, hour2);
    assert_eq!(g_ret.entries.len(), 1);
    assert_eq!(g_ret.entries[0].hour_bucket_ms, hour2);
    assert!(
        archive
            .lookup_session(&updated.session_id)
            .unwrap()
            .is_none()
    );

    // Decreasing sessions_retained_from_ms is rejected!
    let err = archive
        .cow_replace(
            Some(g_ret.generation),
            &[],
            &BTreeSet::new(),
            SessionArchiveState {
                sessions_retained_from_ms: hour,
                through: None,
                checkpoint: None,
            },
        )
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
}

#[test]
fn contrib_pullback_collision_and_cow_across_hours() {
    let dir = tempfile::tempdir().unwrap();
    let (archive, _) = ContribArchive::open(dir.path()).unwrap();
    let archive = archive.with_cow_threshold(4);

    let hour1 = 10 * HOUR_MS;
    let hour2 = 11 * HOUR_MS;
    let s1 = "gw1:4:6:[c0,0,2,1]:1001:[c6,33,64,1]:443:1:1000";
    let s2 = "gw1:4:6:[c0,0,2,2]:1002:[c6,33,64,1]:443:1:2000";
    let s3 = "gw1:4:6:[c0,0,2,3]:1003:[c6,33,64,1]:443:1:3000";

    // Write contributions for s1 across hour1 and hour2, plus s2 and s3 in hour1 (5 rows -> > cow_threshold 4).
    let rows_g1 = vec![
        make_contrib(1, s1, hour1 + 60_000, 10, 500),
        make_contrib(1, s1, hour1 + 120_000, 10, 600),
        make_contrib(1, s2, hour1 + 60_000, 20, 700),
        make_contrib(1, s2, hour1 + 180_000, 20, 800),
        make_contrib(1, s3, hour1 + 60_000, 30, 900),
        make_contrib(1, s1, hour2 + 60_000, 10, 1_100),
    ];

    let g1 = archive
        .append_contributions(
            None,
            &rows_g1,
            ContribArchiveState {
                retained_from_ms: 0,
                through: Some(10),
                checkpoint: None,
            },
        )
        .unwrap();
    assert_eq!(g1.entries.len(), 2);

    // Pull back all contributions for s1 (with min_event_at_ms / max_event_at_ms).
    let pulled_s1 = archive.pull_session_contributions(s1, None).unwrap();
    assert_eq!(pulled_s1.len(), 3);
    assert_eq!(pulled_s1[0].minute_start_ms, hour1 + 60_000);
    assert_eq!(pulled_s1[0].min_event_at_ms, hour1 + 61_000);
    assert_eq!(pulled_s1[0].max_event_at_ms, hour1 + 105_000);
    assert_eq!(pulled_s1[2].minute_start_ms, hour2 + 60_000);

    // Pull back with min_minute_ms filter skips hour1's first minute.
    let pulled_tail = archive
        .pull_session_contributions(s1, Some(hour1 + 120_000))
        .unwrap();
    assert_eq!(pulled_tail.len(), 2);

    // Large-partition COW on hour1 for s1 (e.g. late DPI re-attribution to app_id=999),
    // leaving hour2 untouched!
    let mut updated_s1_h1 = vec![
        make_contrib(1, s1, hour1 + 60_000, 999, 500),
        make_contrib(1, s1, hour1 + 120_000, 999, 600),
    ];
    for r in &mut updated_s1_h1 {
        r.contrib_version = 2;
    }

    let reader_g1 = archive.pin_for_query().unwrap().unwrap();
    let g2 = archive
        .cow_replace(
            Some(1),
            &updated_s1_h1,
            &BTreeSet::new(),
            ContribArchiveState {
                retained_from_ms: 0,
                through: Some(11),
                checkpoint: None,
            },
        )
        .unwrap();
    assert!(g2.entries.iter().any(|e| e.is_cow_delta));

    // Old pinned Gen 1 still sees app_id=10 in hour1; Gen 2 sees app_id=999 in hour1 AND
    // untouched hour2 (app_id=10)!
    let old_pulled = ContribArchive::pull_in_snapshot(
        archive.directory(),
        archive.store(),
        &reader_g1,
        s1,
        None,
        |id| xxh3_64(id.as_bytes()),
    )
    .unwrap();
    assert!(old_pulled.iter().all(|r| r.application_id == 10));

    let new_pulled = archive.pull_session_contributions(s1, None).unwrap();
    assert_eq!(new_pulled.len(), 3);
    assert_eq!(new_pulled[0].application_id, 999);
    assert_eq!(new_pulled[0].contrib_version, 2);
    assert_eq!(new_pulled[1].application_id, 999);
    assert_eq!(new_pulled[2].application_id, 10); // untouched hour2

    // Remove s3 across archive.
    let g3 = archive
        .cow_replace(
            Some(2),
            &[],
            &BTreeSet::from([s3.to_owned()]),
            ContribArchiveState {
                retained_from_ms: 0,
                through: Some(12),
                checkpoint: None,
            },
        )
        .unwrap();
    assert!(
        archive
            .pull_session_contributions(s3, None)
            .unwrap()
            .is_empty()
    );

    // Drop pin and compact hour1.
    drop(reader_g1);
    let _ = g3;
    assert!(archive.compact().unwrap());
    let compacted_s1 = archive.pull_session_contributions(s1, None).unwrap();
    assert_eq!(compacted_s1, new_pulled);
    assert!(
        archive
            .pull_session_contributions(s3, None)
            .unwrap()
            .is_empty()
    );

    // Contrib retention drops hour1 when retained_from_ms advances to hour2.
    let g_ret = archive.apply_retention(Some(4), hour2, Some(13)).unwrap();
    assert_eq!(g_ret.entries.len(), 1);
    assert_eq!(g_ret.entries[0].hour_bucket_ms, hour2);
    let after_ret = archive.pull_session_contributions(s1, None).unwrap();
    assert_eq!(after_ret.len(), 1);
    assert_eq!(after_ret[0].minute_start_ms, hour2 + 60_000);

    // dict_refs extraction.
    let mut dict_refs = Vec::new();
    archive
        .visit_dict_refs(|r| dict_refs.push(r.clone()))
        .unwrap();
    assert!(!dict_refs.is_empty());

    // Explicit .cidx hash collision test (two distinct sessions sharing identical session_key_hash).
    let col_dir = tempfile::tempdir().unwrap();
    let colliding_hasher = |_: &str| 0x1122_3344_5566_7788u64;
    let mut c1 = make_contrib(1, "colliding-session-A", hour1, 101, 42);
    let mut c2 = make_contrib(1, "colliding-session-B", hour1 + 60_000, 202, 84);
    c1.session_key_hash = 0x1122_3344_5566_7788;
    c2.session_key_hash = 0x1122_3344_5566_7788;
    let mut c_rows = vec![c1.clone(), c2.clone()];
    sort_contrib_rows(&mut c_rows);
    let c_entry =
        seal_contrib_part_with_hasher(col_dir.path(), 1, false, &c_rows, colliding_hasher).unwrap();
    let cidx_path = col_dir.path().join(&c_entry.index_filename);
    let slices = lookup_in_cidx(&cidx_path, 0x1122_3344_5566_7788).unwrap();
    assert_eq!(slices, vec![(0, 0, 2)]);
    // Verify via pull_in_snapshot that only the matching session_id is returned!
    let (col_store, _) = ColdManifestStore::<ContribArchiveState>::open(col_dir.path()).unwrap();
    // Place the sealed files inside contrib-archive subdir for ColdManifestStore::open.
    let sub_dir = col_dir.path().join("contrib-archive");
    fs::rename(
        col_dir.path().join(&c_entry.filename),
        sub_dir.join(&c_entry.filename),
    )
    .unwrap();
    fs::rename(
        col_dir.path().join(&c_entry.index_filename),
        sub_dir.join(&c_entry.index_filename),
    )
    .unwrap();
    let col_manifest = ColdManifest::new(
        1,
        2,
        vec![c_entry],
        ContribArchiveState::default(),
        Default::default(),
    );
    col_store.commit_cas(None, &col_manifest, false).unwrap();
    let snap = col_store.pin_for_query().unwrap().unwrap();
    let only_a = ContribArchive::pull_in_snapshot(
        col_store.directory(),
        &col_store,
        &snap,
        "colliding-session-A",
        None,
        colliding_hasher,
    )
    .unwrap();
    assert_eq!(only_a, vec![c1]);
    let only_b = ContribArchive::pull_in_snapshot(
        col_store.directory(),
        &col_store,
        &snap,
        "colliding-session-B",
        None,
        colliding_hasher,
    )
    .unwrap();
    assert_eq!(only_b, vec![c2]);
    assert_eq!(
        compute_contrib_dict_refs(&c_rows).application_ids,
        vec![101, 202]
    );
}

#[test]
fn fail_closed_corruption_detection_and_tmp_orphan_cleanup() {
    // 1. Session archive: .tmp + orphan cleanup on open, plus fail-closed on spart/sidx/manifest tampering.
    {
        let dir = tempfile::tempdir().unwrap();
        let (archive, _) = SessionArchive::open(dir.path()).unwrap();
        let hour = 4 * HOUR_MS;
        let rows = vec![
            make_session(1, hour + 10, hour + 100, 1),
            make_session(1, hour + 20, hour + 200, 2),
        ];
        let g1 = archive
            .cow_replace(
                None,
                &rows,
                &BTreeSet::new(),
                SessionArchiveState::default(),
            )
            .unwrap();
        let part_path = archive.directory().join(&g1.entries[0].filename);
        let sidx_path = archive.directory().join(&g1.entries[0].index_filename);

        // Plant .tmp and orphan files; open() must clean them while keeping referenced files.
        let tmp_part = archive.directory().join("spart-1-0-99.parquet.tmp");
        let tmp_manifest = archive.directory().join("manifest-99.json.tmp");
        let orphan_part = archive.directory().join("spart-1-0-88.parquet");
        let orphan_sidx = archive.directory().join("sidx-1-0-88.bin");
        fs::write(&tmp_part, b"partial").unwrap();
        fs::write(&tmp_manifest, b"{partial").unwrap();
        fs::write(&orphan_part, b"orphan").unwrap();
        fs::write(&orphan_sidx, b"orphan").unwrap();
        drop(archive);

        let (reopened, loaded) = SessionArchive::open(dir.path()).unwrap();
        assert_eq!(loaded.unwrap().generation, 1);
        assert!(!tmp_part.exists());
        assert!(!tmp_manifest.exists());
        assert!(!orphan_part.exists());
        assert!(!orphan_sidx.exists());
        assert!(part_path.exists());
        assert!(sidx_path.exists());
        drop(reopened);

        // Bit-flip sidx (same size) -> open() fails closed!
        let sidx_backup = fs::read(&sidx_path).unwrap();
        flip_middle_byte(&sidx_path);
        assert_eq!(
            SessionArchive::open(dir.path()).err().unwrap().kind(),
            ErrorKind::InvalidData
        );

        // Truncate sidx -> open() fails closed!
        truncate_by_half(&sidx_path);
        assert_eq!(
            SessionArchive::open(dir.path()).err().unwrap().kind(),
            ErrorKind::InvalidData
        );
        fs::write(&sidx_path, sidx_backup).unwrap();

        // Bit-flip spart (same size) -> open() fails closed!
        let part_backup = fs::read(&part_path).unwrap();
        flip_middle_byte(&part_path);
        assert_eq!(
            SessionArchive::open(dir.path()).err().unwrap().kind(),
            ErrorKind::InvalidData
        );

        // Truncate spart -> open() fails closed!
        truncate_by_half(&part_path);
        assert_eq!(
            SessionArchive::open(dir.path()).err().unwrap().kind(),
            ErrorKind::InvalidData
        );
        fs::write(&part_path, part_backup).unwrap();

        // Tamper manifest-1.json -> open() fails closed!
        let manifest_path = dir.path().join("sessions-archive/manifest-1.json");
        let manifest_backup = fs::read(&manifest_path).unwrap();
        truncate_by_half(&manifest_path);
        assert_eq!(
            SessionArchive::open(dir.path()).err().unwrap().kind(),
            ErrorKind::InvalidData
        );
        fs::write(&manifest_path, manifest_backup).unwrap();

        // dict_refs tampering caught by read_part_all.
        let (reopened2, loaded2) = SessionArchive::open(dir.path()).unwrap();
        let mut tampered_entry = loaded2.unwrap().entries[0].clone();
        tampered_entry.dict_refs = Some(ColdDictRefs {
            device_ids: vec![999_999],
            ..tampered_entry.dict_refs.unwrap()
        });
        assert_eq!(
            reopened2.read_part_all(&tampered_entry).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
    }

    // 2. Contrib archive: .tmp + orphan cleanup + cpart/cidx/manifest fail-closed.
    {
        let dir = tempfile::tempdir().unwrap();
        let (archive, _) = ContribArchive::open(dir.path()).unwrap();
        let hour = 4 * HOUR_MS;
        let rows = vec![make_contrib(1, "gw1:s1:100", hour + 60_000, 10, 500)];
        let g1 = archive
            .append_contributions(None, &rows, ContribArchiveState::default())
            .unwrap();
        let cpart_path = archive.directory().join(&g1.entries[0].filename);
        let cidx_path = archive.directory().join(&g1.entries[0].index_filename);

        let tmp_cidx = archive.directory().join("cidx-1-0-99.bin.tmp");
        let orphan_cpart = archive.directory().join("cpart-1-0-88.parquet");
        fs::write(&tmp_cidx, b"tmp").unwrap();
        fs::write(&orphan_cpart, b"orphan").unwrap();
        drop(archive);

        let (_, loaded) = ContribArchive::open(dir.path()).unwrap();
        assert_eq!(loaded.unwrap().generation, 1);
        assert!(!tmp_cidx.exists());
        assert!(!orphan_cpart.exists());

        // Bit-flip cidx -> fail-closed!
        let cidx_backup = fs::read(&cidx_path).unwrap();
        flip_middle_byte(&cidx_path);
        assert_eq!(
            ContribArchive::open(dir.path()).err().unwrap().kind(),
            ErrorKind::InvalidData
        );
        truncate_by_half(&cidx_path);
        assert_eq!(
            ContribArchive::open(dir.path()).err().unwrap().kind(),
            ErrorKind::InvalidData
        );
        fs::write(&cidx_path, cidx_backup).unwrap();

        // Bit-flip + truncate cpart -> fail-closed!
        flip_middle_byte(&cpart_path);
        assert_eq!(
            ContribArchive::open(dir.path()).err().unwrap().kind(),
            ErrorKind::InvalidData
        );
        truncate_by_half(&cpart_path);
        assert_eq!(
            ContribArchive::open(dir.path()).err().unwrap().kind(),
            ErrorKind::InvalidData
        );
    }
}

#[test]
fn sessions_and_contrib_locks_are_independent() {
    let dir = tempfile::tempdir().unwrap();
    let (sessions, _) = SessionArchive::open(dir.path()).unwrap();
    let (contrib, _) = ContribArchive::open(dir.path()).unwrap();

    let hour = HOUR_MS;
    sessions
        .cow_replace(
            None,
            &[make_session(1, hour + 1, hour + 100, 1)],
            &BTreeSet::new(),
            SessionArchiveState::default(),
        )
        .unwrap();
    let session_pin = sessions.pin_for_query().unwrap().unwrap();

    // Even while sessions manifest is pinned, contrib archive commits and compacts freely.
    contrib
        .append_contributions(
            None,
            &[make_contrib(1, "gw1:s:1", hour + 60_000, 10, 100)],
            ContribArchiveState::default(),
        )
        .unwrap();
    contrib
        .append_contributions(
            Some(1),
            &[make_contrib(1, "gw1:s:2", hour + 120_000, 11, 200)],
            ContribArchiveState::default(),
        )
        .unwrap();
    assert!(contrib.compact().unwrap());
    assert_eq!(session_pin.generation(), 1);
    let _ = io::Result::Ok(());
}

#[test]
fn cidx_handles_session_spanning_row_group_boundary() {
    let dir = tempfile::tempdir().unwrap();
    let (archive, _) = ContribArchive::open(dir.path()).unwrap();
    let hour = 8 * HOUR_MS;

    // 16,400 contributions for one session (spanning row group 0 and row group 1).
    let sid = "gw1:long-lived-session:8";
    let mut rows = Vec::with_capacity(16_400);
    for i in 0..16_400u64 {
        rows.push(make_contrib(
            1,
            sid,
            hour + ((i % 60) as i64) * 60_000,
            10 + i,
            100 + i,
        ));
    }

    let manifest = archive
        .append_contributions(None, &rows, ContribArchiveState::default())
        .unwrap();
    let cidx_path = archive
        .directory()
        .join(&manifest.entries[0].index_filename);
    let slices = lookup_in_cidx(&cidx_path, xxh3_64(sid.as_bytes())).unwrap();
    assert_eq!(slices, vec![(0, 0, 16_384), (1, 0, 16)]);

    let pulled = archive.pull_session_contributions(sid, None).unwrap();
    assert_eq!(pulled.len(), 16_400);
}

#[cfg(unix)]
#[test]
fn failed_directory_sync_invalidates_the_generation_hint() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _) = ColdManifestStore::<ContribArchiveState>::open(dir.path()).unwrap();
    let first = ColdManifest::new(
        1,
        1,
        vec![],
        ContribArchiveState::default(),
        Default::default(),
    );
    store.commit_cas(None, &first, false).unwrap();
    assert_eq!(store.generation_hint(), Some(1));

    store.set_fail_directory_sync(true);
    let second = ColdManifest::new(
        2,
        1,
        vec![],
        ContribArchiveState::default(),
        Default::default(),
    );
    assert!(store.commit_cas(Some(1), &second, false).is_err());
    // The rename made generation 2 visible; the hint must stop serving the
    // old generation to fast-path cache hits.
    assert_eq!(store.generation_hint(), None);
    let pin = store.pin_for_query().unwrap().unwrap();
    assert_eq!(pin.generation(), 2);
    drop(pin);
    store.refresh_generation_hint(2);
    assert_eq!(store.generation_hint(), Some(2));
    store.set_fail_directory_sync(false);
}
