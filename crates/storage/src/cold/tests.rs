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
    ColdDictRefs, ColdManifest, ColdManifestStore, ContribArchiveState, GenerationHint, HOUR_MS,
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
    assert_eq!(store.generation_hint(), GenerationHint::Known(1));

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
        GenerationHint::Known(1),
        "a failed commit must not advance the hint"
    );
    drop(pin);
    store.commit_cas(Some(1), &second, true).unwrap();
    assert_eq!(store.generation_hint(), GenerationHint::Known(2));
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
        .visit_window_unordered(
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

    let mut mismatched = 0usize;
    let stats = archive
        .visit_window_unordered(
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
    let mut rows: Vec<ColdSessionRow> = (0..16_400)
        .map(|i| make_session(1, hour + (i as i64), hour + (i as i64) * 10, i as u64))
        .collect();
    sort_session_rows(&mut rows);

    let colliding_hasher = |_: &str| 0xDEAD_BEEF_CAFE_BABEu64;
    let entry =
        seal_session_part_with_hasher(dir.path(), 1, false, &rows, colliding_hasher).unwrap();
    let sidx_path = dir.path().join(&entry.index_filename);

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

    let reader_g1 = archive.pin_for_query().unwrap().unwrap();
    assert_eq!(reader_g1.generation(), 1);

    let cas_err = archive
        .cow_replace(
            None,
            &rows_g1,
            &BTreeSet::new(),
            SessionArchiveState::default(),
        )
        .unwrap_err();
    assert_eq!(cas_err.kind(), ErrorKind::AlreadyExists);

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
    let error = archive
        .store()
        .reclaim_with(1, &[], |_| {
            Err(std::io::Error::other(
                "interrupted after manifest retirement",
            ))
        })
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Other);
    assert!(!archive.directory().join("manifest-1.json").exists());
    assert!(archive.directory().join(&g1_part).exists());
    drop(archive);
    let (archive, current) = SessionArchive::open(dir.path()).unwrap();
    let archive = archive.with_cow_threshold(5);
    assert_eq!(current.unwrap().generation, 2);
    assert_eq!(
        archive
            .lookup_session(&updated.session_id)
            .unwrap()
            .unwrap()
            .upload_bytes,
        999_999
    );
    assert!(!archive.directory().join(&g1_part).exists());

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
            .visit_window_unordered(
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

    let pulled_s1 = archive.pull_session_contributions(s1, None).unwrap();
    assert_eq!(pulled_s1.len(), 3);
    assert_eq!(pulled_s1[0].minute_start_ms, hour1 + 60_000);
    assert_eq!(pulled_s1[0].min_event_at_ms, hour1 + 61_000);
    assert_eq!(pulled_s1[0].max_event_at_ms, hour1 + 105_000);
    assert_eq!(pulled_s1[2].minute_start_ms, hour2 + 60_000);

    let pulled_tail = archive
        .pull_session_contributions(s1, Some(hour1 + 120_000))
        .unwrap();
    assert_eq!(pulled_tail.len(), 2);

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
    assert_eq!(new_pulled[2].application_id, 10);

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

    let g_ret = archive.apply_retention(Some(4), hour2, Some(13)).unwrap();
    assert_eq!(g_ret.entries.len(), 1);
    assert_eq!(g_ret.entries[0].hour_bucket_ms, hour2);
    let after_ret = archive.pull_session_contributions(s1, None).unwrap();
    assert_eq!(after_ret.len(), 1);
    assert_eq!(after_ret[0].minute_start_ms, hour2 + 60_000);

    let mut dict_refs = Vec::new();
    archive
        .visit_dict_refs(|r| dict_refs.push(r.clone()))
        .unwrap();
    assert!(!dict_refs.is_empty());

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
    let (col_store, _) = ColdManifestStore::<ContribArchiveState>::open(col_dir.path()).unwrap();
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

        let sidx_backup = fs::read(&sidx_path).unwrap();
        flip_middle_byte(&sidx_path);
        assert_eq!(
            SessionArchive::open(dir.path()).err().unwrap().kind(),
            ErrorKind::InvalidData
        );

        truncate_by_half(&sidx_path);
        assert_eq!(
            SessionArchive::open(dir.path()).err().unwrap().kind(),
            ErrorKind::InvalidData
        );
        fs::write(&sidx_path, sidx_backup).unwrap();

        let part_backup = fs::read(&part_path).unwrap();
        flip_middle_byte(&part_path);
        assert_eq!(
            SessionArchive::open(dir.path()).err().unwrap().kind(),
            ErrorKind::InvalidData
        );

        truncate_by_half(&part_path);
        assert_eq!(
            SessionArchive::open(dir.path()).err().unwrap().kind(),
            ErrorKind::InvalidData
        );
        fs::write(&part_path, part_backup).unwrap();

        let manifest_path = dir.path().join("sessions-archive/manifest-1.json");
        let manifest_backup = fs::read(&manifest_path).unwrap();
        truncate_by_half(&manifest_path);
        assert_eq!(
            SessionArchive::open(dir.path()).err().unwrap().kind(),
            ErrorKind::InvalidData
        );
        fs::write(&manifest_path, manifest_backup).unwrap();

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
    assert_eq!(store.generation_hint(), GenerationHint::Known(1));

    store.set_fail_directory_sync(true);
    let second = ColdManifest::new(
        2,
        1,
        vec![],
        ContribArchiveState::default(),
        Default::default(),
    );
    assert!(store.commit_cas(Some(1), &second, false).is_err());
    assert_eq!(store.generation_hint(), GenerationHint::Unknown);
    let pin = store.pin_for_query().unwrap().unwrap();
    assert_eq!(pin.generation(), 2);
    drop(pin);
    store.refresh_generation_hint(2);
    assert_eq!(store.generation_hint(), GenerationHint::Known(2));
    store.set_fail_directory_sync(false);
}

#[test]
fn session_compact_merges_bounded_batch_of_busy_hour_exceeding_working_set() {
    let dir = tempfile::tempdir().unwrap();
    let (archive, _) = SessionArchive::open(dir.path()).unwrap();
    let archive = archive.with_cow_threshold(0); // force COW delta so supersession is exercised
    let hour = 9 * HOUR_MS;

    let mut generation = None;
    let mut batches: Vec<Vec<ColdSessionRow>> = Vec::new();
    for part_idx in 0..3u64 {
        let rows: Vec<ColdSessionRow> = (0..6_000u64)
            .map(|i| {
                let seq_id = part_idx * 6_000 + i;
                let started = hour + seq_id as i64;
                make_session(1, started, started + 60_000, seq_id)
            })
            .collect();
        let manifest = archive
            .cow_replace(
                generation,
                &rows,
                &BTreeSet::new(),
                SessionArchiveState::default(),
            )
            .unwrap();
        generation = Some(manifest.generation);
        batches.push(rows);
    }

    // Supersede a session in the first part via COW delta.
    let mut updated = batches[0][42].clone();
    updated.upload_bytes = 999_999;
    updated.revision = 2;
    let manifest = archive
        .cow_replace(
            generation,
            std::slice::from_ref(&updated),
            &BTreeSet::new(),
            SessionArchiveState::default(),
        )
        .unwrap();
    assert_eq!(manifest.entries.len(), 4);
    assert!(manifest.total_rows > super::session::MAX_COMPACTION_WORKING_SET_ROWS);
    assert!(!manifest.superseded_sessions.is_empty());

    let untouched_id = batches[2][7].session_id.clone();
    let before_updated = archive
        .lookup_session(&updated.session_id)
        .unwrap()
        .unwrap();
    let before_untouched = archive.lookup_session(&untouched_id).unwrap().unwrap();

    // First compaction merges a bounded subset (<= MAX_COMPACTION_WORKING_SET_ROWS).
    assert!(archive.compact().unwrap());
    let after_first = archive.pin_for_query().unwrap().unwrap();
    assert_eq!(after_first.manifest.entries.len(), 2);
    assert!(
        after_first
            .manifest
            .entries
            .iter()
            .all(|e| e.row_count <= super::session::MAX_COMPACTION_WORKING_SET_ROWS)
    );
    drop(after_first);
    assert_eq!(
        archive
            .lookup_session(&updated.session_id)
            .unwrap()
            .unwrap(),
        before_updated
    );
    assert_eq!(
        archive.lookup_session(&untouched_id).unwrap().unwrap(),
        before_untouched
    );

    // Remaining parts no longer fit together; compaction terminates cleanly.
    assert!(!archive.compact().unwrap());

    // Reopen and verify exact rows are preserved.
    drop(archive);
    let (reopened, _) = SessionArchive::open(dir.path()).unwrap();
    assert_eq!(
        reopened
            .lookup_session(&updated.session_id)
            .unwrap()
            .unwrap(),
        before_updated
    );
    assert_eq!(
        reopened.lookup_session(&untouched_id).unwrap().unwrap(),
        before_untouched
    );
}

#[test]
fn contrib_compact_reduces_busy_hour_exceeding_working_set_and_preserves_supersession() {
    let dir = tempfile::tempdir().unwrap();
    let (archive, _) = ContribArchive::open(dir.path()).unwrap();
    let archive = archive.with_cow_threshold(0); // force COW delta so superseded_sessions is exercised
    let hour = 9 * HOUR_MS;

    let mut generation = None;
    for part_idx in 0..5u64 {
        let mut rows = Vec::with_capacity(4_000);
        for i in 0..4_000u64 {
            let sid = format!("gw1:busy:{part_idx}:{i}");
            rows.push(make_contrib(
                1,
                &sid,
                hour + ((i % 60) as i64) * 60_000,
                10 + part_idx,
                100 + i,
            ));
        }
        let manifest = archive
            .append_contributions(generation, &rows, ContribArchiveState::default())
            .unwrap();
        generation = Some(manifest.generation);
    }

    // Supersede a session in part 0 via COW delta.
    let updated = make_contrib(1, "gw1:busy:0:42", hour + 42 * 60_000, 99, 9999);
    let manifest = archive
        .cow_replace(
            generation,
            std::slice::from_ref(&updated),
            &BTreeSet::new(),
            ContribArchiveState::default(),
        )
        .unwrap();
    assert_eq!(manifest.entries.len(), 6);
    assert!(manifest.total_rows > super::contrib::MAX_COMPACTION_WORKING_SET_ROWS);
    assert!(!manifest.superseded_sessions.is_empty());

    let before_updated = archive
        .pull_session_contributions("gw1:busy:0:42", None)
        .unwrap();
    let before_untouched = archive
        .pull_session_contributions("gw1:busy:4:7", None)
        .unwrap();

    // First compaction merges a bounded subset (<= MAX_COMPACTION_WORKING_SET_ROWS).
    assert!(archive.compact().unwrap());
    let after_first = archive.pin_for_query().unwrap().unwrap();
    assert!(after_first.manifest.entries.len() < 6);
    assert!(
        after_first
            .manifest
            .entries
            .iter()
            .all(|e| e.row_count <= super::contrib::MAX_COMPACTION_WORKING_SET_ROWS)
    );
    // Remaining uncompacted parts still require supersession metadata to stay intact.
    assert!(!after_first.manifest.superseded_sessions.is_empty());
    drop(after_first);

    assert_eq!(
        archive
            .pull_session_contributions("gw1:busy:0:42", None)
            .unwrap(),
        before_updated
    );
    assert_eq!(
        archive
            .pull_session_contributions("gw1:busy:4:7", None)
            .unwrap(),
        before_untouched
    );

    // Further compactions terminate cleanly without looping forever.
    let mut rounds = 0;
    while archive.compact().unwrap() {
        rounds += 1;
        assert!(rounds < 10, "compaction must converge and terminate");
    }
    let final_pin = archive.pin_for_query().unwrap().unwrap();
    assert_eq!(final_pin.manifest.entries.len(), 2);
    drop(final_pin);

    // Reopen and verify exact rows are preserved.
    drop(archive);
    let (reopened, _) = ContribArchive::open(dir.path()).unwrap();
    assert_eq!(
        reopened
            .pull_session_contributions("gw1:busy:0:42", None)
            .unwrap(),
        before_updated
    );
    assert_eq!(
        reopened
            .pull_session_contributions("gw1:busy:4:7", None)
            .unwrap(),
        before_untouched
    );
}

#[test]
fn contrib_pull_verifies_only_index_for_non_matching_parts_and_detects_corrupt_match() {
    let dir = tempfile::tempdir().unwrap();
    let (archive, _) = ContribArchive::open(dir.path()).unwrap();
    let hour = 10 * HOUR_MS;

    // Pick two sessions in part A whose hashes bracket target_session in part B
    // so part A passes the min/max hash filter and its cidx must be consulted.
    let target = "gw1:target-session:10";
    let target_hash = xxh3_64(target.as_bytes());
    let mut low = None;
    let mut high = None;
    for i in 0..1_000u64 {
        let candidate = format!("gw1:other:{i}");
        let h = xxh3_64(candidate.as_bytes());
        if h < target_hash && low.is_none() {
            low = Some(candidate);
        } else if h > target_hash && high.is_none() {
            high = Some(candidate);
        }
        if low.is_some() && high.is_some() {
            break;
        }
    }
    let low = low.unwrap();
    let high = high.unwrap();

    let g1 = archive
        .append_contributions(
            None,
            &[
                make_contrib(1, &low, hour + 60_000, 10, 100),
                make_contrib(1, &high, hour + 120_000, 10, 200),
            ],
            ContribArchiveState::default(),
        )
        .unwrap();
    let g2 = archive
        .append_contributions(
            Some(g1.generation),
            &[make_contrib(1, target, hour + 180_000, 20, 300)],
            ContribArchiveState::default(),
        )
        .unwrap();
    let other_part = &g2.entries[0];
    let target_part = &g2.entries[1];
    let other_data = archive.directory().join(&other_part.filename);
    let other_idx = archive.directory().join(&other_part.index_filename);
    let target_data = archive.directory().join(&target_part.filename);

    // Corrupt part A's Parquet data file while leaving its cidx intact:
    // pulling `target` does not match part A in cidx, so it must NOT hash part A's Parquet.
    let other_data_backup = fs::read(&other_data).unwrap();
    flip_middle_byte(&other_data);
    let pulled = archive.pull_session_contributions(target, None).unwrap();
    assert_eq!(pulled.len(), 1);
    assert_eq!(pulled[0].upload_bytes, 300);
    fs::write(&other_data, other_data_backup).unwrap();

    // Corrupting part B's Parquet data file MUST fail closed when pulling `target`.
    let target_data_backup = fs::read(&target_data).unwrap();
    flip_middle_byte(&target_data);
    assert_eq!(
        archive
            .pull_session_contributions(target, None)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidData
    );
    fs::write(&target_data, target_data_backup).unwrap();

    // Corrupting part A's cidx file MUST fail closed because part A's index is scanned.
    let other_idx_backup = fs::read(&other_idx).unwrap();
    flip_middle_byte(&other_idx);
    assert_eq!(
        archive
            .pull_session_contributions(target, None)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidData
    );
    fs::write(&other_idx, other_idx_backup).unwrap();
}

#[test]
fn session_cow_skips_unrelated_historical_parts_and_batches_sidx_opens() {
    let dir = tempfile::tempdir().unwrap();
    let (archive, _) = SessionArchive::open(dir.path()).unwrap();
    let old_hour = 2 * HOUR_MS;
    let mid_hour = 6 * HOUR_MS;
    let fresh_hour = 10 * HOUR_MS;

    let g1 = archive
        .cow_replace(
            None,
            &[
                make_session(1, old_hour + 1_000, old_hour + 5_000, 1),
                make_session(1, old_hour + 2_000, old_hour + 6_000, 2),
            ],
            &BTreeSet::new(),
            SessionArchiveState::default(),
        )
        .unwrap();

    let mid_first = make_session(1, mid_hour + 1_000, mid_hour + 10_000, 10);
    let mid_last = make_session(1, mid_hour + 20_000, mid_hour + 30_000, 11);
    let g2 = archive
        .cow_replace(
            Some(g1.generation),
            &[mid_first.clone(), mid_last.clone()],
            &BTreeSet::new(),
            SessionArchiveState::default(),
        )
        .unwrap();
    let mid_entry = g2
        .entries
        .iter()
        .find(|e| e.hour_bucket_ms == mid_hour)
        .unwrap()
        .clone();
    let mid_sidx = archive.directory().join(&mid_entry.index_filename);
    let mid_data = archive.directory().join(&mid_entry.filename);

    // 1. Archiving 16 fresh sessions from `fresh_hour` must skip both unrelated
    // historical parts completely (0 `.sidx` opens).
    let opens_before_fresh = archive.test_sidx_opens();
    let fresh_rows: Vec<ColdSessionRow> = (0..16u64)
        .map(|i| {
            make_session(
                1,
                fresh_hour + (i as i64) * 1_000,
                fresh_hour + (i as i64) * 1_000 + 500,
                100 + i,
            )
        })
        .collect();
    let g3 = archive
        .cow_replace(
            Some(g2.generation),
            &fresh_rows,
            &BTreeSet::new(),
            SessionArchiveState::default(),
        )
        .unwrap();
    assert_eq!(g3.entries.len(), 3);
    assert_eq!(
        archive.test_sidx_opens(),
        opens_before_fresh,
        "fresh sessions outside historical started_at_ms ranges must open 0 sidx files"
    );

    // 2. Archiving 16 brand-new sessions whose `started_at_ms` all fall inside `mid_hour`'s
    // [min_started_at_ms, max_started_at_ms] must open `mid_hour`'s `.sidx` exactly ONCE
    // (batched), not 16 times, and still skip `old_hour` and `fresh_hour`.
    let opens_before_overlap = archive.test_sidx_opens();
    let overlapping_misses: Vec<ColdSessionRow> = (0..16u64)
        .map(|i| {
            make_session(
                1,
                mid_hour + 2_000 + (i as i64) * 500,
                fresh_hour + 50_000 + (i as i64) * 100,
                200 + i,
            )
        })
        .collect();
    let g4 = archive
        .cow_replace(
            Some(g3.generation),
            &overlapping_misses,
            &BTreeSet::new(),
            SessionArchiveState::default(),
        )
        .unwrap();
    assert_eq!(
        archive.test_sidx_opens(),
        opens_before_overlap + 1,
        "overlapping batch must open the candidate sidx exactly once"
    );

    // 3. Point lookup of a non-matching session whose started_at falls in `mid_hour`
    // only verifies `.sidx` and does NOT hash `mid_hour`'s `.parquet` when missed.
    let mid_data_backup = fs::read(&mid_data).unwrap();
    flip_middle_byte(&mid_data);
    assert!(
        archive
            .lookup_session("gw1:4:6:[c0,0,2,99]:55555:[c6,33,64,1]:443:1:21605000")
            .unwrap()
            .is_none()
    );

    // 4. Updating an existing session in `mid_hour` hits `mid_hour`'s sidx and rewrites
    // its Parquet, so the corrupted Parquet MUST fail closed with InvalidData.
    let mut mid_updated = mid_first.clone();
    mid_updated.revision += 1;
    mid_updated.upload_bytes += 500;
    assert_eq!(
        archive
            .cow_replace(
                Some(g4.generation),
                std::slice::from_ref(&mid_updated),
                &BTreeSet::new(),
                SessionArchiveState::default(),
            )
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidData
    );
    fs::write(&mid_data, mid_data_backup).unwrap();

    // 5. Corrupting `mid_hour`'s sidx MUST fail closed when a candidate overlaps its range.
    let mid_sidx_backup = fs::read(&mid_sidx).unwrap();
    flip_middle_byte(&mid_sidx);
    assert_eq!(
        archive
            .cow_replace(
                Some(g4.generation),
                std::slice::from_ref(&mid_updated),
                &BTreeSet::new(),
                SessionArchiveState::default(),
            )
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidData
    );
    fs::write(&mid_sidx, mid_sidx_backup).unwrap();

    // 6. With files restored, batched update in `mid_hour` succeeds and preserves latest revision.
    let g5 = archive
        .cow_replace(
            Some(g4.generation),
            &[mid_updated.clone()],
            &BTreeSet::new(),
            SessionArchiveState::default(),
        )
        .unwrap();
    assert_eq!(g5.generation, g4.generation + 1);
    let fetched = archive
        .lookup_session(&mid_updated.session_id)
        .unwrap()
        .expect("updated session must be readable");
    assert_eq!(fetched.revision, mid_updated.revision);
    assert_eq!(fetched.upload_bytes, mid_updated.upload_bytes);
}
