use arrow_array::UInt64Array;
use netqmon_protocol::v1::{Direction, FlowScope};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::metadata::RowGroupMetaData;

use super::*;
use crate::fact::{
    ApplicationId, CategoryId, DeviceId, DomainId, GatewayId, IpVersion, OrganizationId,
    ProtocolId, RemoteIpId, TrafficFact,
};
use crate::seal::seal;

fn fact(bucket_start_ms: i64) -> TrafficFact {
    TrafficFact {
        gateway_id: GatewayId(1),
        scope: FlowScope::Internet,
        direction: Direction::Upload,
        protocol: 6,
        ip_version: IpVersion::V4,
        device_id: DeviceId(u64::MAX),
        application_id: ApplicationId(3),
        category_id: CategoryId(4),
        organization_id: OrganizationId(5),
        protocol_id: ProtocolId(6),
        domain_id: DomainId(7),
        remote_ip_id: RemoteIpId(8),
        upload_bytes: u64::MAX,
        download_bytes: 13,
        packets: 2,
        flow_count: 1,
        bucket_start_ms,
        bucket_ms: 60_000,
    }
}

#[test]
fn seal_writes_parquet_readable_back_with_same_totals() {
    let dir = tempfile::tempdir().unwrap();
    let mut facts = vec![fact(-60_000); 65_536];
    facts.push(fact(0));
    let part = seal(dir.path(), 7, &facts).unwrap();
    assert_eq!(part.filename, "part--60000-0-7.parquet");
    assert!(!dir.path().join(format!("{}.tmp", part.filename)).exists());
    assert_eq!(part.row_count, 65_537);
    assert_eq!((part.min_bucket_ms, part.max_bucket_ms), (-60_000, 0));

    let manifest = Manifest::new(1, vec![part]);
    commit(dir.path(), &manifest).unwrap();
    let snapshot = load_current(dir.path()).unwrap().snapshot.unwrap();
    let entry = &snapshot.entries_for_query().unwrap()[0];
    let reader = ParquetRecordBatchReaderBuilder::try_new(
        File::open(dir.path().join(&entry.filename)).unwrap(),
    )
    .unwrap();
    assert_eq!(reader.schema().fields().len(), 18);
    let groups = reader.metadata().row_groups();
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0].num_rows(), 65_536);
    assert_eq!(groups[1].num_rows(), 1);
    assert!(
        groups
            .iter()
            .flat_map(RowGroupMetaData::columns)
            .all(|column| {
                column.compression() == Compression::ZSTD(ZstdLevel::try_new(1).unwrap())
            })
    );

    let mut rows = 0usize;
    let mut totals = [0u128; 4];
    for batch in reader.build().unwrap() {
        let batch = batch.unwrap();
        rows += batch.num_rows();
        for (total, name) in
            totals
                .iter_mut()
                .zip(["upload_bytes", "download_bytes", "packets", "flow_count"])
        {
            let column = batch
                .column_by_name(name)
                .unwrap()
                .as_any()
                .downcast_ref::<UInt64Array>()
                .unwrap();
            *total += column
                .values()
                .iter()
                .copied()
                .map(u128::from)
                .sum::<u128>();
        }
    }
    assert_eq!(rows, facts.len());
    assert_eq!(
        totals,
        [u128::from(u64::MAX), 13, 2, 1].map(|count| count * rows as u128)
    );
}

#[test]
fn manifest_commit_is_atomic_on_crash_before_rename() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    commit(path, &Manifest::new(1, vec![])).unwrap();

    let next = Manifest::new(2, vec![seal(path, 1, &[fact(0)]).unwrap()]);
    let temp_path = path.join("manifest-2.json.tmp");
    let mut temp = File::create(&temp_path).unwrap();
    serde_json::to_writer(&mut temp, &next).unwrap();
    temp.sync_all().unwrap();
    drop(temp);
    fs::write(path.join("manifest-99.json.tmp"), b"partial").unwrap();

    let before = load_current(path).unwrap().snapshot.unwrap();
    assert_eq!(before.generation(), 1);
    assert!(before.entries_for_query().unwrap().is_empty());

    commit(path, &next).unwrap();
    assert!(!temp_path.exists());
    let after = load_current(path).unwrap().snapshot.unwrap();
    assert_eq!(after.generation(), 2);
    assert_eq!(after.entries_for_query().unwrap(), &next.entries);
}

#[test]
fn orphan_part_file_is_ignored_and_reported() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    let part = seal(path, 1, &[fact(0)]).unwrap();
    let orphan = seal(path, 2, &[fact(60_000)]).unwrap();
    let before = load_current(path).unwrap();
    assert!(before.snapshot.is_none());
    assert_eq!(
        before.orphan_parts,
        [path.join(&part.filename), path.join(&orphan.filename)]
    );

    commit(path, &Manifest::new(1, vec![part.clone()])).unwrap();
    fs::write(path.join(format!("{}.tmp", orphan.filename)), b"partial").unwrap();
    let after = load_current(path).unwrap();
    assert_eq!(after.orphan_parts, [path.join(orphan.filename)]);
    assert_eq!(
        after.snapshot.unwrap().entries_for_query().unwrap(),
        &[part]
    );
}

#[test]
fn generation_increases_monotonically_and_reader_pins_generation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    let facts = [fact(0)];
    let first = seal(path, 1, &facts).unwrap();
    let current = Manifest::new(1, vec![first.clone()]);
    commit(path, &current).unwrap();
    let reader = load_current(path).unwrap().snapshot.unwrap();

    assert_eq!(seal(path, 1, &facts).unwrap(), first);
    commit(path, &current).unwrap();
    let changed = [TrafficFact {
        packets: 3,
        ..fact(0)
    }];
    assert_eq!(
        seal(path, 1, &changed).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert!(commit(path, &Manifest::new(1, vec![])).is_err());
    assert!(commit(path, &Manifest::new(3, vec![])).is_err());
    assert!(commit(path, &Manifest::new(2, vec![first.clone(), first.clone()])).is_err());

    let second = seal(path, 2, &[fact(60_000)]).unwrap();
    commit(path, &Manifest::new(2, vec![second.clone()])).unwrap();
    let loaded = load_current(path).unwrap();
    assert!(loaded.orphan_parts.is_empty());
    let latest = loaded.snapshot.unwrap();
    assert_eq!(latest.generation(), 2);
    assert_eq!(latest.entries_for_query().unwrap(), &[second]);
    assert_eq!(reader.generation(), 1);
    assert_eq!(reader.entries_for_query().unwrap(), &[first]);
    assert!(commit(path, &current).is_err());
}

#[test]
fn reclaim_keeps_pinned_generation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    let oldest = seal(path, 1, &[fact(0)]).unwrap();
    let shared = seal(path, 2, &[fact(60_000)]).unwrap();
    commit(path, &Manifest::new(1, vec![oldest.clone()])).unwrap();
    let reader = load_current(path).unwrap().snapshot.unwrap();
    commit(path, &Manifest::new(2, vec![shared.clone()])).unwrap();
    commit(path, &Manifest::new(3, vec![shared.clone()])).unwrap();

    reclaim(path, 2, &[]).unwrap();
    assert!(path.join("manifest-2.json").exists());
    reclaim(path, 1, &[2]).unwrap();
    assert!(path.join("manifest-2.json").exists());

    reclaim(path, 1, &[]).unwrap();
    assert!(!path.join("manifest-2.json").exists());
    assert!(path.join(&shared.filename).exists());
    assert!(path.join("manifest-1.json").exists());
    assert!(path.join(&oldest.filename).exists());

    assert_eq!(
        reader.entries_for_query().unwrap(),
        std::slice::from_ref(&oldest)
    );
    drop(reader);
    reclaim(path, 0, &[]).unwrap();
    assert!(!path.join("manifest-1.json").exists());
    assert!(!path.join(oldest.filename).exists());
    assert!(path.join("manifest-3.json").exists());
    assert!(path.join(shared.filename).exists());
}

#[test]
fn checksum_mismatch_marks_part_invalid() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    let part = seal(path, 1, &[fact(0)]).unwrap();
    commit(path, &Manifest::new(1, vec![part.clone()])).unwrap();

    let part_path = path.join(&part.filename);
    let mut corrupt = fs::read(&part_path).unwrap();
    corrupt[4] ^= 1;
    fs::write(&part_path, corrupt).unwrap();

    assert!(commit(path, &Manifest::new(2, vec![part.clone()])).is_err());
    let snapshot = load_current(path).unwrap().snapshot.unwrap();
    assert_eq!(snapshot.generation(), 1);
    assert_eq!(snapshot.invalid_parts().len(), 1);
    assert_eq!(snapshot.invalid_parts()[0].0, part.filename);
    assert_eq!(
        snapshot.entries_for_query().unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn seal_populates_sorted_dedup_dict_refs_and_validate_rejects_tampering() {
    let dir = tempfile::tempdir().unwrap();
    let facts = vec![
        TrafficFact {
            domain_id: DomainId(9),
            remote_ip_id: RemoteIpId(12),
            ..fact(0)
        },
        TrafficFact {
            domain_id: DomainId(0),
            remote_ip_id: RemoteIpId(8),
            ..fact(0)
        },
        TrafficFact {
            domain_id: DomainId(7),
            remote_ip_id: RemoteIpId(12),
            ..fact(0)
        },
        TrafficFact {
            domain_id: DomainId(9),
            remote_ip_id: RemoteIpId(8),
            ..fact(0)
        },
    ];
    let part = seal(dir.path(), 1, &facts).unwrap();
    assert_eq!(
        part.dict_refs,
        Some(PartDictRefs {
            domain_ids: vec![0, 7, 9],
            remote_ip_ids: vec![8, 12],
        })
    );
    Manifest::new(1, vec![part.clone()]).validate().unwrap();

    for bad_refs in [
        PartDictRefs {
            domain_ids: vec![],
            remote_ip_ids: vec![8],
        },
        PartDictRefs {
            domain_ids: vec![0, 7],
            remote_ip_ids: vec![],
        },
        PartDictRefs {
            domain_ids: vec![9, 7],
            remote_ip_ids: vec![8],
        },
        PartDictRefs {
            domain_ids: vec![7, 7],
            remote_ip_ids: vec![8],
        },
        PartDictRefs {
            domain_ids: vec![7],
            remote_ip_ids: vec![12, 8],
        },
        PartDictRefs {
            domain_ids: vec![7],
            remote_ip_ids: vec![8, 8],
        },
    ] {
        let mut tampered = part.clone();
        tampered.dict_refs = Some(bad_refs);
        assert_eq!(
            Manifest::new(1, vec![tampered])
                .validate()
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }

    let mut wrong_ids = part.clone();
    wrong_ids.dict_refs = Some(PartDictRefs {
        domain_ids: vec![0, 7, 99],
        remote_ip_ids: vec![8, 12],
    });
    assert_eq!(
        crate::seal::read_part(dir.path(), &wrong_ids)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn archive_publish_incremental_compact_recomputes_dict_refs_and_falls_back() {
    use std::collections::BTreeSet;

    use crate::aggregate::HotAggregator;
    use crate::archive::{Archive, ArchiveState, Tier, TierLayout, TrafficRetention};

    const HOUR_MS: i64 = 3_600_000;
    const DAY_MS: i64 = 24 * HOUR_MS;

    let dir = tempfile::tempdir().unwrap();
    let (archive, _) = Archive::open(dir.path()).unwrap();
    let policy = TrafficRetention {
        minute_days: 1,
        hour_days: 2,
        day_days: 30,
    };
    let layout = TierLayout::default()
        .advance(u64::try_from(4 * DAY_MS).unwrap(), policy)
        .unwrap();
    let state = ArchiveState {
        layout,
        through: Some(1),
        contribution_limit: None,
    };

    let hour_a = 2 * DAY_MS;
    let hour_b = 2 * DAY_MS + HOUR_MS;
    let mut hot = HotAggregator::default();
    hot.apply_fact(&TrafficFact {
        bucket_start_ms: hour_a,
        bucket_ms: Tier::Hour.bucket_ms(),
        domain_id: DomainId(10),
        remote_ip_id: RemoteIpId(100),
        ..fact(hour_a)
    })
    .unwrap();
    hot.apply_fact(&TrafficFact {
        bucket_start_ms: hour_b,
        bucket_ms: Tier::Hour.bucket_ms(),
        domain_id: DomainId(20),
        remote_ip_id: RemoteIpId(200),
        ..fact(hour_b)
    })
    .unwrap();

    let dirty = BTreeSet::from([hour_a, hour_b]);
    archive
        .publish_incremental(state, &hot, &dirty, |_| Ok(()))
        .unwrap();

    let snapshot = archive.snapshot().unwrap().unwrap();
    let entries = snapshot.entries_for_query().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(
        entries[0].dict_refs,
        Some(PartDictRefs {
            domain_ids: vec![10],
            remote_ip_ids: vec![100],
        })
    );
    assert_eq!(
        entries[1].dict_refs,
        Some(PartDictRefs {
            domain_ids: vec![20],
            remote_ip_ids: vec![200],
        })
    );

    let mut domains = BTreeSet::new();
    let mut remote_ips = BTreeSet::new();
    archive
        .visit_dict_refs(
            |id| {
                domains.insert(id);
            },
            |id| {
                remote_ips.insert(id);
            },
        )
        .unwrap();
    assert_eq!(domains, BTreeSet::from([10, 20]));
    assert_eq!(remote_ips, BTreeSet::from([100, 200]));

    drop(snapshot);
    assert!(archive.compact().unwrap());
    let compacted = archive.snapshot().unwrap().unwrap();
    let compacted_entries = compacted.entries_for_query().unwrap();
    assert_eq!(compacted_entries.len(), 1);
    assert_eq!(
        compacted_entries[0].dict_refs,
        Some(PartDictRefs {
            domain_ids: vec![10, 20],
            remote_ip_ids: vec![100, 200],
        })
    );

    let mut missing_entry = compacted_entries[0].clone();
    missing_entry.dict_refs = None;
    let next_gen = compacted.generation() + 1;
    drop(compacted);
    let mut fallback_manifest = Manifest::new(next_gen, vec![missing_entry]);
    fallback_manifest.archive = Some(state);
    commit(archive.directory(), &fallback_manifest).unwrap();

    domains.clear();
    remote_ips.clear();
    archive
        .visit_dict_refs(
            |id| {
                domains.insert(id);
            },
            |id| {
                remote_ips.insert(id);
            },
        )
        .unwrap();
    assert_eq!(domains, BTreeSet::from([10, 20]));
    assert_eq!(remote_ips, BTreeSet::from([100, 200]));
}

#[cfg(unix)]
#[test]
fn verified_part_cache_hits_and_invalidates_on_ctime_open_tamper_and_decode_error() {
    use std::collections::BTreeSet;
    use std::os::unix::fs::PermissionsExt;

    use crate::archive::{Archive, ArchiveState, Tier, TierLayout, TrafficRetention};

    const HOUR_MS: i64 = 3_600_000;
    const DAY_MS: i64 = 24 * HOUR_MS;

    let dir = tempfile::tempdir().unwrap();
    let (archive, _) = Archive::open(dir.path()).unwrap();
    let policy = TrafficRetention {
        minute_days: 1,
        hour_days: 2,
        day_days: 30,
    };
    let layout = TierLayout::default()
        .advance(u64::try_from(4 * DAY_MS).unwrap(), policy)
        .unwrap();
    let state = ArchiveState {
        layout,
        through: Some(1),
        contribution_limit: None,
    };
    let hour = 2 * DAY_MS;
    let row = TrafficFact {
        bucket_start_ms: hour,
        bucket_ms: Tier::Hour.bucket_ms(),
        ..fact(hour)
    };

    FINGERPRINT_READS.set(0);
    archive
        .publish(state, [Ok(row)].into_iter(), &BTreeSet::from([hour]))
        .unwrap();
    assert_eq!(FINGERPRINT_READS.get(), 1);
    assert_eq!(archive.verified_cache().lock().unwrap().len(), 1);

    assert!(archive.snapshot().unwrap().is_some());
    assert!(archive.load_for_write().unwrap().is_some());
    assert_eq!(FINGERPRINT_READS.get(), 1);

    drop(archive);
    FINGERPRINT_READS.set(0);
    let (reopened, snapshot) = Archive::open(dir.path()).unwrap();
    let entry = snapshot.unwrap().entries_for_query().unwrap()[0].clone();
    assert_eq!(FINGERPRINT_READS.get(), 1);
    assert!(reopened.snapshot().unwrap().is_some());
    assert_eq!(FINGERPRINT_READS.get(), 1);

    // Changing permissions updates st_ctime without changing st_size or st_mtime.
    let part_path = reopened.directory().join(&entry.filename);
    let before_id = PartFileIdentity::read(&part_path).unwrap().unwrap();
    let mut perms = fs::metadata(&part_path).unwrap().permissions();
    perms.set_mode(0o640);
    fs::set_permissions(&part_path, perms).unwrap();
    let after_id = PartFileIdentity::read(&part_path).unwrap().unwrap();
    assert_eq!(
        (
            before_id.dev,
            before_id.ino,
            before_id.size,
            before_id.mtime_sec,
            before_id.mtime_nsec
        ),
        (
            after_id.dev,
            after_id.ino,
            after_id.size,
            after_id.mtime_sec,
            after_id.mtime_nsec
        ),
    );
    assert_ne!(
        (before_id.ctime_sec, before_id.ctime_nsec),
        (after_id.ctime_sec, after_id.ctime_nsec),
    );

    assert!(reopened.snapshot().unwrap().is_some());
    assert_eq!(FINGERPRINT_READS.get(), 2);
    assert!(reopened.snapshot().unwrap().is_some());
    assert_eq!(FINGERPRINT_READS.get(), 2);

    let mut corrupt = fs::read(&part_path).unwrap();
    corrupt[0] ^= 1;
    let last = corrupt.len() - 1;
    corrupt[last] ^= 1;
    fs::write(&part_path, corrupt).unwrap();
    let tampered_id = PartFileIdentity::read(&part_path).unwrap().unwrap();
    reopened
        .verified_cache()
        .lock()
        .unwrap()
        .insert_for_test(VerifiedPart {
            filename: entry.filename.clone(),
            expected_sha256: entry.sha256.clone(),
            identity: tampered_id,
        });
    assert!(
        reopened
            .verified_cache()
            .lock()
            .unwrap()
            .contains_filename(&entry.filename)
    );

    FINGERPRINT_READS.set(0);
    let err = reopened.visit_facts(|_| {}).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("SHA-256 mismatch"));
    assert_eq!(FINGERPRINT_READS.get(), 1);
    assert!(
        !reopened
            .verified_cache()
            .lock()
            .unwrap()
            .contains_filename(&entry.filename)
    );

    let mut cache = VerifiedPartCache::default();
    for i in 0..=VERIFIED_PART_CACHE_CAPACITY {
        cache.insert_for_test(VerifiedPart {
            filename: format!("part-0-0-{i}.parquet"),
            expected_sha256: "a".repeat(64),
            identity: PartFileIdentity {
                dev: 1,
                ino: u64::try_from(i).unwrap(),
                size: 128,
                mtime_sec: 1,
                mtime_nsec: 0,
                ctime_sec: 1,
                ctime_nsec: 0,
            },
        });
    }
    assert_eq!(cache.len(), VERIFIED_PART_CACHE_CAPACITY);
    assert!(!cache.contains_filename("part-0-0-0.parquet"));
    assert!(cache.contains_filename(&format!("part-0-0-{VERIFIED_PART_CACHE_CAPACITY}.parquet")));
}

#[test]
fn archive_compact_merges_sparse_minute_runs_within_the_window() {
    use std::collections::BTreeSet;

    use crate::aggregate::HotAggregator;
    use crate::archive::{Archive, ArchiveState, Tier, TierLayout, TrafficRetention};
    use crate::store::TimeWindow;

    const MINUTE_MS: i64 = 60_000;
    const HOUR_MS: i64 = 3_600_000;

    let dir = tempfile::tempdir().unwrap();
    let (archive, _) = Archive::open(dir.path()).unwrap();
    let now = 31 * 24 * HOUR_MS;
    let policy = TrafficRetention {
        minute_days: 30,
        hour_days: 365,
        day_days: 0,
    };
    let layout = TierLayout::default()
        .advance(u64::try_from(now).unwrap(), policy)
        .unwrap();
    let state = ArchiveState {
        layout,
        through: Some(1),
        contribution_limit: None,
    };

    let start = now - 20 * HOUR_MS;
    let mut hot = HotAggregator::default();
    let mut dirty = BTreeSet::new();
    for index in 0..200 {
        let bucket = start + index * 3 * MINUTE_MS;
        hot.apply_fact(&fact(bucket)).unwrap();
        dirty.insert(bucket);
    }
    archive
        .publish_incremental(state, &hot, &dirty, |_| Ok(()))
        .unwrap();
    let before = archive.snapshot().unwrap().unwrap();
    assert_eq!(before.entries_for_query().unwrap().len(), 200);
    drop(before);

    assert!(archive.compact().unwrap());
    let after = archive.snapshot().unwrap().unwrap();
    let entries = after.entries_for_query().unwrap();
    assert!(
        entries.len() <= 4,
        "compaction left {} parts instead of window-merged parts",
        entries.len()
    );

    let window = TimeWindow {
        from_ms: start,
        to_ms: start + 200 * 3 * MINUTE_MS,
    };
    let facts = archive.query(&after, Tier::Minute, window).unwrap();
    assert_eq!(facts.len(), 200);
    assert_eq!(facts.iter().map(|fact| fact.flow_count).sum::<u64>(), 200);
}

/// A child test process inherits a duplicate of the writer lock until it execs.
/// The reopen in the parent must tolerate that window instead of failing.
#[test]
fn writer_lock_tolerates_a_duplicated_handle_window() {
    let directory = tempfile::tempdir().unwrap();
    let held = lock_writer(directory.path()).unwrap();
    // `try_clone` duplicates the descriptor, which is what a fork hands to the
    // child: the flock stays held until every copy is closed.
    let child_copy = held.try_clone().unwrap();
    let releaser = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(50));
        drop(child_copy);
        drop(held);
    });

    let started = std::time::Instant::now();
    let reopened = lock_writer(directory.path()).expect("reopen must wait out the forked handle");
    let waited = started.elapsed();
    releaser.join().unwrap();
    assert!(
        waited >= std::time::Duration::from_millis(40),
        "reopen returned before the duplicated handle was closed: {waited:?}"
    );
    drop(reopened);
}

/// A live writer still reports contention after the bounded retry window.
#[test]
fn writer_lock_still_reports_a_live_writer() {
    let directory = tempfile::tempdir().unwrap();
    let _held = lock_writer(directory.path()).unwrap();

    let started = std::time::Instant::now();
    let error = lock_writer(directory.path()).expect_err("a live writer must not be duplicated");
    assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    assert!(
        started.elapsed() >= std::time::Duration::from_secs(1),
        "contention should be reported only after the retry window"
    );
}
