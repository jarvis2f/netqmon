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
    corrupt[4] ^= 1; // Preserve the length so the checksum must catch the corruption.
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
