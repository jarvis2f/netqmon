use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc::{self, TryRecvError};
use std::thread;
use std::time::Duration;

use super::*;

const FIRST_SEQ: u64 = 10;

enum FakeSyncer {
    Fail,
    CrashBefore,
    CrashAfter,
}

impl Syncer for FakeSyncer {
    fn sync(
        &mut self,
        journal: &mut JournalWriter,
        batches: &mut JournalWriter,
        dir: &Path,
        seal: &Seal,
    ) -> io::Result<()> {
        assert!(journal.sealed_len() < seal.journal_len);
        assert!(batches.sealed_len() < seal.batch_log_len);
        match self {
            Self::Fail => Err(io::Error::other("injected sync failure")),
            Self::CrashBefore => panic!("crash before sync"),
            Self::CrashAfter => {
                FileSyncer.sync(journal, batches, dir, seal)?;
                panic!("crash after sync, before checkpoint and ACK");
            }
        }
    }
}

fn batch(sequence: u64) -> BatchIdentity {
    BatchIdentity {
        gateway_id: "gateway".into(),
        boot_id: "boot".into(),
        sequence,
        one_based: false,
    }
}

fn records(first: u64, count: u64) -> Vec<JournalRecord> {
    (first..first + count)
        .map(|seq| JournalRecord {
            seq,
            ts_ms: 1234,
            payload: seq.to_le_bytes().to_vec(),
        })
        .collect()
}

fn dict_ref() -> DictRef {
    DictRef {
        kind: DictionaryKind::Device,
        id: 42,
        value: " Example device ".into(),
    }
}

fn replay(pipeline: &DurabilityPipeline) -> Vec<JournalRecord> {
    let mut reader = pipeline.committed_records().unwrap();
    let mut records = Vec::new();
    while let Some(record) = reader.read_next().unwrap() {
        records.push(record);
    }
    assert_eq!(reader.report().truncated_bytes, 0);
    records
}

fn checkpoint(dir: &Path) -> Vec<u8> {
    fs::read(dir.join(CHECKPOINT)).unwrap()
}

#[test]
fn ack_only_after_sync_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    let mut pipeline = DurabilityPipeline::open(dir.path(), FIRST_SEQ).unwrap();
    let previous = records(FIRST_SEQ, 1);
    assert_eq!(
        pipeline.accept_batch(&batch(0), &previous, &[]).unwrap(),
        AcceptOutcome::Accepted,
    );
    let before = checkpoint(dir.path());
    let next = records(FIRST_SEQ + 1, 1);

    pipeline.syncer = Box::new(FakeSyncer::Fail);
    let err = pipeline
        .accept_batch(&batch(1), &next, &[dict_ref()])
        .unwrap_err();
    assert!(matches!(err, IngestError::Sync(err) if err.to_string() == "injected sync failure"));
    assert_eq!(pipeline.acknowledged_through(), Some(FIRST_SEQ));
    assert_eq!(checkpoint(dir.path()), before);
    assert_eq!(replay(&pipeline), previous);
    assert_eq!(pipeline.resolve(DictionaryKind::Device, 42), None);
    assert!(matches!(
        pipeline.accept_batch(&batch(0), &previous, &[]),
        Err(IngestError::RecoveryRequired)
    ));

    drop(pipeline);
    let mut pipeline = DurabilityPipeline::open(dir.path(), FIRST_SEQ).unwrap();
    let blocked = dir.path().join(format!("{CHECKPOINT}.tmp"));
    fs::create_dir(&blocked).unwrap();
    assert!(matches!(
        pipeline.accept_batch(&batch(1), &next, &[dict_ref()]),
        Err(IngestError::Checkpoint(_))
    ));
    assert_eq!(checkpoint(dir.path()), before);
    assert_eq!(pipeline.acknowledged_through(), Some(FIRST_SEQ));
    assert_eq!(replay(&pipeline), previous);

    drop(pipeline);
    fs::remove_dir(&blocked).unwrap();
    let mut pipeline = DurabilityPipeline::open(dir.path(), FIRST_SEQ).unwrap();
    assert_eq!(
        pipeline.accept_batch(&batch(1), &next, &[]).unwrap(),
        AcceptOutcome::Duplicate
    );
    assert_eq!(replay(&pipeline), records(FIRST_SEQ, 2));

    let before = checkpoint(dir.path());
    let mut invalid = records(FIRST_SEQ + 2, 2);
    invalid[1].seq += 1;
    assert!(matches!(
        pipeline.accept_batch(&batch(2), &invalid, &[]),
        Err(IngestError::JournalAppend(_))
    ));
    assert_eq!(checkpoint(dir.path()), before);
    assert_eq!(pipeline.acknowledged_through(), Some(FIRST_SEQ + 1));
    drop(pipeline);

    let mut pipeline = DurabilityPipeline::open(dir.path(), FIRST_SEQ).unwrap();
    let mut conflicting = dict_ref();
    conflicting.value = "cannot reassign this ID".into();
    assert!(matches!(
        pipeline.accept_batch(&batch(2), &records(FIRST_SEQ + 2, 1), &[conflicting]),
        Err(IngestError::DictionaryAppend(_))
    ));
    assert_eq!(checkpoint(dir.path()), before);
    assert_eq!(replay(&pipeline), records(FIRST_SEQ, 2));
}

#[test]
fn crash_between_append_and_sync_replays_without_double_count() {
    let dir = tempfile::tempdir().unwrap();
    let mut pipeline = DurabilityPipeline::open(dir.path(), FIRST_SEQ).unwrap();
    let before = checkpoint(dir.path());
    let input = records(FIRST_SEQ, 2);
    pipeline.syncer = Box::new(FakeSyncer::CrashBefore);
    assert!(
        catch_unwind(AssertUnwindSafe(|| pipeline.accept_batch(
            &batch(0),
            &input,
            &[dict_ref()]
        )))
        .is_err()
    );
    assert_eq!(checkpoint(dir.path()), before);
    assert_eq!(pipeline.acknowledged_through(), None);
    drop(pipeline);

    // Complete speculative frames are visible, as after a process crash.
    let mut raw = JournalReader::open(dir.path()).unwrap();
    assert_eq!(raw.read_next().unwrap(), Some(input[0].clone()));
    assert_eq!(raw.read_next().unwrap(), Some(input[1].clone()));
    assert!(fs::metadata(dir.path().join(BATCH_LOG)).unwrap().len() > 0);
    let mut recovered = DurabilityPipeline::open(dir.path(), FIRST_SEQ).unwrap();
    assert!(replay(&recovered).is_empty());
    assert_eq!(recovered.resolve(DictionaryKind::Device, 42), None);
    assert_eq!(
        recovered
            .accept_batch(&batch(0), &input, &[dict_ref()])
            .unwrap(),
        AcceptOutcome::Accepted
    );
    assert_eq!(replay(&recovered), input);
    assert_eq!(
        recovered.resolve(DictionaryKind::Device, 42),
        Some(dict_ref().value.as_ref())
    );
}

#[test]
fn crash_after_sync_before_ack_replays_as_duplicate() {
    let dir = tempfile::tempdir().unwrap();
    let mut pipeline = DurabilityPipeline::open(dir.path(), FIRST_SEQ).unwrap();
    let before = checkpoint(dir.path());
    let input = records(FIRST_SEQ, 2);
    // Sequence 2 is pending behind a gateway sequence gap.
    pipeline.syncer = Box::new(FakeSyncer::CrashAfter);
    assert!(
        catch_unwind(AssertUnwindSafe(|| pipeline.accept_batch(
            &batch(2),
            &input,
            &[dict_ref()]
        )))
        .is_err()
    );
    assert_eq!(checkpoint(dir.path()), before);
    assert_eq!(pipeline.acknowledged_through(), None);
    drop(pipeline);

    let mut recovered = DurabilityPipeline::open(dir.path(), FIRST_SEQ).unwrap();
    assert_ne!(checkpoint(dir.path()), before);
    assert_eq!(recovered.acknowledged_through(), Some(FIRST_SEQ + 1));
    assert_eq!(
        recovered.resolve(DictionaryKind::Device, 42),
        Some(dict_ref().value.as_ref())
    );
    let data_path = dir.path().join(format!("journal-{FIRST_SEQ}.log"));
    let batch_path = dir.path().join(BATCH_LOG);
    let sizes = || {
        (
            fs::metadata(&data_path).unwrap().len(),
            fs::metadata(&batch_path).unwrap().len(),
        )
    };
    let before_duplicate = sizes();
    let mut invalid_ref = dict_ref();
    invalid_ref.id = 0;
    assert_eq!(
        recovered
            .accept_batch(&batch(2), &input, &[invalid_ref])
            .unwrap(),
        AcceptOutcome::Duplicate
    );
    assert_eq!(sizes(), before_duplicate);
    assert_eq!(replay(&recovered), input);

    // A corrupt committed prefix is fatal and is left intact.
    drop(recovered);
    let file = fs::OpenOptions::new().write(true).open(data_path).unwrap();
    file.set_len(before_duplicate.0 - 1).unwrap();
    assert!(DurabilityPipeline::open(dir.path(), FIRST_SEQ).is_err());
    assert_eq!(file.metadata().unwrap().len(), before_duplicate.0 - 1);
}

#[test]
fn group_commit_never_returns_ack_before_fsync() {
    let dir = tempfile::tempdir().unwrap();
    let mut pipeline = DurabilityPipeline::open(dir.path(), FIRST_SEQ).unwrap();
    let before = checkpoint(dir.path());
    let (reached, synced_journal) = mpsc::channel();
    let (finish, proceed) = mpsc::channel();
    let (result, ack) = mpsc::channel();
    pipeline.pause_sync_for_test(reached, proceed);
    let input = records(FIRST_SEQ, 4);
    thread::scope(|scope| {
        let input = &input;
        let writer = scope.spawn(move || {
            result
                .send(pipeline.accept_batch(&batch(0), input, &[dict_ref()]))
                .unwrap();
            pipeline
        });
        for journal_synced in [false, true] {
            let (journal_len, batch_len) =
                synced_journal.recv_timeout(Duration::from_secs(5)).unwrap();
            let data_path = dir.path().join(format!("journal-{FIRST_SEQ}.log"));
            let written = fs::metadata(data_path).unwrap().len();
            assert!(written > 0);
            assert_eq!(journal_len, if journal_synced { written } else { 0 });
            assert_eq!(batch_len, 0);
            assert!(matches!(ack.try_recv(), Err(TryRecvError::Empty)));
            assert_eq!(checkpoint(dir.path()), before);
            let seal: Seal =
                serde_json::from_reader(File::open(dir.path().join(SEAL)).unwrap()).unwrap();
            assert_eq!((seal.journal_len, seal.batch_log_len), (0, 0));
            finish.send(()).unwrap();
        }
        assert_eq!(
            ack.recv_timeout(Duration::from_secs(5)).unwrap().unwrap(),
            AcceptOutcome::Accepted
        );
        let pipeline = writer.join().unwrap();
        assert_eq!(pipeline.acknowledged_through(), Some(FIRST_SEQ + 3));
        assert_eq!(replay(&pipeline), *input);
    });
    let mut recovered = DurabilityPipeline::open(dir.path(), FIRST_SEQ).unwrap();
    assert_eq!(replay(&recovered), input);
    assert_eq!(
        recovered.accept_batch(&batch(1), &[], &[]).unwrap(),
        AcceptOutcome::Accepted
    );
    drop(recovered);
    let mut recovered = DurabilityPipeline::open(dir.path(), FIRST_SEQ).unwrap();
    assert_eq!(
        recovered.accept_batch(&batch(1), &[], &[]).unwrap(),
        AcceptOutcome::Duplicate
    );
    assert_eq!(replay(&recovered), input);
}

#[test]
fn dense_policy_flow_dictionary_scales_and_reduces_memory() {
    const COUNT: usize = 470_000;
    const BATCH_SIZE: usize = 47_000;

    let dir = tempfile::tempdir().unwrap();
    let mut pipeline = DurabilityPipeline::open(dir.path(), FIRST_SEQ).unwrap();

    let mut next_seq = FIRST_SEQ;
    let mut next_batch_seq = 0_u64;

    // Intern a non-PolicyFlow entry alongside 470k PolicyFlow entries.
    let device_refs = pipeline
        .prepare_refs([(DictionaryKind::Device, "gw-device-1".to_owned())])
        .unwrap();
    assert_eq!(device_refs.len(), 1);
    assert_eq!(device_refs[0].id, 1);
    assert_eq!(
        pipeline
            .accept_batch(&batch(next_batch_seq), &records(next_seq, 1), &device_refs)
            .unwrap(),
        AcceptOutcome::Accepted
    );
    next_seq += 1;
    next_batch_seq += 1;

    for chunk_idx in 0..(COUNT / BATCH_SIZE) {
        let start = chunk_idx * BATCH_SIZE;
        let values =
            (start..start + BATCH_SIZE).map(|i| (DictionaryKind::PolicyFlow, format!("pf-{i:06}")));
        let refs = pipeline.prepare_refs(values).unwrap();
        assert_eq!(refs.len(), BATCH_SIZE);
        assert_eq!(refs[0].id, (start as u64) + 1);
        assert_eq!(refs[BATCH_SIZE - 1].id, (start + BATCH_SIZE) as u64);

        assert_eq!(
            pipeline
                .accept_batch(&batch(next_batch_seq), &records(next_seq, 1), &refs)
                .unwrap(),
            AcceptOutcome::Accepted
        );
        next_seq += 1;
        next_batch_seq += 1;
    }

    // Duplicate values do not allocate new IDs and resolve to existing IDs.
    let dup_refs = pipeline
        .prepare_refs([
            (DictionaryKind::PolicyFlow, "pf-000000".to_owned()),
            (DictionaryKind::PolicyFlow, "pf-234999".to_owned()),
            (DictionaryKind::PolicyFlow, "pf-469999".to_owned()),
        ])
        .unwrap();
    assert!(dup_refs.is_empty());
    assert_eq!(
        pipeline.dictionary_id(DictionaryKind::PolicyFlow, "pf-000000"),
        Some(1)
    );
    assert_eq!(
        pipeline.dictionary_id(DictionaryKind::PolicyFlow, "pf-234999"),
        Some(235_000)
    );
    assert_eq!(
        pipeline.dictionary_id(DictionaryKind::PolicyFlow, "pf-469999"),
        Some(470_000)
    );

    // Resolve hits & boundary checks.
    assert_eq!(pipeline.resolve(DictionaryKind::PolicyFlow, 0), None);
    assert_eq!(
        pipeline.resolve(DictionaryKind::PolicyFlow, 1),
        Some("pf-000000")
    );
    assert_eq!(
        pipeline.resolve(DictionaryKind::PolicyFlow, 235_000),
        Some("pf-234999")
    );
    assert_eq!(
        pipeline.resolve(DictionaryKind::PolicyFlow, 470_000),
        Some("pf-469999")
    );
    assert_eq!(pipeline.resolve(DictionaryKind::PolicyFlow, 470_001), None);
    assert_eq!(pipeline.resolve(DictionaryKind::PolicyFlow, u64::MAX), None);
    assert_eq!(
        pipeline.resolve(DictionaryKind::Device, 1),
        Some("gw-device-1")
    );

    // Verify Arc sharing between by_id and by_value (no string duplication).
    let policy_vec = &pipeline.dictionary.by_id[&DictionaryKind::PolicyFlow];
    let policy_map = &pipeline.dictionary.by_value[&DictionaryKind::PolicyFlow];
    for sample_id in [1_u64, 235_000, 470_000] {
        let by_id_arc = policy_vec[(sample_id - 1) as usize].as_ref().unwrap();
        let (by_val_arc, &mapped_id) = policy_map.get_key_value(by_id_arc.as_ref()).unwrap();
        assert_eq!(mapped_id, sample_id);
        assert!(Arc::ptr_eq(by_id_arc, by_val_arc));
    }

    // Memory / capacity estimation vs previous HashMap<(DictionaryKind, u64), Arc<str>>.
    let vec_len = policy_vec.len();
    let vec_cap = policy_vec.capacity();
    let string_bytes: usize = policy_vec
        .iter()
        .filter_map(Option::as_ref)
        .map(|s| s.len())
        .sum();
    let dense_slot_bytes = std::mem::size_of::<Option<Arc<str>>>();
    let dense_by_id_bytes = vec_cap * dense_slot_bytes;
    let old_entry_bytes = std::mem::size_of::<((DictionaryKind, u64), Arc<str>)>();
    // Hashbrown grows to keep load <= 7/8, so buckets >= (n * 8 / 7 + 1).next_power_of_two(),
    // plus 1 byte of control metadata per bucket.
    let old_buckets = ((COUNT * 8 / 7) + 1).next_power_of_two();
    let old_hashmap_by_id_bytes = old_buckets * (old_entry_bytes + 1);
    eprintln!(
        "PolicyFlow by_id stats: len={vec_len}, vec_cap={vec_cap}, string_bytes={string_bytes}, \
         dense_slot_bytes={dense_slot_bytes}, dense_by_id_bytes={dense_by_id_bytes}, \
         old_buckets={old_buckets}, old_entry_bytes={old_entry_bytes}, \
         old_hashmap_by_id_bytes={old_hashmap_by_id_bytes}"
    );
    assert_eq!(vec_len, COUNT);
    assert!(dense_by_id_bytes * 2 < old_hashmap_by_id_bytes);

    // Prune 10,000 PolicyFlow entries (every 47th ID, including 470,000 at the tail).
    let pruned = pipeline.prune_policy_flows(|id| id % 47 != 0).unwrap();
    assert_eq!(pruned, 10_000);
    assert_eq!(pipeline.resolve(DictionaryKind::PolicyFlow, 47), None);
    assert_eq!(
        pipeline.dictionary_id(DictionaryKind::PolicyFlow, "pf-000046"),
        None
    );
    assert_eq!(pipeline.resolve(DictionaryKind::PolicyFlow, 470_000), None);
    assert_eq!(
        pipeline.resolve(DictionaryKind::PolicyFlow, 469_999),
        Some("pf-469998")
    );

    // Replay before rotation preserves tombstones and remaining mappings.
    drop(pipeline);
    let mut pipeline = DurabilityPipeline::open(dir.path(), FIRST_SEQ).unwrap();
    assert_eq!(pipeline.resolve(DictionaryKind::PolicyFlow, 47), None);
    assert_eq!(pipeline.resolve(DictionaryKind::PolicyFlow, 470_000), None);
    assert_eq!(
        pipeline.resolve(DictionaryKind::PolicyFlow, 1),
        Some("pf-000000")
    );
    assert_eq!(
        pipeline.resolve(DictionaryKind::PolicyFlow, 469_999),
        Some("pf-469998")
    );

    // Re-interning a tombstoned value allocates a new ID and survives replay.
    let reinterned = pipeline
        .prepare_refs([(DictionaryKind::PolicyFlow, "pf-000046".to_owned())])
        .unwrap();
    assert_eq!(reinterned.len(), 1);
    assert_eq!(reinterned[0].id, 470_001);
    assert_eq!(
        pipeline
            .accept_batch(&batch(next_batch_seq), &records(next_seq, 1), &reinterned)
            .unwrap(),
        AcceptOutcome::Accepted
    );
    next_seq += 1;
    next_batch_seq += 1;

    drop(pipeline);
    let mut pipeline = DurabilityPipeline::open(dir.path(), FIRST_SEQ).unwrap();
    assert_eq!(pipeline.resolve(DictionaryKind::PolicyFlow, 47), None);
    assert_eq!(
        pipeline.resolve(DictionaryKind::PolicyFlow, 470_001),
        Some("pf-000046")
    );
    assert_eq!(
        pipeline.dictionary_id(DictionaryKind::PolicyFlow, "pf-000046"),
        Some(470_001)
    );

    // Rotate keeping only PolicyFlow IDs > 450_000 (and Device).
    pipeline
        .rotate(pipeline.acknowledged_through(), |kind, id| {
            kind != DictionaryKind::PolicyFlow || id > 450_000
        })
        .unwrap();
    assert_eq!(pipeline.resolve(DictionaryKind::PolicyFlow, 1), None);
    assert_eq!(pipeline.resolve(DictionaryKind::PolicyFlow, 450_000), None);
    assert_eq!(pipeline.resolve(DictionaryKind::PolicyFlow, 470_000), None);
    assert_eq!(
        pipeline.dictionary_id(DictionaryKind::PolicyFlow, "pf-000000"),
        None
    );
    assert_eq!(
        pipeline.resolve(DictionaryKind::PolicyFlow, 450_001),
        Some("pf-450000")
    );
    assert_eq!(
        pipeline.resolve(DictionaryKind::PolicyFlow, 469_999),
        Some("pf-469998")
    );
    assert_eq!(
        pipeline.resolve(DictionaryKind::PolicyFlow, 470_001),
        Some("pf-000046")
    );
    assert_eq!(
        pipeline.resolve(DictionaryKind::Device, 1),
        Some("gw-device-1")
    );

    // Post-rotate batch appends from preserved last_id watermark (470_002).
    let post_rotate_refs = pipeline
        .prepare_refs([(DictionaryKind::PolicyFlow, "pf-post-rotate".to_owned())])
        .unwrap();
    assert_eq!(post_rotate_refs.len(), 1);
    assert_eq!(post_rotate_refs[0].id, 470_002);
    assert_eq!(
        pipeline
            .accept_batch(
                &batch(next_batch_seq),
                &records(next_seq, 1),
                &post_rotate_refs
            )
            .unwrap(),
        AcceptOutcome::Accepted
    );

    // Replay after rotate restores both base.refs and post-rotate batch.dict_refs.
    drop(pipeline);
    let reopened = DurabilityPipeline::open(dir.path(), FIRST_SEQ).unwrap();
    assert_eq!(reopened.resolve(DictionaryKind::PolicyFlow, 1), None);
    assert_eq!(reopened.resolve(DictionaryKind::PolicyFlow, 450_000), None);
    assert_eq!(reopened.resolve(DictionaryKind::PolicyFlow, 470_000), None);
    assert_eq!(
        reopened.resolve(DictionaryKind::PolicyFlow, 450_001),
        Some("pf-450000")
    );
    assert_eq!(
        reopened.resolve(DictionaryKind::PolicyFlow, 469_999),
        Some("pf-469998")
    );
    assert_eq!(
        reopened.resolve(DictionaryKind::PolicyFlow, 470_001),
        Some("pf-000046")
    );
    assert_eq!(
        reopened.resolve(DictionaryKind::PolicyFlow, 470_002),
        Some("pf-post-rotate")
    );
    assert_eq!(
        reopened.resolve(DictionaryKind::Device, 1),
        Some("gw-device-1")
    );
    let next_refs = reopened
        .prepare_refs([(DictionaryKind::PolicyFlow, "pf-next".to_owned())])
        .unwrap();
    assert_eq!(next_refs[0].id, 470_003);
}

#[test]
fn rotate_dropping_all_kind_entries_preserves_last_id_and_rejects_id_zero() {
    let dir = tempfile::tempdir().unwrap();
    let mut pipeline = DurabilityPipeline::open(dir.path(), FIRST_SEQ).unwrap();

    let invalid_zero = DictRef {
        kind: DictionaryKind::PolicyFlow,
        id: 0,
        value: "zero".into(),
    };
    assert!(matches!(
        pipeline.accept_batch(&batch(0), &records(FIRST_SEQ, 1), &[invalid_zero]),
        Err(IngestError::DictionaryAppend(_))
    ));
    drop(pipeline);

    let mut pipeline = DurabilityPipeline::open(dir.path(), FIRST_SEQ).unwrap();
    let refs = pipeline
        .prepare_refs([
            (DictionaryKind::PolicyFlow, "flow-1".to_owned()),
            (DictionaryKind::PolicyFlow, "flow-2".to_owned()),
        ])
        .unwrap();
    assert_eq!(
        pipeline
            .accept_batch(&batch(0), &records(FIRST_SEQ, 1), &refs)
            .unwrap(),
        AcceptOutcome::Accepted
    );

    pipeline
        .rotate(pipeline.acknowledged_through(), |_, _| false)
        .unwrap();
    assert!(
        !pipeline
            .dictionary
            .by_id
            .contains_key(&DictionaryKind::PolicyFlow)
    );
    assert_eq!(pipeline.resolve(DictionaryKind::PolicyFlow, 1), None);
    assert_eq!(pipeline.resolve(DictionaryKind::PolicyFlow, 2), None);

    let next = pipeline
        .prepare_refs([(DictionaryKind::PolicyFlow, "flow-1".to_owned())])
        .unwrap();
    assert_eq!(next[0].id, 3);
}

#[test]
fn sparse_high_dictionary_ids_do_not_allocate_dense_storage() {
    let mut dictionary = DictionaryRefs::default();
    let high_id = MAX_DENSE_DICTIONARY_ID + 10;
    let very_high_id = u64::MAX - 1;
    let refs = [
        DictRef {
            kind: DictionaryKind::PolicyFlow,
            id: high_id,
            value: Arc::from("flow-high"),
        },
        DictRef {
            kind: DictionaryKind::PolicyFlow,
            id: very_high_id,
            value: Arc::from("flow-very-high"),
        },
    ];
    dictionary.insert_refs(&refs).unwrap();

    assert_eq!(
        dictionary
            .get(DictionaryKind::PolicyFlow, high_id)
            .map(AsRef::as_ref),
        Some("flow-high")
    );
    assert_eq!(
        dictionary
            .get(DictionaryKind::PolicyFlow, very_high_id)
            .map(AsRef::as_ref),
        Some("flow-very-high")
    );
    // No dense vector is allocated for IDs beyond the bounded dense range.
    assert!(
        dictionary
            .by_id
            .get(&DictionaryKind::PolicyFlow)
            .is_none_or(Vec::is_empty)
    );
    assert_eq!(
        dictionary.by_id_sparse[&DictionaryKind::PolicyFlow].len(),
        2
    );
    assert_eq!(
        dictionary.iter().count(),
        2,
        "iteration must include sparse IDs for rotate/prune"
    );

    // Replaying the same sparse mapping is idempotent.
    dictionary.insert_refs(&refs).unwrap();
    assert_eq!(dictionary.iter().count(), 2);

    // A conflicting value for the same ID is rejected before persistence.
    let conflict = [DictRef {
        kind: DictionaryKind::PolicyFlow,
        id: high_id,
        value: Arc::from("different"),
    }];
    assert!(dictionary.stage(&conflict).is_err());

    dictionary.remove(DictionaryKind::PolicyFlow, high_id);
    dictionary.remove(DictionaryKind::PolicyFlow, very_high_id);
    assert!(
        dictionary
            .get(DictionaryKind::PolicyFlow, high_id)
            .is_none()
    );
    assert!(
        dictionary
            .by_id_sparse
            .get(&DictionaryKind::PolicyFlow)
            .is_none()
    );
}
