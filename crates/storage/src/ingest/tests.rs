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

    let policy_vec = &pipeline.dictionary.by_id[&DictionaryKind::PolicyFlow];
    let policy_map = &pipeline.dictionary.by_value[&DictionaryKind::PolicyFlow];
    for sample_id in [1_u64, 235_000, 470_000] {
        let by_id_arc = policy_vec[(sample_id - 1) as usize].as_ref().unwrap();
        let (by_val_arc, &mapped_id) = policy_map.get_key_value(by_id_arc.as_ref()).unwrap();
        assert_eq!(mapped_id, sample_id);
        assert!(Arc::ptr_eq(by_id_arc, by_val_arc));
    }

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

    let pruned = pipeline.prune_policy_flows(|id| id % 47 != 0).unwrap();
    assert_eq!(pruned, PolicyFlowPrune::TombstonesPublished(10_000));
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
    assert_eq!(
        pipeline.prune_policy_flows(|id| id % 47 != 0).unwrap(),
        PolicyFlowPrune::Unchanged
    );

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

    dictionary.insert_refs(&refs).unwrap();
    assert_eq!(dictionary.iter().count(), 2);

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

#[test]
fn failed_tombstone_publication_can_retry_before_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let mut pipeline = DurabilityPipeline::open(dir.path(), FIRST_SEQ).unwrap();
    let refs = pipeline
        .prepare_refs([(DictionaryKind::PolicyFlow, "retired".into())])
        .unwrap();
    pipeline
        .accept_batch(&batch(0), &records(FIRST_SEQ, 1), &refs)
        .unwrap();
    let id = refs[0].id;
    let blocker = dir.path().join(format!("{TOMBSTONES}.tmp"));
    fs::create_dir(&blocker).unwrap();
    assert!(pipeline.prune_policy_flows(|_| false).is_err());
    assert_eq!(
        pipeline.resolve(DictionaryKind::PolicyFlow, id),
        Some("retired")
    );
    fs::remove_dir(blocker).unwrap();
    assert_eq!(
        pipeline.prune_policy_flows(|_| false).unwrap(),
        PolicyFlowPrune::TombstonesPublished(1)
    );
    drop(pipeline);
    let pipeline = DurabilityPipeline::open(dir.path(), FIRST_SEQ).unwrap();
    assert_eq!(pipeline.resolve(DictionaryKind::PolicyFlow, id), None);
}

#[test]
fn packed_flows_survive_sparse_replay_pruning_and_rotation() {
    let dir = tempfile::tempdir().unwrap();
    let mut pipeline = DurabilityPipeline::open(dir.path(), FIRST_SEQ).unwrap();
    let kind = DictionaryKind::PolicyFlow;
    let high = MAX_DENSE_DICTIONARY_ID + 1;
    let refs: Vec<_> = [high, 63, 64, 1, 62, u64::MAX, 2]
        .into_iter()
        .map(|id| DictRef {
            kind,
            id,
            value: format!("{id:032x}").into(),
        })
        .collect();
    pipeline
        .accept_batch(&batch(0), &records(FIRST_SEQ, 1), &refs)
        .unwrap();
    assert_eq!(pipeline.dictionary_stats(), (7, 224, 7, 0));
    assert!(pipeline.dictionary_estimated_bytes() < 4096);
    assert!(pipeline.dictionary.by_id.is_empty());
    for mapping in &refs {
        assert_eq!(
            pipeline.resolve(kind, mapping.id),
            Some(mapping.value.as_ref())
        );
        assert_eq!(
            pipeline.dictionary_id(kind, &mapping.value),
            Some(mapping.id)
        );
    }
    assert!(
        pipeline
            .dictionary
            .stage(&[DictRef {
                kind,
                id: 1,
                value: "other".into()
            }])
            .is_err()
    );
    assert!(
        pipeline
            .dictionary
            .stage(&[DictRef {
                kind,
                id: 7,
                value: refs[0].value.clone()
            }])
            .is_err()
    );
    pipeline
        .prune_policy_flows(|id| id != 62 && id != high)
        .unwrap();
    assert_eq!(pipeline.dictionary_stats(), (5, 160, 5, 2));
    drop(pipeline);
    let mut pipeline = DurabilityPipeline::open(dir.path(), FIRST_SEQ).unwrap();
    assert_eq!(pipeline.dictionary_stats(), (5, 160, 5, 2));
    pipeline
        .rotate(pipeline.acknowledged_through(), |_, id| id != 2)
        .unwrap();
    drop(pipeline);
    let pipeline = DurabilityPipeline::open(dir.path(), FIRST_SEQ).unwrap();
    assert_eq!(pipeline.dictionary_stats(), (4, 128, 4, 0));
    for entry in refs {
        let kept = ![2, 62, high].contains(&entry.id);
        assert_eq!(
            pipeline.dictionary_id(kind, &entry.value),
            kept.then_some(entry.id)
        );
        assert_eq!(
            pipeline.resolve(kind, entry.id),
            kept.then_some(entry.value.as_ref())
        );
    }
    assert!(pipeline.prepare_refs([(kind, "new".to_owned())]).is_err());
}

#[test]
fn packed_flow_pages_release_memory_and_keep_reverse_lookups() {
    let dir = tempfile::tempdir().unwrap();
    let mut pipeline = DurabilityPipeline::open(dir.path(), FIRST_SEQ).unwrap();
    let kind = DictionaryKind::PolicyFlow;
    let refs: Vec<_> = (1..=16384)
        .rev()
        .map(|id| DictRef {
            kind,
            id,
            value: format!("{id:032x}").into(),
        })
        .collect();
    pipeline.dictionary.insert_refs(&refs).unwrap();
    pipeline.dictionary.insert_refs(&refs).unwrap();
    assert_eq!(pipeline.dictionary_stats(), (16384, 16384 * 32, 16384, 0));
    let bytes = pipeline.dictionary_estimated_bytes();
    assert!(bytes < 64 * 16384);
    for entry in &refs {
        if entry.id % 64 != 0 {
            pipeline.dictionary.remove(kind, entry.id);
        }
    }
    pipeline.dictionary.flows.compact();
    assert!(pipeline.dictionary_estimated_bytes() < bytes / 4);
    for entry in &refs {
        assert_eq!(
            pipeline.dictionary_id(kind, &entry.value),
            (entry.id % 64 == 0).then_some(entry.id)
        );
    }
}

#[test]
#[ignore = "manual Linux PolicyFlow memory and rotation benchmark"]
fn policy_flow_memory_probe() {
    let count: u64 = std::env::var("NQM_PROBE_ROWS").unwrap().parse().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut pipeline = DurabilityPipeline::open(dir.path(), FIRST_SEQ).unwrap();
    pipeline
        .accept_batch(&batch(0), &records(FIRST_SEQ, 1), &[])
        .unwrap();
    let kind = DictionaryKind::PolicyFlow;
    let start = std::time::Instant::now();
    for first in (1..=count).step_by(512) {
        let refs: Vec<_> = (first..=count.min(first + 511))
            .map(|id| DictRef {
                kind,
                id,
                value: format!("{id:032x}").into(),
            })
            .collect();
        pipeline.dictionary.insert_refs(&refs).unwrap();
    }
    let insert = start.elapsed();
    let start = std::time::Instant::now();
    for id in (1..=count).step_by(7) {
        let value = pipeline.resolve(kind, id).unwrap();
        assert_eq!(pipeline.dictionary_id(kind, value), Some(id));
    }
    let lookup = start.elapsed();
    let start = std::time::Instant::now();
    assert_eq!(pipeline.dictionary_stats().2 as u64, count);
    let stats = start.elapsed();
    let start = std::time::Instant::now();
    pipeline
        .rotate(pipeline.acknowledged_through(), |_, _| true)
        .unwrap();
    eprintln!(
        "rows={count} insert={insert:?} lookup={lookup:?} stats={stats:?} rotate={:?}",
        start.elapsed()
    );
    for line in std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .filter(|s| s.starts_with("VmRSS") || s.starts_with("VmHWM"))
    {
        eprintln!("{line}");
    }
}

#[test]
fn failed_streamed_rotation_keeps_both_dictionary_indexes() {
    let dir = tempfile::tempdir().unwrap();
    let mut pipeline = DurabilityPipeline::open(dir.path(), FIRST_SEQ).unwrap();
    let kind = DictionaryKind::PolicyFlow;
    let value = "0123456789abcdef0123456789abcdef";
    let refs = pipeline
        .prepare_refs([(kind, value.to_owned()), (kind, "legacy".to_owned())])
        .unwrap();
    pipeline
        .accept_batch(&batch(0), &records(FIRST_SEQ, 1), &refs)
        .unwrap();
    let through = pipeline.acknowledged_through();
    let path = dir
        .path()
        .join(format!("ingest-base-{}.json", through.unwrap() + 1));
    fs::create_dir(&path).unwrap();
    assert!(pipeline.rotate(through, |_, _| false).is_err());
    assert_eq!(pipeline.dictionary_stats(), (2, 38, 2, 0));
    assert_eq!(pipeline.resolve(kind, 1), Some(value));
    assert_eq!(pipeline.dictionary_id(kind, "legacy"), Some(2));
    fs::remove_dir(path).unwrap();
    pipeline.rotate(through, |_, _| false).unwrap();
    assert_eq!(pipeline.dictionary_stats(), (0, 0, 0, 0));
    assert_eq!(
        pipeline.prepare_refs([(kind, value.to_owned())]).unwrap()[0].id,
        3
    );
}

#[test]
fn packed_page_run_can_grow_in_both_directions_and_move_past_gaps() {
    let mut flows = flow_index::FlowIndex::default();
    let base = u64::MAX - 1023;
    let ids = [
        base + 128,
        1,
        base + 256,
        base + 64,
        base + 192,
        base + 257,
        base,
    ];
    for id in ids {
        flows.insert(id, &format!("{id:032x}"));
    }
    for id in [base + 128, base, base + 64, base + 192, base + 256] {
        assert!(flows.remove(id));
    }
    flows.compact();
    for id in [1, base + 257] {
        let value = format!("{id:032x}");
        assert_eq!(flows.get(id), Some(value.as_str()));
        assert_eq!(flows.id(&value), Some(id));
        assert!(flows.remove(id));
    }
    assert_eq!(flows.iter().count(), 0);
    flows.insert(42, &"é".repeat(16));
    assert_eq!(flows.id(&"é".repeat(16)), Some(42));
}
