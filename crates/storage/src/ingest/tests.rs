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
