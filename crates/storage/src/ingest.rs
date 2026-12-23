//! Single-writer journal commit protocol. The seal is the authority for replay.
//! Bytes beyond it can survive a crash and must be discarded before writing.

use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufWriter, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::dedup::{BatchIdentity, DedupCheckpoint, DedupOutcome, DedupRejection, DedupState};
use crate::dictionary::DictionaryKind;
use crate::domain::normalize_domain;
use crate::journal::{JournalReader, JournalRecord, JournalWriter};

const SEAL: &str = "ingest-seal.json";
const CHECKPOINT: &str = "ingest-checkpoint.json";
const BATCH_LOG: &str = "ingest-batches.log";
const VERSION: u32 = 1;
const TOMBSTONES: &str = "dict-tombstones.json";
const TOMBSTONE_VERSION: u32 = 1;

#[derive(Clone, Debug, Deserialize, Serialize)]
struct DictTombstone {
    kind: DictionaryKind,
    id: u64,
    value: Arc<str>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct DictTombstones {
    version: u32,
    entries: Vec<DictTombstone>,
}

impl Default for DictTombstones {
    fn default() -> Self {
        Self {
            version: TOMBSTONE_VERSION,
            entries: Vec::new(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub struct DictRef {
    pub kind: DictionaryKind,
    pub id: u64,
    pub value: Arc<str>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AcceptOutcome {
    Accepted,
    Duplicate,
}

#[derive(Debug)]
pub enum IngestError {
    Rejected(DedupRejection),
    JournalAppend(io::Error),
    DictionaryAppend(io::Error),
    Sync(io::Error),
    Checkpoint(io::Error),
    RecoveryRequired,
}

impl fmt::Display for IngestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(reason) => write!(f, "batch rejected: {reason:?}"),
            Self::JournalAppend(err) => write!(f, "journal append: {err}"),
            Self::DictionaryAppend(err) => write!(f, "batch metadata append: {err}"),
            Self::Sync(err) => write!(f, "commit sync: {err}"),
            Self::Checkpoint(err) => write!(f, "dedup checkpoint: {err}"),
            Self::RecoveryRequired => f.write_str("ingest failed; reopen for recovery"),
        }
    }
}

impl Error for IngestError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::JournalAppend(err)
            | Self::DictionaryAppend(err)
            | Self::Sync(err)
            | Self::Checkpoint(err) => Some(err),
            Self::Rejected(_) | Self::RecoveryRequired => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
struct Seal {
    version: u32,
    first_seq: u64,
    last_seq: Option<u64>,
    journal_len: u64,
    batch_log_len: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    segment_start: Option<u64>,
}

#[derive(Deserialize, Serialize)]
struct SegmentBase<R = Vec<DictRef>> {
    through: u64,
    dedup: DedupCheckpoint,
    refs: R,
    last_id: HashMap<DictionaryKind, u64>,
}

#[derive(Serialize)]
struct BorrowedRef<'a> {
    kind: DictionaryKind,
    id: u64,
    value: &'a str,
}

struct StreamingRefs<I>(std::cell::RefCell<I>);

impl<I: Iterator> Serialize for StreamingRefs<I>
where
    I::Item: Serialize,
{
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(&mut *self.0.borrow_mut())
    }
}

impl Seal {
    fn journal_path(self, dir: &Path) -> PathBuf {
        dir.join(format!(
            "journal-{}.log",
            self.segment_start.unwrap_or(self.first_seq)
        ))
    }

    fn batch_path(self, dir: &Path) -> PathBuf {
        self.segment_start.map_or_else(
            || dir.join(BATCH_LOG),
            |start| dir.join(format!("ingest-batches-{start}.log")),
        )
    }
}

#[derive(Deserialize, Serialize)]
struct BatchMetadata<Identity, Refs> {
    identity: Identity,
    dict_refs: Refs,
    record_count: usize,
    journal_end: u64,
}

mod flow_index;

const MAX_DENSE_DICTIONARY_ID: u64 = 2_097_152;

#[derive(Default)]
struct DictionaryRefs {
    flows: flow_index::FlowIndex,
    string_bytes: u64,
    by_id: HashMap<DictionaryKind, Vec<Option<Arc<str>>>>,
    by_id_sparse: HashMap<DictionaryKind, HashMap<u64, Arc<str>>>,
    by_value: HashMap<DictionaryKind, HashMap<Arc<str>, u64>>,
    last_id: HashMap<DictionaryKind, u64>,
}

fn dense_index(id: u64) -> Option<usize> {
    if id == 0 || id > MAX_DENSE_DICTIONARY_ID {
        return None;
    }
    usize::try_from(id - 1).ok()
}

#[derive(Default)]
struct StagedDictionaryRefs {
    by_id: HashMap<DictionaryKind, HashMap<u64, Arc<str>>>,
    by_value: HashMap<DictionaryKind, HashMap<Arc<str>, u64>>,
    last_id: HashMap<DictionaryKind, u64>,
}

impl StagedDictionaryRefs {
    fn get(&self, kind: DictionaryKind, id: u64) -> Option<&Arc<str>> {
        self.by_id.get(&kind)?.get(&id)
    }

    fn id(&self, kind: DictionaryKind, value: &str) -> Option<u64> {
        self.by_value.get(&kind)?.get(value).copied()
    }
}

fn validate_id(id: u64) -> io::Result<()> {
    if id == 0 {
        return Err(invalid_data("dictionary ID zero is reserved"));
    }
    Ok(())
}

fn validate_mapping(
    existing_by_id: Option<&str>,
    existing_id_for_value: Option<u64>,
    mapping: &DictRef,
) -> io::Result<Option<Arc<str>>> {
    if let Some(value) = existing_by_id {
        if value != mapping.value.as_ref() {
            return Err(invalid_data(
                "dictionary ID already maps to a different value",
            ));
        }
        return Ok(None);
    }
    if existing_id_for_value.is_some() {
        return Err(invalid_data(
            "dictionary value already maps to a different ID",
        ));
    }
    Ok(Some(Arc::clone(&mapping.value)))
}

impl DictionaryRefs {
    fn packed(kind: DictionaryKind, value: &str) -> bool {
        kind == DictionaryKind::PolicyFlow && value.len() == 32
    }

    fn get(&self, kind: DictionaryKind, id: u64) -> Option<&str> {
        if kind == DictionaryKind::PolicyFlow
            && let Some(value) = self.flows.get(id)
        {
            return Some(value);
        }
        if let Some(index) = dense_index(id)
            && let Some(value) = self
                .by_id
                .get(&kind)
                .and_then(|values| values.get(index))
                .and_then(Option::as_ref)
        {
            return Some(value);
        }
        self.by_id_sparse.get(&kind)?.get(&id).map(AsRef::as_ref)
    }

    fn iter(&self) -> impl Iterator<Item = (DictionaryKind, u64, &str)> + '_ {
        self.by_id
            .iter()
            .flat_map(|(&kind, values)| {
                values.iter().enumerate().filter_map(move |(index, value)| {
                    value
                        .as_ref()
                        .map(|value| (kind, (index as u64) + 1, value))
                })
            })
            .chain(self.by_id_sparse.iter().flat_map(|(&kind, values)| {
                values.iter().map(move |(&id, value)| (kind, id, value))
            }))
            .map(|(kind, id, value)| (kind, id, value.as_ref()))
            .chain(
                self.flows
                    .iter()
                    .map(|(id, value)| (DictionaryKind::PolicyFlow, id, value)),
            )
    }

    fn put(&mut self, kind: DictionaryKind, id: u64, value: Arc<str>) {
        self.string_bytes += value.len() as u64;
        if Self::packed(kind, &value) {
            self.flows.insert(id, &value);
            return;
        }
        self.by_value
            .entry(kind)
            .or_default()
            .insert(Arc::clone(&value), id);
        if let Some(index) = dense_index(id) {
            if let Some(sparse) = self.by_id_sparse.get_mut(&kind) {
                sparse.remove(&id);
                if sparse.is_empty() {
                    self.by_id_sparse.remove(&kind);
                }
            }
            let entries = self.by_id.entry(kind).or_default();
            if index >= entries.len() {
                entries.resize_with(index + 1, || None);
            }
            entries[index] = Some(value);
        } else {
            self.by_id_sparse.entry(kind).or_default().insert(id, value);
        }
    }

    fn stage(&self, refs: &[DictRef]) -> io::Result<StagedDictionaryRefs> {
        let mut staged = StagedDictionaryRefs::default();
        for mapping in refs {
            validate_id(mapping.id)?;
            let existing_by_id = self
                .get(mapping.kind, mapping.id)
                .or_else(|| staged.get(mapping.kind, mapping.id).map(AsRef::as_ref));
            let existing_id = self
                .id(mapping.kind, &mapping.value)
                .or_else(|| staged.id(mapping.kind, &mapping.value));
            let Some(value) = validate_mapping(existing_by_id, existing_id, mapping)? else {
                continue;
            };
            staged
                .by_id
                .entry(mapping.kind)
                .or_default()
                .insert(mapping.id, Arc::clone(&value));
            staged
                .by_value
                .entry(mapping.kind)
                .or_default()
                .insert(value, mapping.id);
            let last_id = staged.last_id.entry(mapping.kind).or_default();
            *last_id = (*last_id).max(mapping.id);
        }
        Ok(staged)
    }

    fn insert_refs(&mut self, refs: &[DictRef]) -> io::Result<()> {
        if refs.len() > 16 {
            let mut max_index_by_kind: HashMap<DictionaryKind, usize> = HashMap::new();
            let mut count_by_kind: HashMap<DictionaryKind, usize> = HashMap::new();
            for mapping in refs {
                validate_id(mapping.id)?;
                if Self::packed(mapping.kind, &mapping.value) {
                    continue;
                }
                if let Some(index) = dense_index(mapping.id) {
                    max_index_by_kind
                        .entry(mapping.kind)
                        .and_modify(|max| *max = (*max).max(index))
                        .or_insert(index);
                }
                *count_by_kind.entry(mapping.kind).or_default() += 1;
            }
            for (kind, max_index) in max_index_by_kind {
                let entries = self.by_id.entry(kind).or_default();
                if max_index >= entries.len() {
                    entries.resize_with(max_index + 1, || None);
                }
            }
            for (kind, count) in count_by_kind {
                self.by_value.entry(kind).or_default().reserve(count);
            }
        }
        for mapping in refs {
            validate_id(mapping.id)?;
            let existing_by_id = self.get(mapping.kind, mapping.id);
            let existing_id = self.id(mapping.kind, &mapping.value);
            let Some(value) = validate_mapping(existing_by_id, existing_id, mapping)? else {
                continue;
            };
            self.put(mapping.kind, mapping.id, value);
            let last_id = self.last_id.entry(mapping.kind).or_default();
            *last_id = (*last_id).max(mapping.id);
        }
        Ok(())
    }

    fn extend(&mut self, staged: StagedDictionaryRefs) {
        for (kind, entries) in staged.by_id {
            for (id, value) in entries {
                self.put(kind, id, value);
            }
        }
        for (kind, id) in staged.last_id {
            let last_id = self.last_id.entry(kind).or_default();
            *last_id = (*last_id).max(id);
        }
    }

    fn id(&self, kind: DictionaryKind, value: &str) -> Option<u64> {
        if Self::packed(kind, value) {
            return self.flows.id(value);
        }
        self.by_value.get(&kind)?.get(value).copied()
    }

    fn compact(&mut self) {
        self.flows.compact();
        // Rotation used to rebuild these containers. Release excess capacity
        // after large deletions without copying the retained index every time.
        for values in self.by_id.values_mut() {
            if values.len() <= values.capacity() / 4 {
                values.shrink_to_fit();
            }
        }
        for values in self.by_value.values_mut() {
            if values.len() <= values.capacity() / 4 {
                values.shrink_to_fit();
            }
        }
        for values in self.by_id_sparse.values_mut() {
            if values.len() <= values.capacity() / 4 {
                values.shrink_to_fit();
            }
        }
    }

    fn remove(&mut self, kind: DictionaryKind, id: u64) {
        if kind == DictionaryKind::PolicyFlow && self.flows.remove(id) {
            self.string_bytes -= 32;
            return;
        }
        let value = if let Some(index) = dense_index(id) {
            let Some(entries) = self.by_id.get_mut(&kind) else {
                return;
            };
            let Some(slot) = entries.get_mut(index) else {
                return;
            };
            let value = slot.take();
            while entries.last().is_some_and(Option::is_none) {
                entries.pop();
            }
            if entries.is_empty() {
                self.by_id.remove(&kind);
            }
            value
        } else {
            let value = self
                .by_id_sparse
                .get_mut(&kind)
                .and_then(|entries| entries.remove(&id));
            if self.by_id_sparse.get(&kind).is_some_and(HashMap::is_empty) {
                self.by_id_sparse.remove(&kind);
            }
            value
        };
        if let Some(value) = value
            && let Some(values) = self.by_value.get_mut(&kind)
        {
            self.string_bytes -= value.len() as u64;
            values.remove(&value);
        }
    }
}

trait Syncer: Send {
    fn sync(
        &mut self,
        journal: &mut JournalWriter,
        batches: &mut JournalWriter,
        dir: &Path,
        seal: &Seal,
    ) -> io::Result<()>;
}

struct FileSyncer;

impl Syncer for FileSyncer {
    fn sync(
        &mut self,
        journal: &mut JournalWriter,
        batches: &mut JournalWriter,
        dir: &Path,
        seal: &Seal,
    ) -> io::Result<()> {
        journal.sync_linked_segment()?;
        batches.sync_linked_segment()?;
        publish(dir, SEAL, seal)
    }
}

pub struct DurabilityPipeline {
    dir: PathBuf,
    journal: JournalWriter,
    batches: JournalWriter,
    dedup: DedupState,
    dictionary: DictionaryRefs,
    acknowledged: Seal,
    syncer: Box<dyn Syncer>,
    recovery_required: bool,
    tombstones: DictTombstones,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PolicyFlowPrune {
    Unchanged,
    TombstonesPublished(usize),
}

impl DurabilityPipeline {
    /// Returns true when the durability pipeline cannot accept further writes
    /// without being reopened for recovery.
    pub(crate) fn requires_reopen(&self) -> bool {
        self.recovery_required || self.journal.is_io_failed() || self.batches.is_io_failed()
    }

    /// Open a dedicated, durably linked directory with exclusive writer access.
    /// The initial sequence is fixed for the lifetime of this journal.
    pub fn open(dir: &Path, first_seq: u64) -> io::Result<Self> {
        let journal_path = dir.join(format!("journal-{first_seq}.log"));
        let batch_path = dir.join(BATCH_LOG);
        let checkpoint_path = dir.join(CHECKPOINT);
        let checkpoint = match File::open(&checkpoint_path) {
            Ok(file) => Some(serde_json::from_reader::<_, (Seal, serde::de::IgnoredAny)>(file)?.0),
            Err(err) if err.kind() == ErrorKind::NotFound => None,
            Err(err) => return Err(err),
        };
        let seal: Seal = match File::open(dir.join(SEAL)) {
            Ok(file) => serde_json::from_reader(file)?,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                if checkpoint.is_some() || journal_path.try_exists()? || batch_path.try_exists()? {
                    return Err(invalid_data("missing ingest seal"));
                }
                let seal = Seal {
                    version: VERSION,
                    first_seq,
                    last_seq: None,
                    journal_len: 0,
                    batch_log_len: 0,
                    segment_start: None,
                };
                publish(dir, SEAL, &seal)?;
                seal
            }
            Err(err) => return Err(err),
        };
        if seal.version != VERSION || seal.first_seq != first_seq {
            return Err(invalid_data(
                "ingest seal version or initial sequence mismatch",
            ));
        }
        if checkpoint.is_some_and(|saved| {
            saved.version != seal.version
                || saved.first_seq != seal.first_seq
                || saved.last_seq > seal.last_seq
                || (saved.segment_start == seal.segment_start
                    && (saved.journal_len > seal.journal_len
                        || saved.batch_log_len > seal.batch_log_len))
        }) {
            return Err(invalid_data(
                "dedup checkpoint exceeds the committed journal boundary",
            ));
        }

        let journal_path = seal.journal_path(dir);
        let batch_path = seal.batch_path(dir);
        let mut journal = JournalReader::segment_prefix(
            &journal_path,
            seal.segment_start.unwrap_or(first_seq),
            seal.journal_len,
        )?;
        let mut batches = JournalReader::segment_prefix(&batch_path, 0, seal.batch_log_len)?;
        let mut dedup = DedupState::default();
        let mut dictionary = DictionaryRefs::default();
        let mut base_through = None;
        let tombstones = load_tombstones(dir)?;
        if let Some(start) = seal.segment_start {
            let base: SegmentBase = serde_json::from_reader(File::open(
                dir.join(format!("ingest-base-{start}.json")),
            )?)?;
            if base.through.checked_add(1) != Some(start) {
                return Err(invalid_data("ingest segment base does not match its start"));
            }
            base_through = Some(base.through);
            dedup = DedupState::restore(&base.dedup.to_bytes()?)?;
            dictionary.insert_refs(&base.refs)?;
            for (kind, watermark) in base.last_id {
                let id = dictionary.last_id.entry(kind).or_default();
                *id = (*id).max(watermark);
            }
            apply_tombstones(&mut dictionary, &tombstones);
        }
        while let Some(record) = batches.read_next()? {
            let batch: BatchMetadata<BatchIdentity, Vec<DictRef>> =
                serde_json::from_slice(&record.payload)?;
            for _ in 0..batch.record_count {
                if journal.read_next()?.is_none() {
                    return Err(invalid_data(
                        "committed batch records are missing or invalid",
                    ));
                }
            }
            if journal.valid_len() != batch.journal_end
                || dedup.observe(&batch.identity) != DedupOutcome::Accepted
            {
                return Err(invalid_data("invalid committed batch metadata"));
            }
            tombstones.stage_replayed_refs(&mut dictionary, &batch.dict_refs)?;
        }
        if batches.valid_len() != seal.batch_log_len
            || journal.valid_len() != seal.journal_len
            || journal.report().last_seq.or(base_through) != seal.last_seq
        {
            return Err(invalid_data(
                "ingest seal does not match the verified journal prefix",
            ));
        }

        let next_journal_seq = seal
            .last_seq
            .map_or(Some(first_seq), |seq| seq.checked_add(1));
        let next_batch_seq = batches
            .report()
            .last_seq
            .map_or(Some(0), |seq| seq.checked_add(1));
        let journal =
            JournalWriter::resume_segment(&journal_path, dir, seal.journal_len, next_journal_seq)?;
        let batches =
            JournalWriter::resume_segment(&batch_path, dir, seal.batch_log_len, next_batch_seq)?;
        publish(dir, CHECKPOINT, &(seal, dedup.checkpoint()))?;

        apply_tombstones(&mut dictionary, &tombstones);
        Ok(Self {
            dir: dir.to_owned(),
            journal,
            batches,
            dedup,
            dictionary,
            acknowledged: seal,
            syncer: Box::new(FileSyncer),
            recovery_required: false,
            tombstones,
        })
    }

    /// The last data record covered by the durable dedup checkpoint.
    pub fn acknowledged_through(&self) -> Option<u64> {
        self.acknowledged.last_seq
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn pause_sync_for_test(
        &mut self,
        reached: std::sync::mpsc::Sender<(u64, u64)>,
        proceed: std::sync::mpsc::Receiver<()>,
    ) {
        self.syncer = Box::new(PausedSyncer { reached, proceed });
    }

    /// Replay only the data prefix covered by the durable dedup checkpoint.
    pub fn committed_records(&self) -> io::Result<JournalReader> {
        let seal = self.acknowledged;
        JournalReader::segment_prefix(
            &seal.journal_path(&self.dir),
            seal.segment_start.unwrap_or(seal.first_seq),
            seal.journal_len,
        )
    }

    pub(crate) fn directory(&self) -> &Path {
        &self.dir
    }

    pub(crate) fn needs_rotation(&self) -> bool {
        const SEGMENT_BYTES: u64 = 16 * 1024 * 1024;
        self.acknowledged.journal_len >= SEGMENT_BYTES
            || self.acknowledged.batch_log_len >= SEGMENT_BYTES
    }

    pub(crate) fn rotate(
        &mut self,
        checkpoint_through: Option<u64>,
        mut keep: impl FnMut(DictionaryKind, u64) -> bool,
    ) -> io::Result<()> {
        let Some(through) = self.acknowledged.last_seq else {
            return Ok(());
        };
        if self.acknowledged.journal_len == 0 {
            return Ok(());
        }
        if checkpoint_through < Some(through) {
            return Err(invalid_data(
                "manifest checkpoint does not cover the acknowledged journal",
            ));
        }
        let previous = self.acknowledged;
        let start = through
            .checked_add(1)
            .ok_or_else(|| io::Error::other("journal exhausted"))?;
        let seal = Seal {
            segment_start: Some(start),
            journal_len: 0,
            batch_log_len: 0,
            ..self.acknowledged
        };
        // Stream the existing wire shape. Defer all removals until the new
        // seal is durable so a failed publication leaves the old index intact.
        let mut removed = Vec::new();
        let refs = self.dictionary.iter().filter_map(|(kind, id, value)| {
            if keep(kind, id) {
                Some(BorrowedRef { kind, id, value })
            } else {
                removed.push((kind, id));
                None
            }
        });
        let base = SegmentBase {
            through,
            refs: StreamingRefs(std::cell::RefCell::new(refs)),
            dedup: self.dedup.checkpoint().clone(),
            last_id: self.dictionary.last_id.clone(),
        };
        publish(&self.dir, &format!("ingest-base-{start}.json"), &base)?;
        drop(base);
        let journal = JournalWriter::resume_segment(
            &seal.journal_path(&self.dir),
            &self.dir,
            0,
            Some(start),
        )?;
        let batches =
            JournalWriter::resume_segment(&seal.batch_path(&self.dir), &self.dir, 0, Some(0))?;
        crate::sync_all(&File::open(&self.dir)?)?;
        self.recovery_required = true;
        publish(&self.dir, SEAL, &seal)?;
        self.acknowledged = seal;
        self.journal = journal;
        self.batches = batches;
        for (kind, id) in removed {
            self.dictionary.remove(kind, id);
        }
        self.dictionary.compact();
        self.recovery_required = false;
        if !self.tombstones.entries.is_empty() {
            self.tombstones = DictTombstones::default();
            publish(&self.dir, TOMBSTONES, &self.tombstones)?;
        }
        let first = previous.segment_start.unwrap_or(previous.first_seq);
        fs::hard_link(
            previous.journal_path(&self.dir),
            self.dir.join(format!("journal-{first}-{through}.log")),
        )?;
        crate::sync_all(&File::open(&self.dir)?)
    }

    pub(crate) fn segment_start(&self) -> Option<u64> {
        self.acknowledged.segment_start
    }

    pub(crate) fn base_through(&self) -> Option<u64> {
        self.acknowledged
            .segment_start
            .and_then(|start| start.checked_sub(1))
    }

    pub fn resolve(&self, kind: DictionaryKind, id: u64) -> Option<&str> {
        self.dictionary.get(kind, id)
    }

    pub(crate) fn dictionary_id(&self, kind: DictionaryKind, value: &str) -> Option<u64> {
        self.dictionary.id(kind, value)
    }

    pub(crate) fn dictionary_stats(&self) -> (usize, u64, usize, usize) {
        let dict = &self.dictionary;
        let entries = dict.by_value.values().map(HashMap::len).sum::<usize>() + dict.flows.len();
        let policy_flows = dict
            .by_value
            .get(&DictionaryKind::PolicyFlow)
            .map_or(0, HashMap::len)
            + dict.flows.len();
        (
            entries,
            dict.string_bytes,
            policy_flows,
            self.tombstones.entries.len(),
        )
    }

    pub(crate) fn dictionary_estimated_bytes(&self) -> u64 {
        let dict = &self.dictionary;
        let mut bytes =
            dict.flows.estimated_bytes() + (dict.string_bytes - dict.flows.len() as u64 * 32);
        for values in dict.by_value.values() {
            bytes += values.len() as u64 * size_of::<[usize; 2]>() as u64;
            bytes += values.capacity() as u64 * (size_of::<(Arc<str>, u64)>() + 1) as u64;
        }
        for values in dict.by_id.values() {
            bytes += values.capacity() as u64 * size_of::<Option<Arc<str>>>() as u64;
        }
        for values in dict.by_id_sparse.values() {
            bytes += values.capacity() as u64 * (size_of::<(u64, Arc<str>)>() + 1) as u64;
        }
        bytes
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn prune_policy_flows(
        &mut self,
        keep: impl Fn(u64) -> bool,
    ) -> io::Result<PolicyFlowPrune> {
        let mut removed = Vec::new();
        for (kind, id, value) in self.dictionary.iter() {
            if kind == DictionaryKind::PolicyFlow && !keep(id) {
                removed.push(DictTombstone {
                    kind,
                    id,
                    value: Arc::from(value),
                });
            }
        }
        self.publish_policy_flow_tombstones(removed)
    }

    /// Remove only the supplied candidate `PolicyFlow` IDs. Maintenance uses
    /// incremental hot/cold reference tracking to avoid scanning the entire
    /// retained dictionary and archive on every tick.
    pub(crate) fn prune_policy_flow_candidates(
        &mut self,
        candidates: impl IntoIterator<Item = u64>,
    ) -> io::Result<PolicyFlowPrune> {
        let mut seen = HashSet::new();
        let mut removed = Vec::new();
        for id in candidates {
            if !seen.insert(id) {
                continue;
            }
            if let Some(value) = self.dictionary.get(DictionaryKind::PolicyFlow, id) {
                removed.push(DictTombstone {
                    kind: DictionaryKind::PolicyFlow,
                    id,
                    value: Arc::from(value),
                });
            }
        }
        self.publish_policy_flow_tombstones(removed)
    }

    fn publish_policy_flow_tombstones(
        &mut self,
        removed: Vec<DictTombstone>,
    ) -> io::Result<PolicyFlowPrune> {
        if removed.is_empty() {
            return Ok(PolicyFlowPrune::Unchanged);
        }
        let mut next_tombstones = self.tombstones.clone();
        let first = next_tombstones.entries.len();
        let count = removed.len();
        next_tombstones.entries.extend(removed);
        publish(&self.dir, TOMBSTONES, &next_tombstones)?;
        self.tombstones = next_tombstones;
        for entry in &self.tombstones.entries[first..] {
            self.dictionary.remove(entry.kind, entry.id);
        }
        self.dictionary.compact();
        Ok(PolicyFlowPrune::TombstonesPublished(count))
    }

    pub(crate) fn visit_policy_flow_ids(&self, mut visit: impl FnMut(u64)) {
        for (id, _) in self.dictionary.flows.iter() {
            visit(id);
        }
        if let Some(values) = self.dictionary.by_id.get(&DictionaryKind::PolicyFlow) {
            for (index, value) in values.iter().enumerate() {
                if value.is_some() {
                    visit((index as u64) + 1);
                }
            }
        }
        if let Some(values) = self
            .dictionary
            .by_id_sparse
            .get(&DictionaryKind::PolicyFlow)
        {
            for &id in values.keys() {
                visit(id);
            }
        }
    }

    pub(crate) fn prepare_refs(
        &self,
        values: impl IntoIterator<Item = (DictionaryKind, String)>,
    ) -> io::Result<Vec<DictRef>> {
        let mut last_id = self.dictionary.last_id.clone();
        values
            .into_iter()
            .filter(|(kind, value)| {
                // Hard guard at the Domain dictionary boundary: an address or
                // malformed value is never interned, even if a writer skipped
                // collector normalization.
                (*kind != DictionaryKind::Domain
                    || normalize_domain(value).as_deref() == Some(value.as_str()))
                    && self.dictionary_id(*kind, value).is_none()
            })
            .map(|(kind, value)| {
                let id = last_id.entry(kind).or_default();
                *id = id
                    .checked_add(1)
                    .ok_or_else(|| io::Error::other("dictionary ID exhausted"))?;
                Ok(DictRef {
                    kind,
                    id: *id,
                    value: Arc::from(value),
                })
            })
            .collect()
    }

    pub(crate) fn check_batch(
        &self,
        identity: &BatchIdentity,
    ) -> Result<AcceptOutcome, IngestError> {
        if self.recovery_required {
            return Err(IngestError::RecoveryRequired);
        }
        match self.dedup.clone().observe(identity) {
            DedupOutcome::Accepted => Ok(AcceptOutcome::Accepted),
            DedupOutcome::Duplicate => Ok(AcceptOutcome::Duplicate),
            DedupOutcome::Rejected(reason) => Err(IngestError::Rejected(reason)),
        }
    }

    /// Return Accepted only after the journal, metadata and checkpoint are durable.
    /// Batch identity admission and journal sequence assignment belong to the caller.
    pub fn accept_batch(
        &mut self,
        identity: &BatchIdentity,
        records: &[JournalRecord],
        dict_refs: &[DictRef],
    ) -> Result<AcceptOutcome, IngestError> {
        if self.recovery_required {
            return Err(IngestError::RecoveryRequired);
        }
        let mut dedup = self.dedup.clone();
        match dedup.observe(identity) {
            DedupOutcome::Accepted => {}
            DedupOutcome::Duplicate => return Ok(AcceptOutcome::Duplicate),
            DedupOutcome::Rejected(reason) => return Err(IngestError::Rejected(reason)),
        }

        self.recovery_required = true;
        for record in records {
            self.journal
                .append(record)
                .map_err(IngestError::JournalAppend)?;
        }
        let staged_refs = self
            .dictionary
            .stage(dict_refs)
            .map_err(IngestError::DictionaryAppend)?;
        let batch_seq = self.batches.next_seq().ok_or_else(|| {
            IngestError::DictionaryAppend(io::Error::other("batch log sequence space exhausted"))
        })?;
        let metadata = BatchMetadata {
            identity,
            dict_refs,
            record_count: records.len(),
            journal_end: self.journal.written_len(),
        };
        let batch = JournalRecord {
            seq: batch_seq,
            ts_ms: 0,
            payload: serde_json::to_vec(&metadata)
                .map_err(|err| IngestError::DictionaryAppend(err.into()))?,
        };
        self.batches
            .append(batch)
            .map_err(IngestError::DictionaryAppend)?;

        let seal = Seal {
            last_seq: records
                .last()
                .map(|record| record.seq)
                .or(self.acknowledged.last_seq),
            journal_len: self.journal.written_len(),
            batch_log_len: self.batches.written_len(),
            ..self.acknowledged
        };
        self.syncer
            .sync(&mut self.journal, &mut self.batches, &self.dir, &seal)
            .map_err(IngestError::Sync)?;
        publish(&self.dir, CHECKPOINT, &(seal, dedup.checkpoint()))
            .map_err(IngestError::Checkpoint)?;

        self.dedup = dedup;
        self.dictionary.extend(staged_refs);
        self.acknowledged = seal;
        self.recovery_required = false;
        Ok(AcceptOutcome::Accepted)
    }
}

#[cfg(any(test, feature = "test-support"))]
struct PausedSyncer {
    reached: std::sync::mpsc::Sender<(u64, u64)>,
    proceed: std::sync::mpsc::Receiver<()>,
}

#[cfg(any(test, feature = "test-support"))]
impl Syncer for PausedSyncer {
    fn sync(
        &mut self,
        journal: &mut JournalWriter,
        batches: &mut JournalWriter,
        dir: &Path,
        seal: &Seal,
    ) -> io::Result<()> {
        assert!(journal.sealed_len() < seal.journal_len);
        assert!(batches.sealed_len() < seal.batch_log_len);
        let pause = |journal_len, batch_len| -> io::Result<()> {
            self.reached
                .send((journal_len, batch_len))
                .map_err(io::Error::other)?;
            self.proceed
                .recv_timeout(std::time::Duration::from_secs(5))
                .map_err(io::Error::other)
        };
        pause(journal.sealed_len(), batches.sealed_len())?;
        journal.sync_linked_segment()?;
        pause(journal.sealed_len(), batches.sealed_len())?;
        batches.sync_linked_segment()?;
        publish(dir, SEAL, seal)
    }
}

pub(crate) fn reclaim_segments_in_dir(
    dir: &Path,
    segment_start: Option<u64>,
    checkpoint: Option<u64>,
) -> io::Result<()> {
    let Some(start) = segment_start else {
        return Ok(());
    };
    if checkpoint < start.checked_sub(1) {
        return Err(invalid_data(
            "manifest checkpoint does not cover the retired journal",
        ));
    }
    let mut removed = false;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let retired = name == BATCH_LOG
            || [
                ("journal-", ".log"),
                ("ingest-batches-", ".log"),
                ("ingest-base-", ".json"),
            ]
            .iter()
            .any(|(prefix, suffix)| {
                name.strip_prefix(prefix)
                    .and_then(|name| name.strip_suffix(suffix))
                    .and_then(|name| name.split('-').next()?.parse::<u64>().ok())
                    .is_some_and(|sequence| sequence < start)
            });
        if retired {
            fs::remove_file(entry.path())?;
            removed = true;
        }
    }
    if removed {
        crate::sync_all(&File::open(dir)?)?;
    }
    Ok(())
}

pub(crate) fn publish(dir: &Path, name: &str, contents: &impl Serialize) -> io::Result<()> {
    publish_file(dir, name, |writer| {
        serde_json::to_writer(writer, contents)?;
        Ok(())
    })
}

pub(crate) fn publish_file(
    dir: &Path,
    name: &str,
    write: impl FnOnce(&mut BufWriter<&File>) -> io::Result<()>,
) -> io::Result<()> {
    let temp = dir.join(format!("{name}.tmp"));
    let file = File::create(&temp)?;
    let mut writer = BufWriter::new(&file);
    write(&mut writer)?;
    writer.flush()?;
    crate::sync_all(&file)?;
    crate::page_cache::dontneed(&file);
    fs::rename(temp, dir.join(name))?;
    crate::sync_all(&File::open(dir)?)?;
    Ok(())
}

fn load_tombstones(dir: &Path) -> io::Result<DictTombstones> {
    match File::open(dir.join(TOMBSTONES)) {
        Ok(file) => {
            let tombstones: DictTombstones = serde_json::from_reader(file)?;
            if tombstones.version != TOMBSTONE_VERSION {
                return Err(invalid_data("unsupported dictionary tombstone version"));
            }
            Ok(tombstones)
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(DictTombstones::default()),
        Err(err) => Err(err),
    }
}

impl DictTombstones {
    fn stage_replayed_refs(
        &self,
        dictionary: &mut DictionaryRefs,
        refs: &[DictRef],
    ) -> io::Result<()> {
        apply_tombstones(dictionary, self);
        dictionary.insert_refs(refs)
    }
}

fn apply_tombstones(dictionary: &mut DictionaryRefs, tombstones: &DictTombstones) {
    for entry in &tombstones.entries {
        if dictionary
            .get(entry.kind, entry.id)
            .is_some_and(|value| value == entry.value.as_ref())
        {
            dictionary.remove(entry.kind, entry.id);
        }
    }
}

fn invalid_data(message: &str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message)
}

/// Sealed dictionary only. No writer, recovery, lock or publish capability.
pub(crate) struct FrozenDictionary(DictionaryRefs);

impl FrozenDictionary {
    pub(crate) fn resolve(&self, kind: DictionaryKind, id: u64) -> Option<&str> {
        self.0.get(kind, id)
    }

    pub(crate) fn id(&self, kind: DictionaryKind, value: &str) -> Option<u64> {
        self.0.id(kind, value)
    }

    /// Unlike writable recovery, require exact lengths and an already durable
    /// dedup state. Rotation changes segment identity without advancing dedup.
    pub(crate) fn load(dir: &Path, through: Option<u64>) -> io::Result<Self> {
        let seal: Seal = serde_json::from_reader(File::open(dir.join(SEAL))?)?;
        let (saved, checkpoint): (Seal, DedupCheckpoint) =
            serde_json::from_reader(File::open(dir.join(CHECKPOINT))?)?;
        let rotated = seal.segment_start.is_some_and(|start| {
            start.checked_sub(1) == seal.last_seq
                && seal.journal_len == 0
                && seal.batch_log_len == 0
                && saved.segment_start < Some(start)
        });
        if seal.version != VERSION
            || seal.first_seq != crate::engine::FIRST_SEQ
            || through != seal.last_seq
            || saved.version != VERSION
            || saved.first_seq != seal.first_seq
            || saved.last_seq != through
            || (saved != seal && !rotated)
        {
            return Err(invalid_data("inconsistent frozen seal or checkpoint"));
        }
        let prefix = |path: PathBuf, start, len| {
            if fs::metadata(&path)?.len() != len {
                return Err(invalid_data("unsealed or missing journal bytes"));
            }
            JournalReader::segment_prefix(&path, start, len)
        };
        let mut journal = prefix(
            seal.journal_path(dir),
            seal.segment_start.unwrap_or(seal.first_seq),
            seal.journal_len,
        )?;
        let mut batches = prefix(seal.batch_path(dir), 0, seal.batch_log_len)?;
        let tombstones = load_tombstones(dir)?;
        let mut refs = DictionaryRefs::default();
        let mut dedup = DedupState::default();
        let mut base_through = None;
        if let Some(start) = seal.segment_start {
            let base: SegmentBase = serde_json::from_reader(io::BufReader::new(File::open(
                dir.join(format!("ingest-base-{start}.json")),
            )?))?;
            if base.through.checked_add(1) != Some(start)
                || Some(base.through) > through
                || base
                    .refs
                    .iter()
                    .any(|r| base.last_id.get(&r.kind) < Some(&r.id))
            {
                return Err(invalid_data("invalid segment base"));
            }
            base_through = Some(base.through);
            dedup = DedupState::restore(&base.dedup.to_bytes()?)?;
            refs.insert_refs(&base.refs)?;
        }
        while let Some(record) = batches.read_next()? {
            let batch: BatchMetadata<BatchIdentity, Vec<DictRef>> =
                serde_json::from_slice(&record.payload)?;
            let event = journal
                .read_next()?
                .ok_or_else(|| invalid_data("missing traffic event"))?;
            if batch.record_count != 1
                || batch.journal_end != journal.valid_len()
                || dedup.observe(&batch.identity) != DedupOutcome::Accepted
            {
                return Err(invalid_data("invalid frozen traffic batch"));
            }
            crate::engine::verify_event(&event.payload, &batch.identity)?;
            tombstones.stage_replayed_refs(&mut refs, &batch.dict_refs)?;
        }
        if journal.report().last_seq.or(base_through) != through
            || journal.valid_len() != seal.journal_len
            || batches.valid_len() != seal.batch_log_len
            || dedup.checkpoint().to_bytes()? != checkpoint.to_bytes()?
        {
            return Err(invalid_data("frozen journal does not match checkpoint"));
        }
        apply_tombstones(&mut refs, &tombstones);
        Ok(Self(refs))
    }
}

#[cfg(test)]
#[path = "ingest/tests.rs"]
mod tests;
