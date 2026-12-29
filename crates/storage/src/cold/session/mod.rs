//! Cold immutable session Parquet (`spart-*`) + sorted `.sidx` point-lookup index
//! + row-group pruning scan + COW replacement and compaction.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use arrow_array::{
    Array, ArrayRef, BinaryArray, Float64Array, Int32Array, Int64Array, RecordBatch, StringArray,
    UInt8Array, UInt16Array, UInt64Array,
};
use parquet::arrow::{
    ArrowWriter, ProjectionMask,
    arrow_reader::{
        ArrowReaderMetadata, ParquetRecordBatchReader, ParquetRecordBatchReaderBuilder,
        RowSelection, RowSelector,
    },
};
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::metadata::ParquetMetaDataReader;
use parquet::file::properties::{EnabledStatistics, WriterProperties};
use parquet::file::statistics::Statistics;
use parquet::schema::types::ColumnPath;

use crate::cold::manifest::{
    ArchiveKind, ColdDictRefs, ColdManifest, ColdManifestStore, ColdPartEntry, ColdPartStats,
    ColdQuerySnapshot, ColdState, SessionArchiveState, finalize_temp_file, fingerprint, hour_floor,
    invalid_data, lock_exclusive,
};
use crate::cold::xxh3::xxh3_64;
use crate::cold::{BloomFilter, bytes_to_ip, ip_to_bytes};
use crate::engine::{FlowSessionRecord, SessionClientScanStats, SessionPageFilter};
use crate::query::{QueryError, SessionScanBudget};

pub(crate) const SESSION_ROW_GROUP_ROWS: usize = 16_384;
pub(crate) const SESSION_BATCH_ROWS: usize = 4_096;
pub(crate) const DEFAULT_SESSION_COW_THRESHOLD: usize = 32_768;
pub(crate) const MAX_COMPACTION_WORKING_SET_ROWS: u64 = SESSION_ROW_GROUP_ROWS as u64;

const SIDX_MAGIC: [u8; 4] = *b"NQSX";
const SIDX_VERSION: u32 = 1;
const SIDX_HEADER_BYTES: usize = 24;
const SIDX_ENTRY_BYTES: usize = 22;

mod parquet_io;
mod sidx;

use parquet_io::*;
pub(crate) use parquet_io::{
    ColdRecognitionRow, compute_session_dict_refs, seal_session_part_with_hasher, sort_session_rows,
};
use sidx::*;
pub(crate) use sidx::{lookup_in_sidx, validate_sidx_file};

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ColdSessionRow {
    pub session_id: String,
    pub gateway_id: u64,
    pub ip_version: u8,
    pub protocol: u8,
    pub client_ip: Vec<u8>,
    pub client_port: u16,
    pub remote_ip: Vec<u8>,
    pub remote_port: u16,
    pub direction: u8,
    pub started_at_ms: i64,
    pub last_seen_at_ms: i64,
    pub ended_at_ms: Option<i64>,
    pub lifecycle: u8,
    pub scope: u8,
    pub policy_boot_id: Option<u64>,
    pub policy_flow_id: Option<u64>,
    pub device_id: u64,
    pub application_id: u64,
    pub category_id: u64,
    pub organization_id: u64,
    pub protocol_id: u64,
    pub domain_id: u64,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub packets: u64,
    pub revision: u64,
    pub path_type: i32,
    pub nat: i32,
    pub source_segment: String,
    pub destination_segment: String,
    pub traffic_role: String,
    pub reason: String,
    pub evidence_json: String,
    pub app_conf: f64,
    pub org_conf: f64,
    pub proto_conf: f64,
    pub conf: f64,
    pub traffic_event_count: u64,
    pub dropped_contributions: u64,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct ColdAppClientRow<'a> {
    pub session_id: &'a str,
    pub last_seen_at_ms: i64,
    pub application_id: u64,
    pub protocol_id: u64,
    pub device_id: u64,
    pub ip_version: u8,
    pub client_ip: &'a [u8],
}

/// One projected session row for a single client's association aggregates.
///
/// Holds only columns that already exist in the session Parquet schema; the
/// owner resolves dictionary ids and addresses.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ColdClientAssociationRow<'a> {
    pub session_id: &'a str,
    pub started_at_ms: i64,
    pub last_seen_at_ms: i64,
    pub protocol: u8,
    pub remote_port: u16,
    pub ip_version: u8,
    pub remote_ip: &'a [u8],
    pub application_id: u64,
    pub protocol_id: u64,
    pub category_id: u64,
    pub domain_id: u64,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub packets: u64,
    pub confidence: f64,
}

/// Location of one projected session row selected during a flows scan.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ColdClientFlowKey<'a> {
    pub session_id: &'a str,
    pub last_seen_at_ms: i64,
}

impl ColdSessionRow {
    pub(crate) fn from_record(
        session_id: String,
        record: &FlowSessionRecord<'_>,
        traffic_event_count: u64,
        dropped_contributions: u64,
    ) -> io::Result<Self> {
        let fact = record.fact;
        let attr = record.attribution;
        Ok(Self {
            session_id,
            gateway_id: fact.key.gateway_id.0,
            ip_version: fact.key.ip_version as u8,
            protocol: fact.key.protocol,
            client_ip: ip_to_bytes(fact.key.client_ip),
            client_port: fact.key.client_port,
            remote_ip: ip_to_bytes(fact.key.remote_ip),
            remote_port: fact.key.remote_port,
            direction: u8::try_from(fact.key.direction as i32).map_err(invalid_data)?,
            started_at_ms: i64::try_from(fact.key.started_at_ms).map_err(invalid_data)?,
            last_seen_at_ms: i64::try_from(fact.last_seen_at_ms).map_err(invalid_data)?,
            ended_at_ms: fact
                .ended_at_ms
                .map(i64::try_from)
                .transpose()
                .map_err(invalid_data)?,
            lifecycle: u8::try_from(fact.lifecycle as i32).map_err(invalid_data)?,
            scope: u8::try_from(fact.scope as i32).map_err(invalid_data)?,
            policy_boot_id: fact.policy_flow.map(|p| p.boot_id.0),
            policy_flow_id: fact.policy_flow.map(|p| p.flow_id.0),
            device_id: fact.device_id.0,
            application_id: fact.application_id.0,
            category_id: fact.category_id.0,
            organization_id: fact.organization_id.0,
            protocol_id: fact.protocol_id.0,
            domain_id: fact.domain_id.0,
            upload_bytes: fact.upload_bytes,
            download_bytes: fact.download_bytes,
            packets: fact.packets,
            revision: fact.revision,
            path_type: record.path_type,
            nat: record.nat,
            source_segment: record.source_segment.to_owned(),
            destination_segment: record.destination_segment.to_owned(),
            traffic_role: attr.traffic_role.clone(),
            reason: attr.reason.clone(),
            evidence_json: attr.evidence_json.clone(),
            app_conf: attr.application_confidence,
            org_conf: attr.organization_confidence,
            proto_conf: attr.protocol_confidence,
            conf: attr.confidence,
            traffic_event_count,
            dropped_contributions,
        })
    }

    pub(crate) fn validate(&self) -> io::Result<()> {
        let _ = bytes_to_ip(self.ip_version, &self.client_ip)?;
        let _ = bytes_to_ip(self.ip_version, &self.remote_ip)?;
        if self.session_id.is_empty() || self.session_id.len() > usize::from(u16::MAX) {
            return Err(invalid_data("invalid session_id length"));
        }
        Ok(())
    }

    #[must_use]
    pub(crate) fn hour_bucket_ms(&self) -> i64 {
        hour_floor(self.last_seen_at_ms)
    }
}

impl ColdState for SessionArchiveState {
    fn kind() -> ArchiveKind {
        ArchiveKind::Sessions
    }

    fn retained_from_ms(&self) -> i64 {
        self.sessions_retained_from_ms
    }

    fn validate(&self) -> io::Result<()> {
        if self.sessions_retained_from_ms < 0 {
            return Err(invalid_data(
                "sessions_retained_from_ms must be non-negative",
            ));
        }
        Ok(())
    }

    fn validate_sidecar(path: &Path, entry: &ColdPartEntry) -> io::Result<()> {
        validate_sidx_file(path, entry)
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct SessionScanStats {
    pub parts_total: usize,
    pub parts_examined: usize,
    pub parts_skipped: usize,
    pub row_groups_total: usize,
    pub row_groups_decoded: usize,
    pub row_groups_skipped: usize,
    pub rows_decoded: usize,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct SessionScanQuery {
    pub from_ms: i64,
    pub to_ms: i64,
    pub gateway_id: Option<u64>,
    #[cfg_attr(not(test), allow(dead_code))]
    pub ascending: bool,
    #[cfg_attr(not(test), allow(dead_code))]
    pub offset: usize,
    #[cfg_attr(not(test), allow(dead_code))]
    pub limit: usize,
}

#[cfg(test)]
#[derive(Clone, Debug)]
pub(crate) struct SessionScanResult {
    pub rows: Vec<ColdSessionRow>,
    pub total_matched: usize,
    pub stats: SessionScanStats,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ColdSessionPageStats {
    pub parts_total: usize,
    pub parts_examined: usize,
    pub parts_skipped: usize,
    pub row_groups_total: usize,
    pub row_groups_pruned: usize,
    pub row_groups_decoded: usize,
    pub rows_decoded: usize,
    pub sidx_lookups: usize,
    pub sidx_hits: usize,
    pub columns_projected_max: usize,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ColdUniqueCountStats {
    pub parts_total: usize,
    pub parts_pruned: usize,
    pub parts_fast_counted: usize,
    pub parts_sidx_deduped: usize,
    pub parts_scanned: usize,
    pub row_groups_total: usize,
    pub row_groups_pruned: usize,
    pub row_groups_fast_counted: usize,
    pub row_groups_decoded: usize,
    pub rows_decoded: usize,
    pub columns_projected_max: usize,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct HotSessionCandidate<'a> {
    pub gateway_id: u64,
    pub started_at_ms: i64,
    pub session_id: &'a str,
}

#[derive(Clone, Debug)]
pub(crate) struct ColdRowGroupPlan {
    pub part_path: PathBuf,
    pub entry: ColdPartEntry,
    pub row_group: usize,
    pub start_offset: usize,
    pub min_last_seen_ms: i64,
    pub max_last_seen_ms: i64,
    pub batch_size: usize,
    metadata: ArrowReaderMetadata,
}

pub(crate) struct FilteredColdMatch {
    pub row_offset: usize,
    pub last_seen_at_ms: i64,
    pub session_id: String,
    pub application_id: u64,
    pub protocol_id: u64,
    pub category_id: u64,
}

pub(crate) struct FilteredColdRowGroupIter {
    part_path: PathBuf,
    metadata: ArrowReaderMetadata,
    row_group: usize,
    rg_rows: usize,
    rg_compressed_bytes: u64,
    reader: ParquetRecordBatchReader,
    next_rg_offset: usize,
    has_app_col: bool,
    has_proto_col: bool,
    has_cat_col: bool,
    projected_col_count: usize,
}

impl FilteredColdRowGroupIter {
    #[must_use]
    pub(crate) fn projected_col_count(&self) -> usize {
        self.projected_col_count
    }
    pub(crate) fn next_batch(
        &mut self,
        budget: &SessionScanBudget,
    ) -> Result<Option<Vec<FilteredColdMatch>>, QueryError> {
        loop {
            budget.check_deadline()?;
            match self.reader.next() {
                Some(Ok(batch)) => {
                    let bytes = batch
                        .columns()
                        .iter()
                        .map(|column| column.get_buffer_memory_size() as u64)
                        .fold(0, u64::saturating_add);
                    budget.charge_bytes(bytes)?;
                    budget.charge_rows(batch.num_rows())?;
                    if batch.num_rows() == 0 {
                        continue;
                    }
                    let id_col = batch
                        .column_by_name("session_id")
                        .and_then(|c| c.as_any().downcast_ref::<StringArray>())
                        .filter(|c| c.null_count() == 0)
                        .ok_or_else(|| {
                            invalid_data("invalid session_id column in session Parquet")
                        })?;
                    let ls_col = batch
                        .column_by_name("last_seen_at_ms")
                        .and_then(|c| c.as_any().downcast_ref::<Int64Array>())
                        .filter(|c| c.null_count() == 0)
                        .ok_or_else(|| {
                            invalid_data("invalid last_seen_at_ms column in session Parquet")
                        })?;
                    let opt_u64_col = |present: bool,
                                       name: &str|
                     -> io::Result<Option<&UInt64Array>> {
                        if !present {
                            return Ok(None);
                        }
                        batch
                            .column_by_name(name)
                            .and_then(|c| c.as_any().downcast_ref::<UInt64Array>())
                            .filter(|c| c.null_count() == 0)
                            .map(Some)
                            .ok_or_else(|| {
                                invalid_data(format!("invalid {name} column in session Parquet"))
                            })
                    };
                    let app_col = opt_u64_col(self.has_app_col, "application_id")?;
                    let proto_col = opt_u64_col(self.has_proto_col, "protocol_id")?;
                    let cat_col = opt_u64_col(self.has_cat_col, "category_id")?;
                    let start = self.next_rg_offset;
                    self.next_rg_offset = start.saturating_add(batch.num_rows());
                    let mut rows = Vec::with_capacity(batch.num_rows());
                    for row in 0..batch.num_rows() {
                        rows.push(FilteredColdMatch {
                            row_offset: start + row,
                            last_seen_at_ms: ls_col.value(row),
                            session_id: id_col.value(row).to_owned(),
                            application_id: app_col.map_or(0, |c| c.value(row)),
                            protocol_id: proto_col.map_or(0, |c| c.value(row)),
                            category_id: cat_col.map_or(0, |c| c.value(row)),
                        });
                    }
                    return Ok(Some(rows));
                }
                Some(Err(err)) => return Err(io::Error::other(err).into()),
                None => return Ok(None),
            }
        }
    }

    pub(crate) fn materialize_offsets(
        &self,
        offsets: &[usize],
        budget: &SessionScanBudget,
    ) -> Result<Vec<ColdSessionRow>, QueryError> {
        if offsets.is_empty() {
            return Ok(Vec::new());
        }
        budget.charge_bytes(self.rg_compressed_bytes)?;
        let selection = build_row_selection(offsets, self.rg_rows);
        let reader = ParquetRecordBatchReaderBuilder::new_with_metadata(
            File::open(&self.part_path)?,
            self.metadata.clone(),
        )
        .with_row_groups(vec![self.row_group])
        .with_row_selection(selection)
        .build()
        .map_err(io::Error::other)?;
        let mut rows = Vec::with_capacity(offsets.len());
        for batch in reader {
            budget.check_deadline()?;
            let batch = batch.map_err(io::Error::other)?;
            let bytes = batch
                .columns()
                .iter()
                .map(|column| column.get_buffer_memory_size() as u64)
                .fold(0, u64::saturating_add);
            budget.charge_bytes(bytes)?;
            for row_idx in 0..batch.num_rows() {
                rows.push(decode_session_row(&batch, row_idx)?);
            }
        }
        Ok(rows)
    }
}

fn build_row_selection(offsets: &[usize], rg_rows: usize) -> RowSelection {
    let mut selectors = Vec::new();
    let mut prev = 0usize;
    for &offset in offsets {
        if offset == prev
            && let Some(RowSelector {
                row_count,
                skip: false,
            }) = selectors.last_mut()
        {
            *row_count += 1;
        } else {
            if offset > prev {
                selectors.push(RowSelector::skip(offset - prev));
            }
            selectors.push(RowSelector::select(1));
        }
        prev = offset + 1;
    }
    if prev < rg_rows {
        selectors.push(RowSelector::skip(rg_rows - prev));
    }
    RowSelection::from(selectors)
}

pub(crate) struct ColdRowGroupRowIter {
    reader: ParquetRecordBatchReader,
    current_batch: Option<RecordBatch>,
    next_row_idx: usize,
}

impl ColdRowGroupRowIter {
    pub(crate) fn next_row(
        &mut self,
        archive: &SessionArchive,
        entry: &ColdPartEntry,
        budget: &SessionScanBudget,
    ) -> Result<Option<ColdSessionRow>, QueryError> {
        loop {
            if let Some(batch) = &self.current_batch {
                if self.next_row_idx < batch.num_rows() {
                    let row_idx = self.next_row_idx;
                    self.next_row_idx += 1;
                    return decode_session_row(batch, row_idx)
                        .map(Some)
                        .map_err(|err| archive.recheck_part_error(entry, err.into()));
                }
                self.current_batch = None;
                self.next_row_idx = 0;
            }

            budget.check_deadline()?;
            match self.reader.next() {
                Some(Ok(batch)) => {
                    let bytes = batch
                        .columns()
                        .iter()
                        .map(|column| column.get_buffer_memory_size() as u64)
                        .fold(0, u64::saturating_add);
                    budget.charge_bytes(bytes)?;
                    budget.charge_rows(batch.num_rows())?;
                    if batch.num_rows() > 0 {
                        self.current_batch = Some(batch);
                        self.next_row_idx = 0;
                    }
                }
                Some(Err(err)) => {
                    return Err(archive.recheck_part_error(entry, io::Error::other(err).into()));
                }
                None => return Ok(None),
            }
        }
    }
}

#[derive(Default)]
struct SupersededPartitionCache {
    generation: u64,
    by_part_seq: HashMap<u64, Vec<(usize, usize)>>,
}

const SESSION_METADATA_CACHE_CAPACITY: usize = 128;

/// Picks the parts of one hour bucket to merge within `MAX_COMPACTION_WORKING_SET_ROWS`.
///
/// Mirrors the contribution archive: merge the whole bucket when it fits, otherwise the
/// smallest parts that fit, so a busy bucket larger than the bound still converges.
fn select_compaction_batch(parts: &[ColdPartEntry]) -> Option<Vec<ColdPartEntry>> {
    let has_delta = parts.iter().any(|p| p.is_cow_delta);
    let total_rows: u64 = parts.iter().map(|p| p.row_count).sum();
    if (parts.len() > 1 || has_delta) && total_rows <= MAX_COMPACTION_WORKING_SET_ROWS {
        return Some(parts.to_vec());
    }

    let mut ordered: Vec<&ColdPartEntry> = parts.iter().collect();
    ordered.sort_by_key(|p| (p.row_count, p.seq));
    let mut selected = Vec::new();
    let mut selected_rows = 0u64;
    for part in ordered {
        if selected_rows.saturating_add(part.row_count) <= MAX_COMPACTION_WORKING_SET_ROWS {
            selected_rows = selected_rows.saturating_add(part.row_count);
            selected.push(part.clone());
        }
    }
    if selected.len() > 1 || selected.first().is_some_and(|p| p.is_cow_delta) {
        Some(selected)
    } else {
        None
    }
}

pub(crate) struct SessionArchive {
    store: ColdManifestStore<SessionArchiveState>,
    cow_threshold: std::sync::atomic::AtomicUsize,
    superseded_cache: Mutex<SupersededPartitionCache>,
    /// Counts `.sidx` file opens in COW and compaction paths so tests can verify
    /// batching and `started_at_ms` range pruning.
    #[cfg(test)]
    sidx_opens: std::sync::atomic::AtomicU64,
    /// Bounded cache of immutable cold part Parquet footers (`filename -> (footer_len, metadata)`).
    metadata_cache: Mutex<HashMap<String, (u64, ArrowReaderMetadata)>>,
}

impl SessionArchive {
    pub(crate) fn generation_hint(&self) -> crate::cold::manifest::GenerationHint {
        self.store.generation_hint()
    }

    pub(crate) fn refresh_generation_hint(&self, generation: u64) {
        self.store.refresh_generation_hint(generation);
    }

    pub(crate) fn open(
        root: &Path,
    ) -> io::Result<(Self, Option<ColdManifest<SessionArchiveState>>)> {
        let (store, manifest) = ColdManifestStore::open(root)?;
        Ok((
            Self {
                store,
                cow_threshold: std::sync::atomic::AtomicUsize::new(DEFAULT_SESSION_COW_THRESHOLD),
                superseded_cache: Mutex::new(SupersededPartitionCache::default()),
                #[cfg(test)]
                sidx_opens: std::sync::atomic::AtomicU64::new(0),
                metadata_cache: Mutex::new(HashMap::new()),
            },
            manifest,
        ))
    }

    #[cfg(test)]
    pub(crate) fn test_sidx_opens(&self) -> u64 {
        self.sidx_opens.load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn with_cow_threshold(self, threshold: usize) -> Self {
        self.cow_threshold
            .store(threshold, std::sync::atomic::Ordering::Relaxed);
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn set_cow_threshold(&self, threshold: usize) {
        self.cow_threshold
            .store(threshold, std::sync::atomic::Ordering::Relaxed);
    }

    #[must_use]
    pub(crate) fn store(&self) -> &ColdManifestStore<SessionArchiveState> {
        &self.store
    }

    #[must_use]
    pub(crate) fn directory(&self) -> &Path {
        self.store.directory()
    }

    pub(crate) fn pin_for_query(
        &self,
    ) -> io::Result<Option<ColdQuerySnapshot<SessionArchiveState>>> {
        self.store.pin_for_query()
    }

    /// Appends or COW-replaces sessions in the cold archive and publishes a new manifest
    /// generation via `expected_generation` CAS.
    #[cfg(test)]
    pub(crate) fn cow_replace(
        &self,
        expected_generation: Option<u64>,
        updates: &[ColdSessionRow],
        remove_ids: &BTreeSet<String>,
        new_state: SessionArchiveState,
    ) -> io::Result<ColdManifest<SessionArchiveState>> {
        self.cow_replace_reserved(
            expected_generation,
            updates,
            remove_ids,
            new_state,
            |_| Ok(()),
            || Ok(()),
        )
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn cow_replace_reserved(
        &self,
        expected_generation: Option<u64>,
        updates: &[ColdSessionRow],
        remove_ids: &BTreeSet<String>,
        new_state: SessionArchiveState,
        mut reserve: impl FnMut(u64) -> io::Result<()> + Send,
        before_publish: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<ColdManifest<SessionArchiveState>> {
        let current = self.store.pin_for_query()?;
        let current_manifest = current.as_ref().map(|snap| &snap.manifest);
        let current_gen = current_manifest.map(|m| m.generation);
        let expected_cur = expected_generation.filter(|&g| g > 0);
        if current_gen != expected_cur {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "session manifest CAS mismatch: expected {expected_cur:?}, found {current_gen:?}"
                ),
            ));
        }

        if let Some(prev) = current_manifest
            && new_state.sessions_retained_from_ms < prev.state.sessions_retained_from_ms
        {
            return Err(invalid_data(
                "sessions_retained_from_ms must be monotonically non-decreasing",
            ));
        }

        let mut next_seq = current_manifest.map_or(1, |m| m.next_seq);
        let mut superseded = current_manifest
            .map(|m| m.superseded_sessions.clone())
            .unwrap_or_default();
        let existing_entries = current_manifest.map_or(&[][..], |m| m.entries.as_slice());

        let mut updates_by_partition: BTreeMap<(u64, i64), BTreeMap<String, ColdSessionRow>> =
            BTreeMap::new();
        let mut touched_ids: BTreeSet<String> = remove_ids.clone();
        // Track exact (gateway_id, started_at_ms) per touched session ID when unambiguous
        // so unrelated historical parts can be skipped before opening their `.sidx` files.
        let mut touched_meta: BTreeMap<String, (Option<u64>, Option<i64>)> = BTreeMap::new();
        for id in remove_ids {
            touched_meta.insert(id.clone(), (None, parse_started_at_from_session_id(id)));
        }
        for row in updates {
            row.validate()?;
            if row.last_seen_at_ms < new_state.sessions_retained_from_ms {
                continue;
            }
            touched_ids.insert(row.session_id.clone());
            touched_meta
                .entry(row.session_id.clone())
                .and_modify(|(gw, start)| {
                    if *gw != Some(row.gateway_id) {
                        *gw = None;
                    }
                    if *start != Some(row.started_at_ms) {
                        *start = None;
                    }
                })
                .or_insert((Some(row.gateway_id), Some(row.started_at_ms)));
            updates_by_partition
                .entry((row.gateway_id, row.hour_bucket_ms()))
                .or_default()
                .entry(row.session_id.clone())
                .and_modify(|existing| {
                    if row.revision >= existing.revision {
                        *existing = row.clone();
                    }
                })
                .or_insert_with(|| row.clone());
        }

        let mut touched_by_start: BTreeMap<i64, Vec<(Option<u64>, u64, &str)>> = BTreeMap::new();
        let mut touched_without_start: Vec<(Option<u64>, u64, &str)> = Vec::new();
        for (id, &(gw, start)) in &touched_meta {
            let item = (gw, xxh3_64(id.as_bytes()), id.as_str());
            if let Some(started_at) = start {
                touched_by_start.entry(started_at).or_default().push(item);
            } else {
                touched_without_start.push(item);
            }
        }

        let mut kept_entries = Vec::new();
        let mut staged_parts = Vec::new();
        let lock = lock_exclusive(self.directory(), ArchiveKind::Sessions)?;
        let mut stage = |seq, is_cow_delta, rows: &[ColdSessionRow]| {
            let (entry, temporary) = stage_session_part(
                self.directory(),
                seq,
                is_cow_delta,
                rows,
                |id| xxh3_64(id.as_bytes()),
                &mut reserve,
            )?;
            staged_parts.push((temporary, entry.clone()));
            Ok::<_, io::Error>(entry)
        };

        let mut parts_by_partition: BTreeMap<(u64, i64), Vec<&ColdPartEntry>> = BTreeMap::new();
        for entry in existing_entries {
            let (_, max_ls) = entry.time_bounds();
            if max_ls < new_state.sessions_retained_from_ms {
                continue;
            }
            parts_by_partition
                .entry((entry.gateway_id, entry.hour_bucket_ms))
                .or_default()
                .push(entry);
        }

        for ((gw, hour), parts) in parts_by_partition {
            let part_updates = updates_by_partition.remove(&(gw, hour));
            let mut hit_parts = Vec::new();
            let mut untouched_parts = Vec::new();
            let mut total_hit_rows = 0usize;

            for entry in &parts {
                let mut part_hits = Vec::new();
                if !touched_ids.is_empty() {
                    let mut candidates: Vec<(u64, &str)> = Vec::new();
                    match entry.stats {
                        ColdPartStats::Sessions {
                            min_started_at_ms,
                            max_started_at_ms,
                            ..
                        } => {
                            for (_, items) in
                                touched_by_start.range(min_started_at_ms..=max_started_at_ms)
                            {
                                for &(opt_gw, hash, id) in items {
                                    if opt_gw.is_none_or(|g| g == entry.gateway_id) {
                                        candidates.push((hash, id));
                                    }
                                }
                            }
                            for &(opt_gw, hash, id) in &touched_without_start {
                                if opt_gw.is_none_or(|g| g == entry.gateway_id) {
                                    candidates.push((hash, id));
                                }
                            }
                        }
                        _ => {
                            for items in touched_by_start.values() {
                                for &(opt_gw, hash, id) in items {
                                    if opt_gw.is_none_or(|g| g == entry.gateway_id) {
                                        candidates.push((hash, id));
                                    }
                                }
                            }
                            for &(opt_gw, hash, id) in &touched_without_start {
                                if opt_gw.is_none_or(|g| g == entry.gateway_id) {
                                    candidates.push((hash, id));
                                }
                            }
                        }
                    }
                    if !candidates.is_empty() {
                        self.store.verify_index_cached(entry)?;
                        #[cfg(test)]
                        self.sidx_opens
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let sidx_path = self.directory().join(&entry.index_filename);
                        for hit in lookup_matching_ids_in_sidx(&sidx_path, &candidates)? {
                            part_hits.push(hit.to_owned());
                        }
                    }
                }
                if part_hits.is_empty() {
                    untouched_parts.push((*entry).clone());
                } else {
                    total_hit_rows = total_hit_rows
                        .saturating_add(usize::try_from(entry.row_count).unwrap_or(usize::MAX));
                    hit_parts.push(((*entry).clone(), part_hits));
                }
            }

            kept_entries.extend(untouched_parts);

            if hit_parts.is_empty() {
                if let Some(upds) = part_updates {
                    let mut rows: Vec<ColdSessionRow> = upds.into_values().collect();
                    sort_session_rows(&mut rows);
                    let seq = next_seq;
                    next_seq += 1;
                    let sealed = stage(seq, false, &rows)?;
                    kept_entries.push(sealed);
                }
                continue;
            }

            if total_hit_rows
                <= self
                    .cow_threshold
                    .load(std::sync::atomic::Ordering::Relaxed)
            {
                hit_parts.sort_by_key(|(p, _)| p.seq);
                let mut merged: BTreeMap<String, (u64, ColdSessionRow)> = BTreeMap::new();
                for (part, _) in &hit_parts {
                    self.store.verify_data_cached(part)?;
                    for row in self.read_part_all(part)? {
                        if row.last_seen_at_ms < new_state.sessions_retained_from_ms {
                            continue;
                        }
                        if superseded
                            .get(&row.session_id)
                            .is_some_and(|&min_seq| part.seq < min_seq)
                        {
                            continue;
                        }
                        if touched_ids.contains(&row.session_id) {
                            continue;
                        }
                        merged
                            .entry(row.session_id.clone())
                            .and_modify(|(prev_seq, prev_row)| {
                                if part.seq > *prev_seq || row.revision > prev_row.revision {
                                    *prev_seq = part.seq;
                                    *prev_row = row.clone();
                                }
                            })
                            .or_insert((part.seq, row));
                    }
                }
                if let Some(upds) = part_updates {
                    for (id, row) in upds {
                        merged.insert(id, (next_seq, row));
                    }
                }
                if !merged.is_empty() {
                    let mut rows: Vec<ColdSessionRow> =
                        merged.into_values().map(|(_, r)| r).collect();
                    sort_session_rows(&mut rows);
                    let seq = next_seq;
                    next_seq += 1;
                    for row in &rows {
                        if superseded.get(&row.session_id).is_some_and(|&v| v > seq) {
                            superseded.insert(row.session_id.clone(), seq);
                        }
                    }
                    let sealed = stage(seq, false, &rows)?;
                    kept_entries.push(sealed);
                }
            } else {
                let mut hit_id_max_seq: BTreeMap<String, u64> = BTreeMap::new();
                for (part, hits) in hit_parts {
                    for id in hits {
                        hit_id_max_seq
                            .entry(id)
                            .and_modify(|s| *s = (*s).max(part.seq))
                            .or_insert(part.seq);
                    }
                    kept_entries.push(part);
                }

                if let Some(upds) = part_updates {
                    let delta_seq = next_seq;
                    next_seq += 1;
                    for (id, max_hit_seq) in &hit_id_max_seq {
                        let valid_from = if upds.contains_key(id) {
                            delta_seq
                        } else {
                            max_hit_seq + 1
                        };
                        superseded
                            .entry(id.clone())
                            .and_modify(|v| *v = (*v).max(valid_from))
                            .or_insert(valid_from);
                    }
                    let mut delta_rows: Vec<ColdSessionRow> = upds.into_values().collect();
                    sort_session_rows(&mut delta_rows);
                    let sealed = stage(delta_seq, true, &delta_rows)?;
                    kept_entries.push(sealed);
                } else {
                    for (id, max_hit_seq) in hit_id_max_seq {
                        let valid_from = max_hit_seq + 1;
                        superseded
                            .entry(id)
                            .and_modify(|v| *v = (*v).max(valid_from))
                            .or_insert(valid_from);
                    }
                }
            }
        }

        for ((_gw, _hour), upds) in updates_by_partition {
            let mut rows: Vec<ColdSessionRow> = upds.into_values().collect();
            if rows.is_empty() {
                continue;
            }
            sort_session_rows(&mut rows);
            let seq = next_seq;
            next_seq += 1;
            for row in &rows {
                if superseded.get(&row.session_id).is_some_and(|&v| v > seq) {
                    superseded.insert(row.session_id.clone(), seq);
                }
            }
            let sealed = stage(seq, false, &rows)?;
            kept_entries.push(sealed);
        }

        kept_entries.sort_by_key(|e| (e.gateway_id, e.hour_bucket_ms, e.seq));

        let next_gen = current_gen.unwrap_or(0) + 1;
        let manifest = ColdManifest::new(next_gen, next_seq, kept_entries, new_state, superseded);
        reserve(super::manifest::serialized_size(&manifest)?)?;
        before_publish()?;
        for (temporary, entry) in &staged_parts {
            temporary.finalize(self.directory(), entry)?;
            self.store.record_sealed(entry)?;
        }
        crate::sync_all(&File::open(self.directory())?)?;
        #[cfg(test)]
        if std::env::var("NQM_TEST_CRASH_AT").as_deref() == Ok("archive_before_manifest") {
            std::process::abort();
        }
        drop(lock);
        drop(current);
        self.store
            .commit_cas(expected_generation, &manifest, false)?;
        self.store.reclaim(1, &[])?;
        Ok(manifest)
    }

    /// Immediately enforces a monotonic `sessions_retained_from_ms` watermark, drops
    /// expired hourly partitions from the manifest, commits CAS, and runs two-phase reclaim.
    #[cfg(test)]
    pub(crate) fn apply_retention(
        &self,
        expected_generation: Option<u64>,
        new_retained_from_ms: i64,
        through: Option<u64>,
    ) -> io::Result<ColdManifest<SessionArchiveState>> {
        let mut state = self
            .store
            .pin_for_query()?
            .map_or_else(SessionArchiveState::default, |snapshot| {
                snapshot.manifest.state
            });
        state.sessions_retained_from_ms = state.sessions_retained_from_ms.max(new_retained_from_ms);
        state.through = through.or(state.through);
        self.cow_replace(expected_generation, &[], &BTreeSet::new(), state)
    }

    /// Merges multi-part / COW-delta partitions within the compaction working-set bound.
    #[allow(clippy::too_many_lines)]
    pub(crate) fn compact(&self) -> io::Result<bool> {
        let Some(snapshot) = self.store.pin_for_query()? else {
            return Ok(false);
        };
        let manifest = snapshot.manifest.clone();
        let mut by_part: BTreeMap<(u64, i64), Vec<ColdPartEntry>> = BTreeMap::new();
        for entry in &manifest.entries {
            by_part
                .entry((entry.gateway_id, entry.hour_bucket_ms))
                .or_default()
                .push(entry.clone());
        }

        let target = by_part
            .into_iter()
            .filter_map(|(key, parts)| {
                let selected = select_compaction_batch(&parts)?;
                Some((key, parts.len(), selected))
            })
            .max_by(|(key_a, total_a, sel_a), (key_b, total_b, sel_b)| {
                sel_a
                    .len()
                    .cmp(&sel_b.len())
                    .then_with(|| total_a.cmp(total_b))
                    .then_with(|| key_b.cmp(key_a))
            });

        let Some(((gw, hour), _, mut parts)) = target else {
            return Ok(false);
        };
        parts.sort_by_key(|p| p.seq);
        let selected_seqs: BTreeSet<u64> = parts.iter().map(|p| p.seq).collect();

        let mut merged: BTreeMap<String, (u64, ColdSessionRow)> = BTreeMap::new();
        for part in &parts {
            self.store.verify_entry_cached(part)?;
            for row in self.read_part_all(part)? {
                if row.last_seen_at_ms < manifest.state.sessions_retained_from_ms {
                    continue;
                }
                if manifest
                    .superseded_sessions
                    .get(&row.session_id)
                    .is_some_and(|&min_seq| part.seq < min_seq)
                {
                    continue;
                }
                merged
                    .entry(row.session_id.clone())
                    .and_modify(|(prev_seq, prev_row)| {
                        if part.seq > *prev_seq || row.revision > prev_row.revision {
                            *prev_seq = part.seq;
                            *prev_row = row.clone();
                        }
                    })
                    .or_insert((part.seq, row));
            }
        }

        let mut next_entries: Vec<ColdPartEntry> = manifest
            .entries
            .iter()
            .filter(|e| {
                !(e.gateway_id == gw && e.hour_bucket_ms == hour && selected_seqs.contains(&e.seq))
            })
            .cloned()
            .collect();

        let mut next_seq = manifest.next_seq;
        if !merged.is_empty() {
            let mut rows: Vec<ColdSessionRow> = merged.into_values().map(|(_, r)| r).collect();
            sort_session_rows(&mut rows);
            let seq = next_seq;
            next_seq += 1;
            let sealed = self.seal_part(seq, false, &rows)?;
            next_entries.push(sealed);
        }
        next_entries.sort_by_key(|e| (e.gateway_id, e.hour_bucket_ms, e.seq));

        let mut next_superseded = manifest.superseded_sessions.clone();
        if !next_superseded.is_empty() {
            let mut sup_by_start: BTreeMap<i64, Vec<(u64, u64, &str)>> = BTreeMap::new();
            let mut sup_without_start: Vec<(u64, u64, &str)> = Vec::new();
            for (id, &min_seq) in &next_superseded {
                let item = (min_seq, xxh3_64(id.as_bytes()), id.as_str());
                if let Some(start) = parse_started_at_from_session_id(id) {
                    sup_by_start.entry(start).or_default().push(item);
                } else {
                    sup_without_start.push(item);
                }
            }
            let mut still_masked: BTreeSet<String> = BTreeSet::new();
            for entry in &next_entries {
                let mut candidates: Vec<(u64, &str)> = Vec::new();
                match entry.stats {
                    ColdPartStats::Sessions {
                        min_started_at_ms,
                        max_started_at_ms,
                        ..
                    } => {
                        for (_, items) in sup_by_start.range(min_started_at_ms..=max_started_at_ms)
                        {
                            for &(min_seq, hash, id) in items {
                                if entry.seq < min_seq && !still_masked.contains(id) {
                                    candidates.push((hash, id));
                                }
                            }
                        }
                        for &(min_seq, hash, id) in &sup_without_start {
                            if entry.seq < min_seq && !still_masked.contains(id) {
                                candidates.push((hash, id));
                            }
                        }
                    }
                    _ => {
                        for items in sup_by_start.values() {
                            for &(min_seq, hash, id) in items {
                                if entry.seq < min_seq && !still_masked.contains(id) {
                                    candidates.push((hash, id));
                                }
                            }
                        }
                        for &(min_seq, hash, id) in &sup_without_start {
                            if entry.seq < min_seq && !still_masked.contains(id) {
                                candidates.push((hash, id));
                            }
                        }
                    }
                }
                if !candidates.is_empty() {
                    self.store.verify_index_cached(entry)?;
                    #[cfg(test)]
                    self.sidx_opens
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let sidx_path = self.directory().join(&entry.index_filename);
                    for hit in lookup_matching_ids_in_sidx(&sidx_path, &candidates)? {
                        still_masked.insert(hit.to_owned());
                    }
                }
            }
            next_superseded.retain(|id, _| still_masked.contains(id));
        }

        let next_manifest = ColdManifest::new(
            manifest.generation + 1,
            next_seq,
            next_entries,
            manifest.state,
            next_superseded,
        );
        drop(snapshot);
        self.store
            .commit_cas(Some(manifest.generation), &next_manifest, true)?;
        self.store.reclaim(1, &[])?;
        Ok(true)
    }

    #[cfg(test)]
    pub(crate) fn total_rows(&self) -> io::Result<u64> {
        Ok(self
            .store
            .pin_for_query()?
            .map_or(0, |snapshot| snapshot.manifest.total_rows))
    }

    fn resolve_local_superseded(
        &self,
        manifest: &ColdManifest<SessionArchiveState>,
        entry: &ColdPartEntry,
        candidate_ids: &[&str],
        budget: Option<&SessionScanBudget>,
    ) -> Result<Vec<(usize, usize)>, QueryError> {
        if candidate_ids.is_empty() {
            return Ok(Vec::new());
        }
        {
            let cache = self
                .superseded_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if cache.generation == manifest.generation
                && let Some(cached) = cache.by_part_seq.get(&entry.seq)
            {
                return Ok(cached.clone());
            }
        }
        let positions = self.local_session_positions(entry, candidate_ids, budget)?;
        {
            let mut cache = self
                .superseded_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if cache.generation != manifest.generation {
                cache.generation = manifest.generation;
                cache.by_part_seq.clear();
            }
            cache.by_part_seq.insert(entry.seq, positions.clone());
        }
        Ok(positions)
    }

    fn read_cached_metadata(
        &self,
        filename: &str,
        path: &Path,
        budget: &SessionScanBudget,
    ) -> Result<ArrowReaderMetadata, QueryError> {
        {
            let cache = self
                .metadata_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some((footer_bytes, metadata)) = cache.get(filename) {
                budget.charge_bytes(*footer_bytes)?;
                return Ok(metadata.clone());
            }
        }
        let (footer_bytes, metadata) = read_page_metadata_with_size(path, budget)?;
        let mut cache = self
            .metadata_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if cache.len() >= SESSION_METADATA_CACHE_CAPACITY {
            cache.clear();
        }
        cache.insert(filename.to_owned(), (footer_bytes, metadata.clone()));
        Ok(metadata)
    }

    fn read_cached_metadata_io(
        &self,
        filename: &str,
        path: &Path,
    ) -> io::Result<ArrowReaderMetadata> {
        {
            let cache = self
                .metadata_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some((_, metadata)) = cache.get(filename) {
                return Ok(metadata.clone());
            }
        }
        let mut file = File::open(path)?;
        let footer_bytes = file
            .metadata()?
            .len()
            .min(parquet::file::FOOTER_SIZE as u64);
        let metadata =
            ArrowReaderMetadata::load(&mut file, Default::default()).map_err(io::Error::other)?;
        let mut cache = self
            .metadata_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if cache.len() >= SESSION_METADATA_CACHE_CAPACITY {
            cache.clear();
        }
        cache.insert(filename.to_owned(), (footer_bytes, metadata.clone()));
        Ok(metadata)
    }

    fn recheck_part_error(&self, entry: &ColdPartEntry, error: QueryError) -> QueryError {
        if matches!(error, QueryError::Io(_)) {
            self.metadata_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&entry.filename);
            let _ = self.store.invalidate_and_verify(entry);
        }
        error
    }

    fn verify_count_part(
        &self,
        entry: &ColdPartEntry,
        budget: Option<&SessionScanBudget>,
    ) -> Result<(), QueryError> {
        self.store.verify_entry_cached_charged(entry, |bytes| {
            budget.map_or(Ok(()), |budget| budget.charge_bytes(bytes))
        })
    }

    fn local_session_positions(
        &self,
        entry: &ColdPartEntry,
        candidate_ids: &[&str],
        budget: Option<&SessionScanBudget>,
    ) -> Result<Vec<(usize, usize)>, QueryError> {
        self.verify_count_part(entry, budget)?;
        let sidx_path = self.directory().join(&entry.index_filename);
        lookup_sidx_positions(&sidx_path, candidate_ids.iter().copied(), budget)
            .map_err(|err| self.recheck_part_error(entry, err))
    }

    /// Count physical rows within retention, preserving manifest counts for
    /// whole partitions and projecting timestamps only at the boundary.
    pub(crate) fn count_retained_rows(
        &self,
        snapshot: &ColdQuerySnapshot<SessionArchiveState>,
        budget: &SessionScanBudget,
    ) -> Result<u64, QueryError> {
        if snapshot.manifest.state.sessions_retained_from_ms == 0 {
            return Ok(snapshot.manifest.total_rows);
        }
        self.count_rows(snapshot, i64::MIN, None, &[], Some(budget))
            .map(|(count, _)| count)
    }

    /// Counts distinct cold sessions overlapping `[from_ms, to_ms)` (and `>= sessions_retained_from_ms`)
    /// using manifest `[min_started_at_ms, max_last_seen_ms]` pruning, O(1) fast-counting for
    /// interior partitions, partition-local `.sidx` deduplication against hot and COW versions, and
    /// minimal 2-column Parquet projection only on boundary row groups.
    pub(crate) fn count_unique_sessions(
        &self,
        from_ms: i64,
        to_ms: i64,
        hot_candidates: &[HotSessionCandidate<'_>],
        budget: Option<&SessionScanBudget>,
    ) -> Result<(u64, ColdUniqueCountStats), QueryError> {
        if from_ms >= to_ms {
            return Ok((0, ColdUniqueCountStats::default()));
        }
        let Some(snapshot) = self.store.pin_for_query()? else {
            return Ok((0, ColdUniqueCountStats::default()));
        };
        self.count_rows(&snapshot, from_ms, Some(to_ms), hot_candidates, budget)
    }

    pub(crate) fn count_unique_sessions_in_snapshot(
        &self,
        snapshot: &ColdQuerySnapshot<SessionArchiveState>,
        from_ms: i64,
        to_ms: i64,
        hot_candidates: &[HotSessionCandidate<'_>],
        budget: Option<&SessionScanBudget>,
    ) -> Result<(u64, ColdUniqueCountStats), QueryError> {
        if from_ms >= to_ms {
            return Ok((0, ColdUniqueCountStats::default()));
        }
        self.count_rows(snapshot, from_ms, Some(to_ms), hot_candidates, budget)
    }

    #[allow(clippy::too_many_lines)]
    fn count_rows(
        &self,
        snapshot: &ColdQuerySnapshot<SessionArchiveState>,
        from_ms: i64,
        to_ms: Option<i64>,
        hot_candidates: &[HotSessionCandidate<'_>],
        budget: Option<&SessionScanBudget>,
    ) -> Result<(u64, ColdUniqueCountStats), QueryError> {
        let manifest = &snapshot.manifest;
        let mut stats = ColdUniqueCountStats {
            parts_total: manifest.entries.len(),
            ..ColdUniqueCountStats::default()
        };
        if manifest.entries.is_empty() {
            return Ok((0, stats));
        }

        let effective_from = from_ms.max(manifest.state.sessions_retained_from_ms);
        let mut total = 0u64;
        let mut hot_by_start = BTreeMap::<_, Vec<_>>::new();
        for hot in hot_candidates {
            hot_by_start
                .entry((hot.gateway_id, hot.started_at_ms))
                .or_default()
                .push(hot.session_id);
        }
        let mut superseded_by_start = BTreeMap::<_, Vec<_>>::new();
        let mut superseded_without_start = Vec::new();
        if to_ms.is_some() {
            for (id, &min_seq) in &manifest.superseded_sessions {
                let version = (id.as_str(), min_seq);
                if let Some(start) = parse_started_at_from_session_id(id) {
                    superseded_by_start.entry(start).or_default().push(version);
                } else {
                    superseded_without_start.push(version);
                }
            }
        }

        for entry in &manifest.entries {
            if let Some(budget) = budget {
                budget.check_deadline()?;
            }
            let ColdPartStats::Sessions {
                min_started_at_ms,
                max_started_at_ms,
                min_last_seen_ms,
                max_last_seen_ms,
            } = entry.stats
            else {
                return Err(invalid_data("non-session stats in session manifest").into());
            };

            if to_ms.is_some_and(|to| min_started_at_ms >= to) || max_last_seen_ms < effective_from
            {
                stats.parts_pruned += 1;
                continue;
            }

            let superseded_candidates: Vec<&str> = superseded_by_start
                .range(min_started_at_ms..=max_started_at_ms)
                .flat_map(|(_, ids)| ids)
                .chain(&superseded_without_start)
                .filter_map(|&(id, min_seq)| (entry.seq < min_seq).then_some(id))
                .collect();
            let hot_ids_for_entry: Vec<&str> = hot_by_start
                .range(
                    (entry.gateway_id, min_started_at_ms)..=(entry.gateway_id, max_started_at_ms),
                )
                .flat_map(|(_, ids)| ids.iter().copied())
                .collect();

            let local_superseded =
                self.resolve_local_superseded(manifest, entry, &superseded_candidates, budget)?;
            let local_hot = if hot_ids_for_entry.is_empty() {
                Vec::new()
            } else {
                self.local_session_positions(entry, &hot_ids_for_entry, budget)?
            };

            let mut local_shadowed_by_rg: HashMap<usize, HashSet<usize>> = HashMap::new();
            let mut local_shadowed_count = 0usize;
            for (rg_idx, row_offset) in local_superseded.into_iter().chain(local_hot) {
                if local_shadowed_by_rg
                    .entry(rg_idx)
                    .or_default()
                    .insert(row_offset)
                {
                    local_shadowed_count += 1;
                }
            }

            let fully_in_window =
                to_ms.is_none_or(|to| max_started_at_ms < to) && min_last_seen_ms >= effective_from;

            if fully_in_window {
                if local_shadowed_count == 0 {
                    total = total.saturating_add(entry.row_count);
                    stats.parts_fast_counted += 1;
                } else {
                    total = total.saturating_add(entry.row_count.saturating_sub(
                        u64::try_from(local_shadowed_count).map_err(invalid_data)?,
                    ));
                    stats.parts_sidx_deduped += 1;
                }
                continue;
            }

            self.verify_count_part(entry, budget)?;

            let part_path = self.directory().join(&entry.filename);
            let builder = if let Some(budget) = budget {
                let metadata = read_page_metadata(&part_path, budget)
                    .map_err(|err| self.recheck_part_error(entry, err))?;
                ParquetRecordBatchReaderBuilder::new_with_metadata(
                    File::open(&part_path)?,
                    metadata,
                )
            } else {
                ParquetRecordBatchReaderBuilder::try_new(File::open(&part_path)?)
                    .map_err(|err| self.recheck_part_error(entry, io::Error::other(err).into()))?
            };
            let total_rgs = builder.metadata().num_row_groups();
            stats.row_groups_total += total_rgs;

            let started_col_idx = builder
                .parquet_schema()
                .columns()
                .iter()
                .position(|c| c.name() == "started_at_ms")
                .ok_or_else(|| invalid_data("missing started_at_ms column in session Parquet"))?;
            let last_seen_col_idx = builder
                .parquet_schema()
                .columns()
                .iter()
                .position(|c| c.name() == "last_seen_at_ms")
                .ok_or_else(|| invalid_data("missing last_seen_at_ms column in session Parquet"))?;

            let mut selected_rgs: Vec<(usize, usize)> = Vec::new();
            for (rg_idx, rg) in builder.metadata().row_groups().iter().enumerate() {
                let num_rows = usize::try_from(rg.num_rows()).map_err(invalid_data)?;
                let (rg_min_st, rg_max_st) = match rg.column(started_col_idx).statistics() {
                    Some(Statistics::Int64(st)) => (
                        st.min_opt().copied().unwrap_or(i64::MIN),
                        st.max_opt().copied().unwrap_or(i64::MAX),
                    ),
                    _ => (i64::MIN, i64::MAX),
                };
                let (rg_min_ls, rg_max_ls) = match rg.column(last_seen_col_idx).statistics() {
                    Some(Statistics::Int64(st)) => (
                        st.min_opt().copied().unwrap_or(i64::MIN),
                        st.max_opt().copied().unwrap_or(i64::MAX),
                    ),
                    _ => (i64::MIN, i64::MAX),
                };
                if num_rows == 0
                    || to_ms.is_some_and(|to| rg_min_st >= to)
                    || rg_max_ls < effective_from
                {
                    stats.row_groups_pruned += 1;
                    continue;
                }
                if to_ms.is_none_or(|to| rg_max_st < to) && rg_min_ls >= effective_from {
                    let rg_shadowed = local_shadowed_by_rg.get(&rg_idx).map_or(0, |offsets| {
                        offsets.iter().filter(|&&off| off < num_rows).count()
                    });
                    total = total.saturating_add(
                        u64::try_from(num_rows.saturating_sub(rg_shadowed))
                            .map_err(invalid_data)?,
                    );
                    stats.row_groups_fast_counted += 1;
                    continue;
                }
                if let Some(budget) = budget {
                    budget.charge_rows(num_rows)?;
                    for col in [started_col_idx, last_seen_col_idx] {
                        let bytes = u64::try_from(rg.column(col).compressed_size())
                            .map_err(invalid_data)?;
                        budget.charge_bytes(bytes)?;
                    }
                }
                selected_rgs.push((rg_idx, num_rows));
            }

            if selected_rgs.is_empty() {
                continue;
            }

            let cols: &[&str] = &["started_at_ms", "last_seen_at_ms"];
            stats.columns_projected_max = stats.columns_projected_max.max(cols.len());
            stats.parts_scanned += 1;
            stats.row_groups_decoded += selected_rgs.len();

            let mask = ProjectionMask::columns(builder.parquet_schema(), cols.iter().copied());
            let rg_indices: Vec<usize> = selected_rgs.iter().map(|&(rg_idx, _)| rg_idx).collect();
            let reader = builder
                .with_projection(mask)
                .with_row_groups(rg_indices)
                .with_batch_size(SESSION_BATCH_ROWS)
                .build()
                .map_err(io::Error::other)
                .inspect_err(|_| {
                    let _ = self.store.invalidate_and_verify(entry);
                })?;

            let mut sel_pos = 0usize;
            let mut rg_offset = 0usize;
            for batch in reader {
                let batch = batch.map_err(io::Error::other).inspect_err(|_| {
                    let _ = self.store.invalidate_and_verify(entry);
                })?;
                if let Some(budget) = budget {
                    let bytes = batch
                        .columns()
                        .iter()
                        .map(|column| column.get_buffer_memory_size() as u64)
                        .fold(0, u64::saturating_add);
                    budget.charge_bytes(bytes)?;
                }
                stats.rows_decoded += batch.num_rows();
                let st_col = batch
                    .column_by_name("started_at_ms")
                    .and_then(|c| c.as_any().downcast_ref::<Int64Array>())
                    .filter(|c| c.null_count() == 0)
                    .ok_or_else(|| {
                        invalid_data("invalid started_at_ms column in session Parquet")
                    })?;
                let ls_col = batch
                    .column_by_name("last_seen_at_ms")
                    .and_then(|c| c.as_any().downcast_ref::<Int64Array>())
                    .filter(|c| c.null_count() == 0)
                    .ok_or_else(|| {
                        invalid_data("invalid last_seen_at_ms column in session Parquet")
                    })?;

                for row in 0..batch.num_rows() {
                    while sel_pos < selected_rgs.len() && rg_offset >= selected_rgs[sel_pos].1 {
                        rg_offset -= selected_rgs[sel_pos].1;
                        sel_pos += 1;
                    }
                    let cur_rg_idx = selected_rgs[sel_pos].0;
                    let cur_row_offset = rg_offset;
                    rg_offset += 1;

                    let st = st_col.value(row);
                    let ls = ls_col.value(row);
                    if to_ms.is_some_and(|to| st >= to) || ls < effective_from {
                        continue;
                    }
                    if local_shadowed_by_rg
                        .get(&cur_rg_idx)
                        .is_some_and(|offs| offs.contains(&cur_row_offset))
                    {
                        continue;
                    }
                    total += 1;
                }
            }
        }

        Ok((total, stats))
    }

    /// O(log N) point lookup by `session_id` via `.sidx` Bloom filter + binary search
    /// + single row-group / single-row Parquet decode.
    #[cfg(test)]
    pub(crate) fn lookup_session(&self, session_id: &str) -> io::Result<Option<ColdSessionRow>> {
        self.lookup_session_for_gateway(session_id, None)
    }

    pub(crate) fn lookup_session_for_gateway(
        &self,
        session_id: &str,
        gateway_id: Option<u64>,
    ) -> io::Result<Option<ColdSessionRow>> {
        let Some(snapshot) = self.store.pin_for_query()? else {
            return Ok(None);
        };
        Self::lookup_in_snapshot_with_gateway(
            self.directory(),
            &self.store,
            &snapshot,
            session_id,
            gateway_id,
        )
    }

    pub(crate) fn lookup_in_snapshot(
        dir: &Path,
        store: &ColdManifestStore<SessionArchiveState>,
        snapshot: &ColdQuerySnapshot<SessionArchiveState>,
        session_id: &str,
    ) -> io::Result<Option<ColdSessionRow>> {
        Self::lookup_in_snapshot_with_gateway(dir, store, snapshot, session_id, None)
    }

    pub(crate) fn lookup_session_for_gateway_in_snapshot(
        &self,
        snapshot: &ColdQuerySnapshot<SessionArchiveState>,
        session_id: &str,
        gateway_id: u64,
    ) -> io::Result<Option<ColdSessionRow>> {
        Self::lookup_in_snapshot_with_gateway(
            self.directory(),
            &self.store,
            snapshot,
            session_id,
            Some(gateway_id),
        )
    }

    fn lookup_in_snapshot_with_gateway(
        dir: &Path,
        store: &ColdManifestStore<SessionArchiveState>,
        snapshot: &ColdQuerySnapshot<SessionArchiveState>,
        session_id: &str,
        gateway_id: Option<u64>,
    ) -> io::Result<Option<ColdSessionRow>> {
        let manifest = &snapshot.manifest;
        let retained_from = manifest.state.sessions_retained_from_ms;
        let started_at = parse_started_at_from_session_id(session_id);
        let min_valid_seq = manifest.superseded_sessions.get(session_id).copied();
        let target_hash = xxh3_64(session_id.as_bytes());

        let mut candidates: Vec<&ColdPartEntry> = manifest
            .entries
            .iter()
            .filter(|entry| {
                let (_, max_ls) = entry.time_bounds();
                gateway_id.is_none_or(|gw| entry.gateway_id == gw)
                    && max_ls >= retained_from
                    && started_at.is_none_or(|start| match entry.stats {
                        ColdPartStats::Sessions {
                            min_started_at_ms,
                            max_started_at_ms,
                            ..
                        } => (min_started_at_ms..=max_started_at_ms).contains(&start),
                        _ => true,
                    })
                    && min_valid_seq.is_none_or(|min_seq| entry.seq >= min_seq)
            })
            .collect();
        candidates.sort_by_key(|entry| std::cmp::Reverse(entry.seq));

        for entry in candidates {
            store.verify_index_cached(entry)?;
            let sidx_path = dir.join(&entry.index_filename);
            let Some((row_group, row_offset)) = lookup_in_sidx(&sidx_path, target_hash, session_id)
                .inspect_err(|_| {
                    let _ = store.invalidate_and_verify(entry);
                })?
            else {
                continue;
            };
            store.verify_data_cached(entry)?;
            let part_path = dir.join(&entry.filename);
            let row =
                read_single_session_row(&part_path, row_group, row_offset).inspect_err(|_| {
                    let _ = store.invalidate_and_verify(entry);
                })?;
            if row.session_id != session_id {
                return Err(invalid_data(format!(
                    "sidx pointer mismatch in {}: expected {}, got {}",
                    entry.filename, session_id, row.session_id
                )));
            }
            if row.last_seen_at_ms < retained_from {
                return Ok(None);
            }
            return Ok(Some(row));
        }
        Ok(None)
    }

    /// Scans sessions in `[from_ms, to_ms)` using Parquet row-group `last_seen_at_ms` Min/Max
    /// statistics pruning, deduplicating across COW parts, and sorting/paginating deterministically.
    #[cfg(test)]
    pub(crate) fn scan_sessions(&self, query: SessionScanQuery) -> io::Result<SessionScanResult> {
        let Some(snapshot) = self.store.pin_for_query()? else {
            return Ok(SessionScanResult {
                rows: Vec::new(),
                total_matched: 0,
                stats: SessionScanStats::default(),
            });
        };
        Self::scan_in_snapshot(self.directory(), &self.store, &snapshot, query)
    }

    #[cfg(test)]
    pub(crate) fn visit_window_unordered(
        &self,
        query: SessionScanQuery,
        visit: &mut impl FnMut(&ColdSessionRow) -> io::Result<()>,
    ) -> io::Result<SessionScanStats> {
        let Some(snapshot) = self.store.pin_for_query()? else {
            return Ok(SessionScanStats::default());
        };
        Self::visit_window_in_snapshot(self.directory(), &self.store, &snapshot, query, visit)
    }

    /// Stream only the 9 columns required for recognition diagnostics against an
    /// already-pinned cold snapshot, reusing cached Parquet footers.
    pub(crate) fn visit_recognition_rows_in_snapshot(
        &self,
        snapshot: &ColdQuerySnapshot<SessionArchiveState>,
        from_ms: i64,
        to_ms: i64,
        visit: &mut impl FnMut(&ColdRecognitionRow<'_>) -> io::Result<()>,
    ) -> io::Result<()> {
        let manifest = &snapshot.manifest;
        let from = from_ms.max(manifest.state.sessions_retained_from_ms);
        if from >= to_ms {
            return Ok(());
        }
        for entry in &manifest.entries {
            let (min_ls, max_ls) = entry.time_bounds();
            if max_ls < from || min_ls >= to_ms {
                continue;
            }
            self.store.verify_entry_cached(entry)?;
            let path = self.directory().join(&entry.filename);
            let metadata = self
                .read_cached_metadata_io(&entry.filename, &path)
                .inspect_err(|_| {
                    self.metadata_cache
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(&entry.filename);
                    let _ = self.store.invalidate_and_verify(entry);
                })?;
            read_pruned_recognition_rows(&path, &metadata, from, to_ms, &mut |row| {
                if manifest
                    .superseded_sessions
                    .get(row.session_id)
                    .is_some_and(|&min_seq| entry.seq < min_seq)
                {
                    return Ok(());
                }
                visit(row)
            })
            .inspect_err(|error| {
                if error.kind() != io::ErrorKind::Interrupted {
                    self.metadata_cache
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(&entry.filename);
                    let _ = self.store.invalidate_and_verify(entry);
                }
            })?;
        }
        Ok(())
    }

    pub(crate) fn visit_app_clients(
        &self,
        from_ms: i64,
        to_ms: i64,
        hot_ids: &HashSet<&str>,
        visit: &mut impl FnMut(&ColdAppClientRow<'_>) -> io::Result<()>,
    ) -> io::Result<(u64, i64)> {
        let Some(snapshot) = self.store.pin_for_query()? else {
            return Ok((0, 0));
        };
        let manifest = &snapshot.manifest;
        let generation = manifest.generation;
        let retained_from = manifest.state.sessions_retained_from_ms;
        let from = from_ms.max(retained_from);
        if from >= to_ms {
            return Ok((generation, retained_from));
        }
        for entry in &manifest.entries {
            let (min_ls, max_ls) = entry.time_bounds();
            if max_ls < from || min_ls >= to_ms {
                continue;
            }
            self.store.verify_entry_cached(entry)?;
            let path = self.directory().join(&entry.filename);
            read_pruned_app_client_rows(&path, from, to_ms, &mut |row| {
                if hot_ids.contains(row.session_id)
                    || manifest
                        .superseded_sessions
                        .get(row.session_id)
                        .is_some_and(|&min_seq| entry.seq < min_seq)
                {
                    return Ok(());
                }
                visit(row)
            })
            .inspect_err(|_| {
                let _ = self.store.invalidate_and_verify(entry);
            })?;
        }
        Ok((generation, retained_from))
    }

    /// Visit this client's traffic-bearing sessions for association aggregates
    /// against an already-pinned cold manifest snapshot.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn visit_client_associations_in_snapshot(
        &self,
        snapshot: &ColdQuerySnapshot<SessionArchiveState>,
        from_ms: i64,
        to_ms: i64,
        device_id: u64,
        scope: Option<u8>,
        hot_ids: &HashSet<Arc<str>>,
        budget: &SessionScanBudget,
        visit: &mut impl FnMut(&ColdClientAssociationRow<'_>) -> Result<(), QueryError>,
    ) -> Result<SessionClientScanStats, QueryError> {
        let manifest = &snapshot.manifest;
        let from = from_ms.max(manifest.state.sessions_retained_from_ms);
        let mut stats = SessionClientScanStats {
            parts_total: manifest.entries.len(),
            ..SessionClientScanStats::default()
        };
        if from >= to_ms {
            stats.parts_skipped = stats.parts_total;
            return Ok(stats);
        }
        for entry in &manifest.entries {
            let (min_ls, max_ls) = entry.time_bounds();
            let outside_window = max_ls < from || min_ls >= to_ms;
            let device_absent = entry
                .dict_refs
                .as_ref()
                .is_some_and(|refs| !refs.device_ids.contains(&device_id));
            if outside_window || device_absent {
                stats.parts_skipped += 1;
                continue;
            }
            stats.parts_examined += 1;
            self.store.verify_entry_cached(entry)?;
            let path = self.directory().join(&entry.filename);
            let metadata = self
                .read_cached_metadata(&entry.filename, &path, budget)
                .map_err(|error| self.recheck_part_error(entry, error))?;
            let mut matched = 0usize;
            let decoded = read_pruned_client_association_rows(
                &path,
                &metadata,
                from,
                to_ms,
                device_id,
                scope,
                budget,
                &mut |row| {
                    if hot_ids.contains(row.session_id)
                        || manifest
                            .superseded_sessions
                            .get(row.session_id)
                            .is_some_and(|&min_seq| entry.seq < min_seq)
                    {
                        return Ok(());
                    }
                    matched += 1;
                    visit(row)
                },
            )
            .map_err(|error| self.recheck_part_error(entry, error))?;
            stats.rows_matched += matched;
            stats.row_groups_decoded += decoded.row_groups;
            stats.rows_decoded += decoded.rows;
        }
        Ok(stats)
    }

    /// Visit lightweight keys of this client's traffic-bearing sessions from
    /// newest part and row group to oldest against an already-pinned snapshot.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn scan_client_flow_keys_in_snapshot(
        &self,
        snapshot: &ColdQuerySnapshot<SessionArchiveState>,
        from_ms: i64,
        to_ms: i64,
        device_id: u64,
        scope: Option<u8>,
        hot_ids: &HashSet<Arc<str>>,
        budget: &SessionScanBudget,
        visit: &mut impl FnMut(&str, usize, usize, &ColdClientFlowKey<'_>) -> Result<(), QueryError>,
        stop: &mut impl FnMut(i64) -> bool,
    ) -> Result<SessionClientScanStats, QueryError> {
        let manifest = &snapshot.manifest;
        let from = from_ms.max(manifest.state.sessions_retained_from_ms);
        let mut stats = SessionClientScanStats {
            parts_total: manifest.entries.len(),
            ..SessionClientScanStats::default()
        };
        if from >= to_ms {
            stats.parts_skipped = stats.parts_total;
            return Ok(stats);
        }
        for entry in manifest.entries.iter().rev() {
            let (min_ls, max_ls) = entry.time_bounds();
            let outside_window = max_ls < from || min_ls >= to_ms;
            let device_absent = entry
                .dict_refs
                .as_ref()
                .is_some_and(|refs| !refs.device_ids.contains(&device_id));
            if outside_window || device_absent || stop(max_ls) {
                stats.parts_skipped += 1;
                continue;
            }
            stats.parts_examined += 1;
            self.store.verify_entry_cached(entry)?;
            let path = self.directory().join(&entry.filename);
            let metadata = self
                .read_cached_metadata(&entry.filename, &path, budget)
                .map_err(|error| self.recheck_part_error(entry, error))?;
            let mut matched = 0usize;
            let decoded = read_pruned_client_flow_keys(
                &path,
                &metadata,
                from,
                to_ms,
                device_id,
                scope,
                budget,
                &mut |row_group, row_offset, row| {
                    if hot_ids.contains(row.session_id)
                        || manifest
                            .superseded_sessions
                            .get(row.session_id)
                            .is_some_and(|&min_seq| entry.seq < min_seq)
                    {
                        return Ok(());
                    }
                    matched += 1;
                    visit(&entry.filename, row_group, row_offset, row)
                },
                stop,
            )
            .map_err(|error| self.recheck_part_error(entry, error))?;
            stats.rows_matched += matched;
            stats.row_groups_decoded += decoded.row_groups;
            stats.rows_decoded += decoded.rows;
        }
        Ok(stats)
    }

    /// Materialize selected row offsets of one cold part row group.
    ///
    /// Opens the file and charges the row group once regardless of how many
    /// offsets belong to it.
    pub(crate) fn materialize_client_flow_rows(
        &self,
        filename: &str,
        row_group: usize,
        offsets: &[usize],
        budget: &SessionScanBudget,
    ) -> Result<Vec<ColdSessionRow>, QueryError> {
        let Some(snapshot) = self.store.pin_for_query()? else {
            return Err(invalid_data("session part is no longer available").into());
        };
        let entry = snapshot
            .manifest
            .entries
            .iter()
            .find(|entry| entry.filename == filename)
            .ok_or_else(|| invalid_data("session part rotated during client flows query"))?;
        self.store.verify_entry_cached(entry)?;
        let path = self.directory().join(&entry.filename);
        let metadata = self
            .read_cached_metadata(&entry.filename, &path, budget)
            .map_err(|error| self.recheck_part_error(entry, error))?;
        materialize_pruned_flow_rows(&path, &metadata, row_group, offsets, budget)
            .map_err(|error| self.recheck_part_error(entry, error))
    }

    #[cfg(test)]
    fn visit_window_in_snapshot(
        dir: &Path,
        store: &ColdManifestStore<SessionArchiveState>,
        snapshot: &ColdQuerySnapshot<SessionArchiveState>,
        query: SessionScanQuery,
        visit: &mut impl FnMut(&ColdSessionRow) -> io::Result<()>,
    ) -> io::Result<SessionScanStats> {
        let manifest = &snapshot.manifest;
        let from = query.from_ms.max(manifest.state.sessions_retained_from_ms);
        let mut stats = SessionScanStats {
            parts_total: manifest.entries.len(),
            ..Default::default()
        };
        if from >= query.to_ms {
            stats.parts_skipped = stats.parts_total;
            return Ok(stats);
        }
        for entry in &manifest.entries {
            let (min_ls, max_ls) = entry.time_bounds();
            if query.gateway_id.is_some_and(|gw| entry.gateway_id != gw)
                || max_ls < from
                || min_ls >= query.to_ms
            {
                stats.parts_skipped += 1;
                continue;
            }
            stats.parts_examined += 1;
            store.verify_entry_cached(entry)?;
            let path = dir.join(&entry.filename);
            let (rows, total, decoded) = read_pruned_session_rows(&path, from, query.to_ms)
                .inspect_err(|_| {
                    let _ = store.invalidate_and_verify(entry);
                })?;
            stats.row_groups_total += total;
            stats.row_groups_decoded += decoded;
            stats.row_groups_skipped += total.saturating_sub(decoded);
            stats.rows_decoded += rows.len();
            for row in &rows {
                if row.last_seen_at_ms < from
                    || row.last_seen_at_ms >= query.to_ms
                    || manifest
                        .superseded_sessions
                        .get(&row.session_id)
                        .is_some_and(|&min_seq| entry.seq < min_seq)
                {
                    continue;
                }
                visit(row)?;
            }
        }
        Ok(stats)
    }

    #[cfg(test)]
    pub(crate) fn scan_in_snapshot(
        dir: &Path,
        store: &ColdManifestStore<SessionArchiveState>,
        snapshot: &ColdQuerySnapshot<SessionArchiveState>,
        query: SessionScanQuery,
    ) -> io::Result<SessionScanResult> {
        let manifest = &snapshot.manifest;
        let effective_from = query.from_ms.max(manifest.state.sessions_retained_from_ms);
        let mut stats = SessionScanStats {
            parts_total: manifest.entries.len(),
            ..SessionScanStats::default()
        };
        if effective_from >= query.to_ms {
            stats.parts_skipped = stats.parts_total;
            return Ok(SessionScanResult {
                rows: Vec::new(),
                total_matched: 0,
                stats,
            });
        }

        let mut deduped: HashMap<String, (u64, ColdSessionRow)> = HashMap::new();
        for entry in &manifest.entries {
            if query.gateway_id.is_some_and(|gw| entry.gateway_id != gw) {
                stats.parts_skipped += 1;
                continue;
            }
            let (min_ls, max_ls) = entry.time_bounds();
            if max_ls < effective_from || min_ls >= query.to_ms {
                stats.parts_skipped += 1;
                continue;
            }
            stats.parts_examined += 1;
            store.verify_entry_cached(entry)?;
            let part_path = dir.join(&entry.filename);
            let (rows, rg_total, rg_decoded) =
                read_pruned_session_rows(&part_path, effective_from, query.to_ms).inspect_err(
                    |_| {
                        let _ = store.invalidate_and_verify(entry);
                    },
                )?;
            stats.row_groups_total += rg_total;
            stats.row_groups_decoded += rg_decoded;
            stats.row_groups_skipped += rg_total.saturating_sub(rg_decoded);
            stats.rows_decoded += rows.len();

            for row in rows {
                if row.last_seen_at_ms < effective_from || row.last_seen_at_ms >= query.to_ms {
                    continue;
                }
                if manifest
                    .superseded_sessions
                    .get(&row.session_id)
                    .is_some_and(|&min_seq| entry.seq < min_seq)
                {
                    continue;
                }
                deduped
                    .entry(row.session_id.clone())
                    .and_modify(|(prev_seq, prev_row)| {
                        if entry.seq > *prev_seq {
                            *prev_seq = entry.seq;
                            *prev_row = row.clone();
                        }
                    })
                    .or_insert((entry.seq, row));
            }
        }

        let mut rows: Vec<ColdSessionRow> = deduped.into_values().map(|(_, r)| r).collect();
        if query.ascending {
            rows.sort_by(|a, b| {
                a.last_seen_at_ms
                    .cmp(&b.last_seen_at_ms)
                    .then_with(|| a.session_id.cmp(&b.session_id))
            });
        } else {
            rows.sort_by(|a, b| {
                b.last_seen_at_ms
                    .cmp(&a.last_seen_at_ms)
                    .then_with(|| b.session_id.cmp(&a.session_id))
            });
        }
        let total_matched = rows.len();
        let page: Vec<ColdSessionRow> = rows
            .into_iter()
            .skip(query.offset)
            .take(query.limit)
            .collect();

        Ok(SessionScanResult {
            rows: page,
            total_matched,
            stats,
        })
    }

    pub(crate) fn plan_page_row_groups(
        &self,
        snapshot: &ColdQuerySnapshot<SessionArchiveState>,
        from_ms: i64,
        to_ms: Option<i64>,
        effective_cursor: Option<(i64, &str)>,
        descending: bool,
        limit: usize,
        budget: &SessionScanBudget,
        filter: Option<SessionPageFilter>,
    ) -> Result<(Vec<ColdRowGroupPlan>, ColdSessionPageStats), QueryError> {
        let manifest = &snapshot.manifest;
        let effective_from = from_ms.max(manifest.state.sessions_retained_from_ms);
        let mut stats = ColdSessionPageStats {
            parts_total: manifest.entries.len(),
            ..ColdSessionPageStats::default()
        };
        if to_ms.is_some_and(|to| effective_from >= to) || limit == 0 {
            stats.parts_skipped = stats.parts_total;
            return Ok((Vec::new(), stats));
        }

        let stream_batch_size = if filter.is_some() {
            limit.clamp(64, 1024).min(budget.remaining_rows().max(1))
        } else {
            limit.clamp(1, 1024)
        };
        let mut plans = Vec::new();

        for entry in &manifest.entries {
            let (min_ls, max_ls) = entry.time_bounds();
            let outside_window = max_ls < effective_from || to_ms.is_some_and(|to| min_ls >= to);
            let outside_cursor = effective_cursor.is_some_and(|(c_time, _)| {
                if descending {
                    min_ls > c_time
                } else {
                    max_ls < c_time
                }
            });
            let outside_filter = filter.is_some_and(|f| {
                entry
                    .dict_refs
                    .as_ref()
                    .is_some_and(|refs| !f.matches_dict_refs(refs))
            });
            if outside_window || outside_cursor || outside_filter {
                stats.parts_skipped += 1;
                continue;
            }

            stats.parts_examined += 1;
            self.store
                .verify_entry_cached_charged(entry, |bytes| budget.charge_bytes(bytes))?;
            let part_path = self.directory().join(&entry.filename);
            let metadata = read_page_metadata(&part_path, budget)?;
            let total_rgs = metadata.metadata().num_row_groups();
            stats.row_groups_total += total_rgs;
            let last_seen_col = metadata
                .parquet_schema()
                .columns()
                .iter()
                .position(|c| c.name() == "last_seen_at_ms")
                .ok_or_else(|| invalid_data("missing last_seen_at_ms column in session Parquet"))?;

            struct CandidateRg {
                rg_idx: usize,
                rg_min: i64,
                rg_max: i64,
                num_rows: usize,
                start_offset: usize,
            }

            let mut candidates = Vec::new();
            for (rg_idx, rg) in metadata.metadata().row_groups().iter().enumerate() {
                let num_rows = usize::try_from(rg.num_rows()).map_err(invalid_data)?;
                let (rg_min, rg_max) = match rg.column(last_seen_col).statistics() {
                    Some(Statistics::Int64(st)) => (
                        st.min_opt().copied().unwrap_or(i64::MIN),
                        st.max_opt().copied().unwrap_or(i64::MAX),
                    ),
                    _ => (i64::MIN, i64::MAX),
                };
                let rg_window_ok =
                    num_rows > 0 && rg_max >= effective_from && to_ms.is_none_or(|to| rg_min < to);
                let rg_cursor_ok = effective_cursor.is_none_or(|(c_time, _)| {
                    if descending {
                        rg_min <= c_time
                    } else {
                        rg_max >= c_time
                    }
                });
                if rg_window_ok && rg_cursor_ok {
                    candidates.push(CandidateRg {
                        rg_idx,
                        rg_min,
                        rg_max,
                        num_rows,
                        start_offset: 0,
                    });
                } else {
                    stats.row_groups_pruned += 1;
                }
            }

            if let Some((c_time, c_id)) = effective_cursor
                && let Some(first_rg) = candidates.first().map(|c| c.rg_idx)
                && candidates
                    .iter()
                    .any(|c| c.rg_min <= c_time && c_time <= c.rg_max)
            {
                stats.sidx_lookups += 1;
                let sidx_path = self.directory().join(&entry.index_filename);
                if let Some((sidx_rg, sidx_offset)) =
                    lookup_page_sidx(&sidx_path, xxh3_64(c_id.as_bytes()), c_id, budget)?
                    && let Some(cand) = candidates.iter().find(|c| c.rg_idx == sidx_rg)
                    && cand.rg_min <= c_time
                    && c_time <= cand.rg_max
                {
                    let exact_ts_group = cand.rg_min == c_time && cand.rg_max == c_time;
                    let worth_probe = !descending && (sidx_rg > first_rg || sidx_offset >= 64);
                    let verified_at_c_time = if exact_ts_group {
                        true
                    } else if worth_probe {
                        let reader =
                            page_row_group_builder(&part_path, &metadata, sidx_rg, budget)?
                                .with_offset(sidx_offset)
                                .with_limit(1)
                                .build()
                                .map_err(io::Error::other)?;
                        let mut reader = ColdRowGroupRowIter {
                            reader,
                            current_batch: None,
                            next_row_idx: 0,
                        };
                        let row = reader.next_row(self, entry, budget)?.ok_or_else(|| {
                            invalid_data("sidx pointed to missing row in Parquet")
                        })?;
                        stats.rows_decoded += 1;
                        row.last_seen_at_ms == c_time && row.session_id == c_id
                    } else {
                        false
                    };
                    if verified_at_c_time {
                        stats.sidx_hits += 1;
                        let before_len = candidates.len();
                        candidates.retain(|c| {
                            if c.rg_idx < sidx_rg
                                && (!descending || (c.rg_min == c_time && c.rg_max == c_time))
                            {
                                return false;
                            }
                            true
                        });
                        stats.row_groups_pruned += before_len - candidates.len();
                        if (!descending || exact_ts_group)
                            && let Some(pos) = candidates.iter().position(|c| c.rg_idx == sidx_rg)
                        {
                            let next_off = sidx_offset.saturating_add(1);
                            if next_off >= candidates[pos].num_rows {
                                candidates.remove(pos);
                                stats.row_groups_pruned += 1;
                            } else {
                                candidates[pos].start_offset = next_off;
                            }
                        }
                    }
                }
            }

            for c in candidates {
                let rg_batch_size = if !descending || c.rg_min == c.rg_max {
                    stream_batch_size
                } else {
                    1024
                };
                plans.push(ColdRowGroupPlan {
                    part_path: part_path.clone(),
                    entry: entry.clone(),
                    row_group: c.rg_idx,
                    start_offset: c.start_offset,
                    min_last_seen_ms: c.rg_min,
                    max_last_seen_ms: c.rg_max,
                    batch_size: rg_batch_size,
                    metadata: metadata.clone(),
                });
            }
        }

        Ok((plans, stats))
    }

    pub(crate) fn open_row_group_reader(
        &self,
        plan: &ColdRowGroupPlan,
        budget: &SessionScanBudget,
    ) -> Result<ColdRowGroupRowIter, QueryError> {
        let reader =
            page_row_group_builder(&plan.part_path, &plan.metadata, plan.row_group, budget)?
                .with_batch_size(plan.batch_size)
                .with_offset(plan.start_offset)
                .build()
                .map_err(io::Error::other)?;
        Ok(ColdRowGroupRowIter {
            reader,
            current_batch: None,
            next_row_idx: 0,
        })
    }

    pub(crate) fn open_filtered_row_group_reader(
        &self,
        plan: &ColdRowGroupPlan,
        filter: SessionPageFilter,
        budget: &SessionScanBudget,
    ) -> Result<FilteredColdRowGroupIter, QueryError> {
        let rg = plan
            .metadata
            .metadata()
            .row_groups()
            .get(plan.row_group)
            .ok_or_else(|| invalid_data("planned row_group out of range"))?;
        let mut cols = Vec::with_capacity(5);
        cols.push("session_id");
        cols.push("last_seen_at_ms");
        let has_app_col = filter.application_id.is_some();
        let has_proto_col = filter.protocol_id.is_some();
        let has_cat_col = filter.category_id.is_some();
        if has_app_col {
            cols.push("application_id");
        }
        if has_proto_col {
            cols.push("protocol_id");
        }
        if has_cat_col {
            cols.push("category_id");
        }
        let mut projected_compressed_bytes = 0u64;
        for &name in &cols {
            let col_idx = plan
                .metadata
                .parquet_schema()
                .columns()
                .iter()
                .position(|c| c.name() == name)
                .ok_or_else(|| invalid_data(format!("missing {name} column in session Parquet")))?;
            let col_bytes =
                u64::try_from(rg.column(col_idx).compressed_size()).map_err(invalid_data)?;
            projected_compressed_bytes = projected_compressed_bytes.saturating_add(col_bytes);
        }
        let rg_compressed_bytes = u64::try_from(rg.compressed_size()).map_err(invalid_data)?;
        let rg_rows = usize::try_from(rg.num_rows()).map_err(invalid_data)?;
        budget.charge_bytes(projected_compressed_bytes)?;
        let mask = ProjectionMask::columns(plan.metadata.parquet_schema(), cols.iter().copied());
        let reader = ParquetRecordBatchReaderBuilder::new_with_metadata(
            File::open(&plan.part_path)?,
            plan.metadata.clone(),
        )
        .with_row_groups(vec![plan.row_group])
        .with_projection(mask)
        .with_batch_size(plan.batch_size)
        .with_offset(plan.start_offset)
        .build()
        .map_err(io::Error::other)?;
        Ok(FilteredColdRowGroupIter {
            part_path: plan.part_path.clone(),
            metadata: plan.metadata.clone(),
            row_group: plan.row_group,
            rg_rows,
            rg_compressed_bytes,
            reader,
            next_rg_offset: plan.start_offset,
            has_app_col,
            has_proto_col,
            has_cat_col,
            projected_col_count: cols.len(),
        })
    }

    pub(crate) fn visit_dict_refs(&self, mut visit: impl FnMut(&ColdDictRefs)) -> io::Result<()> {
        let Some(snapshot) = self.store.pin_for_query()? else {
            return Ok(());
        };
        for entry in &snapshot.manifest.entries {
            self.store.verify_entry_cached(entry)?;
            if let Some(refs) = &entry.dict_refs {
                refs.validate(ArchiveKind::Sessions)?;
                visit(refs);
            } else {
                let rows = self.read_part_all(entry)?;
                let refs = compute_session_dict_refs(&rows);
                visit(&refs);
            }
        }
        Ok(())
    }

    pub(crate) fn seal_part(
        &self,
        seq: u64,
        is_cow_delta: bool,
        rows: &[ColdSessionRow],
    ) -> io::Result<ColdPartEntry> {
        let entry =
            seal_session_part_with_hasher(self.directory(), seq, is_cow_delta, rows, |id| {
                xxh3_64(id.as_bytes())
            })?;
        self.store.record_sealed(&entry)?;
        Ok(entry)
    }

    pub(crate) fn read_part_all(&self, entry: &ColdPartEntry) -> io::Result<Vec<ColdSessionRow>> {
        let path = self.directory().join(&entry.filename);
        let result = read_all_session_rows(&path).and_then(|rows| {
            if rows.len() as u64 != entry.row_count {
                return Err(invalid_data(format!(
                    "session part row_count mismatch for {}",
                    entry.filename
                )));
            }
            if let Some(expected) = &entry.dict_refs
                && compute_session_dict_refs(&rows) != *expected
            {
                return Err(invalid_data(format!(
                    "session part dict_refs disagree with manifest for {}",
                    entry.filename
                )));
            }
            Ok(rows)
        });
        if result.is_err() {
            let _ = self.store.invalidate_and_verify(entry);
        }
        result
    }
}
