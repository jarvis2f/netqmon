//! Cold immutable contribution Parquet (`cpart-*`) + sorted `.cidx` index
//! + session pull-back + COW replacement and compaction.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arrow_array::{
    Array, ArrayRef, BooleanArray, Int64Array, RecordBatch, StringArray, UInt8Array, UInt32Array,
    UInt64Array,
};
use parquet::arrow::{ArrowWriter, arrow_reader::ParquetRecordBatchReaderBuilder};
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::properties::{EnabledStatistics, WriterProperties};
use parquet::schema::types::ColumnPath;

use crate::cold::BloomFilter;
use crate::cold::manifest::{
    ArchiveKind, ColdDictRefs, ColdManifest, ColdManifestStore, ColdPartEntry, ColdPartStats,
    ColdQuerySnapshot, ColdState, ContribArchiveState, finalize_temp_file, fingerprint, hour_floor,
    invalid_data, lock_exclusive,
};
use crate::cold::xxh3::xxh3_64;

pub(crate) const CONTRIB_ROW_GROUP_ROWS: usize = 16_384;
pub(crate) const CONTRIB_BATCH_ROWS: usize = 4_096;
pub(crate) const DEFAULT_CONTRIB_COW_THRESHOLD: usize = 32_768;
pub(crate) const MAX_COMPACTION_WORKING_SET_ROWS: u64 = CONTRIB_ROW_GROUP_ROWS as u64;

const CIDX_MAGIC: [u8; 4] = *b"NQCX";
const CIDX_VERSION: u32 = 1;
const CIDX_HEADER_BYTES: usize = 24;
const CIDX_ENTRY_BYTES: usize = 20;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ColdContribRow {
    pub session_key_hash: u64,
    pub session_id: String,
    pub minute_start_ms: i64,
    pub min_event_at_ms: i64,
    pub max_event_at_ms: i64,
    pub gateway_id: u64,
    pub scope: u8,
    pub direction: u8,
    pub protocol: u8,
    pub ip_version: u8,
    pub device_id: u64,
    pub application_id: u64,
    pub category_id: u64,
    pub organization_id: u64,
    pub protocol_id: u64,
    pub domain_id: u64,
    pub remote_ip_id: u64,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub packets: u64,
    pub flow_count: u64,
    pub traffic_role: u8,
    pub transport: u8,
    pub insight_tracked: bool,
    pub contrib_version: u32,
}

impl ColdContribRow {
    pub(crate) fn validate(&self) -> io::Result<()> {
        if self.session_id.is_empty() {
            return Err(invalid_data("contrib session_id must be non-empty"));
        }
        if self.min_event_at_ms > self.max_event_at_ms {
            return Err(invalid_data(
                "contrib min_event_at_ms must be <= max_event_at_ms",
            ));
        }
        Ok(())
    }

    #[must_use]
    pub(crate) fn hour_bucket_ms(&self) -> i64 {
        hour_floor(self.minute_start_ms)
    }

    fn sort_key(&self) -> impl Ord + '_ {
        (
            (
                self.session_key_hash,
                self.minute_start_ms,
                self.session_id.as_str(),
                self.device_id,
                self.application_id,
                self.category_id,
                self.organization_id,
                self.protocol_id,
            ),
            (
                self.domain_id,
                self.remote_ip_id,
                self.scope,
                self.direction,
                self.protocol,
                self.ip_version,
                self.traffic_role,
                self.transport,
            ),
        )
    }
}

impl ColdState for ContribArchiveState {
    fn kind() -> ArchiveKind {
        ArchiveKind::Contrib
    }

    fn retained_from_ms(&self) -> i64 {
        self.retained_from_ms
    }

    fn validate(&self) -> io::Result<()> {
        if self.retained_from_ms < 0 {
            return Err(invalid_data(
                "contrib retained_from_ms must be non-negative",
            ));
        }
        Ok(())
    }

    fn validate_sidecar(path: &Path, entry: &ColdPartEntry) -> io::Result<()> {
        validate_cidx_file(path, entry)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SessionColdBuckets {
    pub generation: u64,
    pub state: ContribArchiveState,
    pub rows: Vec<ColdContribRow>,
}

/// One journal event publishes one generation. A later flow for the same
/// session must see the preceding correction even before the CAS commit.
pub(crate) struct ContribCorrections<'a> {
    archive: &'a ContribArchive,
    pending: BTreeMap<String, SessionColdBuckets>,
}

impl<'a> ContribCorrections<'a> {
    pub(crate) fn new(archive: &'a ContribArchive) -> Self {
        Self {
            archive,
            pending: BTreeMap::new(),
        }
    }

    pub(crate) fn load(&self, id: &str, from: i64) -> io::Result<Option<SessionColdBuckets>> {
        if let Some(staged) = self.pending.get(id) {
            return Ok(Some(staged.clone()));
        }
        self.archive.load_session_buckets(id, from)
    }

    pub(crate) fn stage(&mut self, id: String, buckets: SessionColdBuckets) {
        self.pending.insert(id, buckets);
    }

    pub(crate) fn commit(self) -> io::Result<()> {
        let Some(first) = self.pending.values().next() else {
            return Ok(());
        };
        let generation = first.generation;
        let state = first.state;
        let mut updates = Vec::new();
        for (id, buckets) in self.pending {
            if buckets.generation != generation || buckets.state != state {
                return Err(invalid_data(
                    "inconsistent contribution snapshot during correction",
                ));
            }
            if buckets.rows.iter().any(|row| row.session_id != id) {
                return Err(invalid_data("contribution correction session mismatch"));
            }
            updates.extend(buckets.rows);
        }
        // Corrections only change dimensions and combine like rows. Every
        // retained (gateway, hour, session) still has a replacement row.
        self.archive
            .cow_replace(Some(generation), &updates, &BTreeSet::new(), state)?;
        Ok(())
    }
}

pub(crate) struct ContribArchive {
    store: ColdManifestStore<ContribArchiveState>,
    cow_threshold: usize,
    /// Counts session bucket loads so tests can assert that the per-flow merge
    /// path avoids scanning the archive when it cannot hold the session.
    #[cfg(test)]
    lookups: std::sync::atomic::AtomicU64,
}

impl ContribArchive {
    pub(crate) fn open(
        root: &Path,
    ) -> io::Result<(Self, Option<ColdManifest<ContribArchiveState>>)> {
        let (store, manifest) = ColdManifestStore::open(root)?;
        Ok((
            Self {
                store,
                cow_threshold: DEFAULT_CONTRIB_COW_THRESHOLD,
                #[cfg(test)]
                lookups: std::sync::atomic::AtomicU64::new(0),
            },
            manifest,
        ))
    }

    #[cfg(test)]
    pub(crate) fn test_lookups(&self) -> u64 {
        self.lookups.load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn with_cow_threshold(mut self, threshold: usize) -> Self {
        self.cow_threshold = threshold;
        self
    }

    #[must_use]
    pub(crate) fn store(&self) -> &ColdManifestStore<ContribArchiveState> {
        &self.store
    }

    #[must_use]
    pub(crate) fn directory(&self) -> &Path {
        self.store.directory()
    }

    pub(crate) fn pin_for_query(
        &self,
    ) -> io::Result<Option<ColdQuerySnapshot<ContribArchiveState>>> {
        self.store.pin_for_query()
    }

    /// Removes any `contrib-archive` manifest whose `state.checkpoint` exceeds
    /// the committed `traffic-archive` checkpoint so a reopen after a failed
    /// cross-archive commit rolls back cleanly before orphan cleanup.
    pub(crate) fn rollback_uncommitted_checkpoints(
        &self,
        committed_checkpoint: Option<u64>,
    ) -> io::Result<bool> {
        let _lock = lock_exclusive(self.directory(), ArchiveKind::Contrib)?;
        let manifests = list_contrib_manifests(self.directory())?;
        let mut removed = false;
        for path in manifests.into_values().rev() {
            let file = File::open(&path)?;
            let manifest: ColdManifest<ContribArchiveState> =
                serde_json::from_reader(io::BufReader::new(file))
                    .map_err(|err| invalid_data(format!("corrupt contrib manifest: {err}")))?;
            if manifest.state.checkpoint > committed_checkpoint {
                fs::remove_file(path)?;
                removed = true;
            } else {
                break;
            }
        }
        if removed {
            crate::sync_all(&File::open(self.directory())?)?;
        }
        Ok(removed)
    }

    /// Returns the newest manifest generation whose `state.checkpoint` is at or
    /// below `committed_checkpoint`, so reclamation preserves a rollback anchor
    /// while uncommitted COW manifests exist.
    pub(crate) fn latest_committed_generation(
        &self,
        committed_checkpoint: Option<u64>,
    ) -> io::Result<Option<u64>> {
        let _lock = lock_exclusive(self.directory(), ArchiveKind::Contrib)?;
        let manifests = list_contrib_manifests(self.directory())?;
        for (generation, path) in manifests.into_iter().rev() {
            let file = File::open(path)?;
            let manifest: ColdManifest<ContribArchiveState> =
                serde_json::from_reader(io::BufReader::new(file))
                    .map_err(|err| invalid_data(format!("corrupt contrib manifest: {err}")))?;
            if manifest.state.checkpoint <= committed_checkpoint {
                return Ok(Some(generation));
            }
        }
        Ok(None)
    }

    /// Appends newly cooled contributions (partitioned by `(gateway_id, hour_bucket_ms)`)
    /// as new immutable `cpart`/`cidx` files and publishes via `expected_generation` CAS.
    pub(crate) fn append_contributions(
        &self,
        expected_generation: Option<u64>,
        rows: &[ColdContribRow],
        new_state: ContribArchiveState,
    ) -> io::Result<ColdManifest<ContribArchiveState>> {
        let current = self.store.pin_for_query()?;
        let current_manifest = current.as_ref().map(|s| &s.manifest);
        let current_gen = current_manifest.map(|m| m.generation);
        let expected_cur = expected_generation.filter(|&g| g > 0);
        if current_gen != expected_cur {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "contrib manifest CAS mismatch: expected {expected_cur:?}, found {current_gen:?}"
                ),
            ));
        }
        if let Some(prev) = current_manifest
            && new_state.retained_from_ms < prev.state.retained_from_ms
        {
            return Err(invalid_data(
                "contrib retained_from_ms must be monotonically non-decreasing",
            ));
        }

        let mut next_seq = current_manifest.map_or(1, |m| m.next_seq);
        let superseded = current_manifest
            .map(|m| m.superseded_sessions.clone())
            .unwrap_or_default();
        let mut entries: Vec<ColdPartEntry> = current_manifest
            .map(|m| {
                m.entries
                    .iter()
                    .filter(|e| e.time_bounds().1 >= new_state.retained_from_ms)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();

        let mut by_partition: BTreeMap<(u64, i64), Vec<ColdContribRow>> = BTreeMap::new();
        for row in rows {
            row.validate()?;
            if row.minute_start_ms < new_state.retained_from_ms {
                continue;
            }
            let mut normalized = row.clone();
            normalized.session_key_hash = xxh3_64(row.session_id.as_bytes());
            by_partition
                .entry((normalized.gateway_id, normalized.hour_bucket_ms()))
                .or_default()
                .push(normalized);
        }

        for ((_gw, _hour), mut part_rows) in by_partition {
            sort_contrib_rows(&mut part_rows);
            let seq = next_seq;
            next_seq += 1;
            let sealed = self.seal_part(seq, false, &part_rows)?;
            entries.push(sealed);
        }
        entries.sort_by_key(|e| (e.gateway_id, e.hour_bucket_ms, e.seq));

        let next_gen = current_gen.unwrap_or(0) + 1;
        let manifest = ColdManifest::new(next_gen, next_seq, entries, new_state, superseded);
        drop(current);
        self.store
            .commit_cas(expected_generation, &manifest, false)?;
        Ok(manifest)
    }

    /// COW-replaces or removes cold contributions for `session_id`s across affected partitions.
    /// Each `updates` batch supplies the complete replacement contributions for each touched
    /// `(gateway_id, hour_bucket_ms, session_id)` present in `updates`, while `remove_session_ids`
    /// removes all contributions for those `session_id`s across all retained partitions.
    #[allow(clippy::too_many_lines)]
    pub(crate) fn cow_replace(
        &self,
        expected_generation: Option<u64>,
        updates: &[ColdContribRow],
        remove_session_ids: &BTreeSet<String>,
        new_state: ContribArchiveState,
    ) -> io::Result<ColdManifest<ContribArchiveState>> {
        let current = self.store.pin_for_query()?;
        let current_manifest = current.as_ref().map(|s| &s.manifest);
        let current_gen = current_manifest.map(|m| m.generation);
        let expected_cur = expected_generation.filter(|&g| g > 0);
        if current_gen != expected_cur {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "contrib manifest CAS mismatch: expected {expected_cur:?}, found {current_gen:?}"
                ),
            ));
        }
        if let Some(prev) = current_manifest
            && new_state.retained_from_ms < prev.state.retained_from_ms
        {
            return Err(invalid_data(
                "contrib retained_from_ms must be monotonically non-decreasing",
            ));
        }

        let mut next_seq = current_manifest.map_or(1, |m| m.next_seq);
        let mut superseded = current_manifest
            .map(|m| m.superseded_sessions.clone())
            .unwrap_or_default();
        let existing_entries = current_manifest.map_or(&[][..], |m| m.entries.as_slice());

        let mut updates_by_partition: BTreeMap<(u64, i64), Vec<ColdContribRow>> = BTreeMap::new();
        let mut updated_ids_by_partition: BTreeMap<(u64, i64), BTreeSet<String>> = BTreeMap::new();
        for row in updates {
            row.validate()?;
            if row.minute_start_ms < new_state.retained_from_ms {
                continue;
            }
            let mut normalized = row.clone();
            normalized.session_key_hash = xxh3_64(row.session_id.as_bytes());
            let key = (normalized.gateway_id, normalized.hour_bucket_ms());
            updated_ids_by_partition
                .entry(key)
                .or_default()
                .insert(normalized.session_id.clone());
            updates_by_partition
                .entry(key)
                .or_default()
                .push(normalized);
        }

        let mut parts_by_partition: BTreeMap<(u64, i64), Vec<&ColdPartEntry>> = BTreeMap::new();
        for entry in existing_entries {
            if entry.time_bounds().1 < new_state.retained_from_ms {
                continue;
            }
            parts_by_partition
                .entry((entry.gateway_id, entry.hour_bucket_ms))
                .or_default()
                .push(entry);
        }

        let mut kept_entries = Vec::new();
        for ((gw, hour), parts) in parts_by_partition {
            let part_updates = updates_by_partition.remove(&(gw, hour));
            let part_updated_ids = updated_ids_by_partition
                .remove(&(gw, hour))
                .unwrap_or_default();
            let mut touched_ids: BTreeSet<String> = remove_session_ids.clone();
            touched_ids.extend(part_updated_ids.iter().cloned());

            let mut hit_parts = Vec::new();
            let mut untouched_parts = Vec::new();
            let mut total_hit_rows = 0usize;

            for entry in &parts {
                let mut part_hits = Vec::new();
                if !touched_ids.is_empty() {
                    let cidx_path = self.directory().join(&entry.index_filename);
                    let ColdPartStats::Contrib {
                        min_session_hash,
                        max_session_hash,
                        ..
                    } = entry.stats
                    else {
                        return Err(invalid_data("expected contrib stats"));
                    };
                    let mut index = None;
                    for id in &touched_ids {
                        let hash = xxh3_64(id.as_bytes());
                        if hash < min_session_hash || hash > max_session_hash {
                            continue;
                        }
                        let lookup = if let Some(lookup) = &mut index {
                            lookup
                        } else {
                            self.store.verify_index_cached(entry)?;
                            index.insert(CidxLookup::open(&cidx_path)?)
                        };
                        if !lookup.matches(hash)?.is_empty() {
                            part_hits.push(id.clone());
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
                if let Some(mut upds) = part_updates
                    && !upds.is_empty()
                {
                    sort_contrib_rows(&mut upds);
                    let seq = next_seq;
                    next_seq += 1;
                    let sealed = self.seal_part(seq, false, &upds)?;
                    kept_entries.push(sealed);
                }
                continue;
            }

            // Keep sparse corrections proportional to the replacement rows.
            // Admission reserves at most one additional old row per update.
            if total_hit_rows <= self.cow_threshold
                && part_updates
                    .as_ref()
                    .is_none_or(|rows| total_hit_rows <= rows.len())
            {
                hit_parts.sort_by_key(|(p, _)| p.seq);
                let mut retained_rows = Vec::new();
                for (part, _) in &hit_parts {
                    self.store.verify_data_cached(part)?;
                    for row in self.read_part_all(part)? {
                        if row.minute_start_ms < new_state.retained_from_ms {
                            continue;
                        }
                        if is_superseded(&superseded, gw, hour, &row.session_id, part.seq) {
                            continue;
                        }
                        if touched_ids.contains(&row.session_id) {
                            continue;
                        }
                        retained_rows.push(row);
                    }
                }
                if let Some(upds) = part_updates {
                    retained_rows.extend(upds);
                }
                if !retained_rows.is_empty() {
                    sort_contrib_rows(&mut retained_rows);
                    let seq = next_seq;
                    next_seq += 1;
                    for id in &part_updated_ids {
                        let k = superseded_key(gw, hour, id);
                        if superseded.get(&k).is_some_and(|&v| v > seq) {
                            superseded.insert(k, seq);
                        }
                    }
                    let sealed = self.seal_part(seq, false, &retained_rows)?;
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

                if let Some(mut upds) = part_updates
                    && !upds.is_empty()
                {
                    let delta_seq = next_seq;
                    next_seq += 1;
                    for (id, max_hit_seq) in &hit_id_max_seq {
                        let valid_from = if part_updated_ids.contains(id) {
                            delta_seq
                        } else {
                            max_hit_seq + 1
                        };
                        superseded
                            .entry(superseded_key(gw, hour, id))
                            .and_modify(|v| *v = (*v).max(valid_from))
                            .or_insert(valid_from);
                    }
                    sort_contrib_rows(&mut upds);
                    let sealed = self.seal_part(delta_seq, true, &upds)?;
                    kept_entries.push(sealed);
                } else {
                    for (id, max_hit_seq) in hit_id_max_seq {
                        let valid_from = max_hit_seq + 1;
                        superseded
                            .entry(superseded_key(gw, hour, &id))
                            .and_modify(|v| *v = (*v).max(valid_from))
                            .or_insert(valid_from);
                    }
                }
            }
        }

        for ((gw, hour), mut upds) in updates_by_partition {
            if upds.is_empty() {
                continue;
            }
            sort_contrib_rows(&mut upds);
            let seq = next_seq;
            next_seq += 1;
            for row in &upds {
                let k = superseded_key(gw, hour, &row.session_id);
                if superseded.get(&k).is_some_and(|&v| v > seq) {
                    superseded.insert(k, seq);
                }
            }
            let sealed = self.seal_part(seq, false, &upds)?;
            kept_entries.push(sealed);
        }

        kept_entries.sort_by_key(|e| (e.gateway_id, e.hour_bucket_ms, e.seq));

        let next_gen = current_gen.unwrap_or(0) + 1;
        let manifest = ColdManifest::new(next_gen, next_seq, kept_entries, new_state, superseded);
        drop(current);
        self.store
            .commit_cas(expected_generation, &manifest, false)?;
        Ok(manifest)
    }

    #[cfg(test)]
    pub(crate) fn apply_retention(
        &self,
        expected_generation: Option<u64>,
        new_retained_from_ms: i64,
        through: Option<u64>,
    ) -> io::Result<ColdManifest<ContribArchiveState>> {
        let current = self.store.pin_for_query()?;
        let current_manifest = current.as_ref().map(|s| &s.manifest);
        let prev_retained = current_manifest.map_or(0, |m| m.state.retained_from_ms);
        let retained_from_ms = prev_retained.max(new_retained_from_ms.max(0));
        let next_gen = current_manifest.map_or(1, |m| m.generation + 1);
        let next_seq = current_manifest.map_or(1, |m| m.next_seq);
        let checkpoint = current_manifest.and_then(|m| m.state.checkpoint);
        let superseded = current_manifest
            .map(|m| m.superseded_sessions.clone())
            .unwrap_or_default();

        let kept_entries: Vec<ColdPartEntry> = current_manifest
            .map(|m| {
                m.entries
                    .iter()
                    .filter(|entry| entry.time_bounds().1 >= retained_from_ms)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();

        let state = ContribArchiveState {
            retained_from_ms,
            through: through.or_else(|| current_manifest.and_then(|m| m.state.through)),
            checkpoint,
        };
        let manifest = ColdManifest::new(next_gen, next_seq, kept_entries, state, superseded);
        drop(current);
        self.store
            .commit_cas(expected_generation, &manifest, false)?;
        self.store.reclaim(1, &[])?;
        Ok(manifest)
    }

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
                let (selected, full_partition) = select_compaction_batch(&parts)?;
                Some((key, parts.len(), selected, full_partition))
            })
            .max_by(|(key_a, total_a, sel_a, _), (key_b, total_b, sel_b, _)| {
                sel_a
                    .len()
                    .cmp(&sel_b.len())
                    .then_with(|| total_a.cmp(total_b))
                    .then_with(|| key_b.cmp(key_a))
            });
        let Some(((gw, hour), _, mut parts, full_partition)) = target else {
            return Ok(false);
        };
        parts.sort_by_key(|p| p.seq);
        let selected_seqs: BTreeSet<u64> = parts.iter().map(|p| p.seq).collect();

        let mut merged = Vec::new();
        for part in &parts {
            self.store.verify_entry_cached(part)?;
            for row in self.read_part_all(part)? {
                if row.minute_start_ms < manifest.state.retained_from_ms {
                    continue;
                }
                if is_superseded(
                    &manifest.superseded_sessions,
                    gw,
                    hour,
                    &row.session_id,
                    part.seq,
                ) {
                    continue;
                }
                merged.push(row);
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
        let mut next_superseded = manifest.superseded_sessions.clone();
        if full_partition {
            let prefix = format!("{gw}:{hour}:");
            next_superseded.retain(|k, _| !k.starts_with(&prefix));
        }

        if !merged.is_empty() {
            sort_contrib_rows(&mut merged);
            let seq = next_seq;
            next_seq += 1;
            let sealed = self.seal_part(seq, false, &merged)?;
            next_entries.push(sealed);
        }
        next_entries.sort_by_key(|e| (e.gateway_id, e.hour_bucket_ms, e.seq));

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

    /// Pulls back all cold contributions for `session_id` with
    /// `minute_start_ms >= min_minute_ms` together with the pinned manifest
    /// generation and archive state for CAS COW replacement.
    pub(crate) fn load_session_buckets(
        &self,
        session_id: &str,
        min_minute_ms: i64,
    ) -> io::Result<Option<SessionColdBuckets>> {
        #[cfg(test)]
        self.lookups
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let Some(snapshot) = self.store.pin_for_query()? else {
            return Ok(None);
        };
        let rows = Self::pull_in_snapshot(
            self.directory(),
            &self.store,
            &snapshot,
            session_id,
            Some(min_minute_ms),
            |id| xxh3_64(id.as_bytes()),
        )?;
        if rows.is_empty() {
            return Ok(None);
        }
        Ok(Some(SessionColdBuckets {
            generation: snapshot.generation(),
            state: snapshot.manifest.state,
            rows,
        }))
    }

    /// Pulls back all cold contributions for `session_id` (filtered by `retained_from_ms` and
    /// optional `min_minute_ms`) using `.cidx` lookup and exact `session_id` filtering.
    #[cfg(test)]
    pub(crate) fn pull_session_contributions(
        &self,
        session_id: &str,
        min_minute_ms: Option<i64>,
    ) -> io::Result<Vec<ColdContribRow>> {
        let Some(snapshot) = self.store.pin_for_query()? else {
            return Ok(Vec::new());
        };
        Self::pull_in_snapshot(
            self.directory(),
            &self.store,
            &snapshot,
            session_id,
            min_minute_ms,
            |id| xxh3_64(id.as_bytes()),
        )
    }

    pub(crate) fn pull_in_snapshot(
        dir: &Path,
        store: &ColdManifestStore<ContribArchiveState>,
        snapshot: &ColdQuerySnapshot<ContribArchiveState>,
        session_id: &str,
        min_minute_ms: Option<i64>,
        hasher: impl Fn(&str) -> u64,
    ) -> io::Result<Vec<ColdContribRow>> {
        let manifest = &snapshot.manifest;
        let effective_min = min_minute_ms
            .unwrap_or(i64::MIN)
            .max(manifest.state.retained_from_ms);
        let target_hash = hasher(session_id);

        let mut result = Vec::new();
        for entry in &manifest.entries {
            let ColdPartStats::Contrib {
                min_session_hash,
                max_session_hash,
                max_minute_ms,
                ..
            } = entry.stats
            else {
                return Err(invalid_data("expected contrib stats"));
            };
            if target_hash < min_session_hash
                || target_hash > max_session_hash
                || max_minute_ms < effective_min
            {
                continue;
            }
            if is_superseded(
                &manifest.superseded_sessions,
                entry.gateway_id,
                entry.hour_bucket_ms,
                session_id,
                entry.seq,
            ) {
                continue;
            }
            store.verify_index_cached(entry)?;
            let cidx_path = dir.join(&entry.index_filename);
            let slices = lookup_in_cidx(&cidx_path, target_hash).inspect_err(|_| {
                let _ = store.invalidate_and_verify(entry);
            })?;
            if slices.is_empty() {
                continue;
            }
            store.verify_data_cached(entry)?;
            let part_path = dir.join(&entry.filename);
            for (rg, offset, count) in slices {
                let rows = read_contrib_slice(&part_path, rg, offset, count).inspect_err(|_| {
                    let _ = store.invalidate_and_verify(entry);
                })?;
                for row in rows {
                    if row.session_id == session_id && row.minute_start_ms >= effective_min {
                        result.push(row);
                    }
                }
            }
        }
        sort_contrib_rows(&mut result);
        Ok(result)
    }

    pub(crate) fn visit_dict_refs(&self, mut visit: impl FnMut(&ColdDictRefs)) -> io::Result<()> {
        let Some(snapshot) = self.store.pin_for_query()? else {
            return Ok(());
        };
        for entry in &snapshot.manifest.entries {
            self.store.verify_entry_cached(entry)?;
            if let Some(refs) = &entry.dict_refs {
                refs.validate(ArchiveKind::Contrib)?;
                visit(refs);
            } else {
                let rows = self.read_part_all(entry)?;
                let refs = compute_contrib_dict_refs(&rows);
                visit(&refs);
            }
        }
        Ok(())
    }

    pub(crate) fn seal_part(
        &self,
        seq: u64,
        is_cow_delta: bool,
        rows: &[ColdContribRow],
    ) -> io::Result<ColdPartEntry> {
        let entry =
            seal_contrib_part_with_hasher(self.directory(), seq, is_cow_delta, rows, |id| {
                xxh3_64(id.as_bytes())
            })?;
        self.store.record_sealed(&entry)?;
        Ok(entry)
    }

    pub(crate) fn read_part_all(&self, entry: &ColdPartEntry) -> io::Result<Vec<ColdContribRow>> {
        let path = self.directory().join(&entry.filename);
        let result = read_all_contrib_rows(&path).and_then(|rows| {
            if rows.len() as u64 != entry.row_count {
                return Err(invalid_data(format!(
                    "contrib part row_count mismatch for {}",
                    entry.filename
                )));
            }
            if let Some(expected) = &entry.dict_refs
                && compute_contrib_dict_refs(&rows) != *expected
            {
                return Err(invalid_data(format!(
                    "contrib part dict_refs disagree with manifest for {}",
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

fn list_contrib_manifests(dir: &Path) -> io::Result<BTreeMap<u64, PathBuf>> {
    let mut manifests = BTreeMap::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if let Some(generation) = name
            .strip_prefix("manifest-")
            .and_then(|rest| rest.strip_suffix(".json"))
            .and_then(|num| num.parse::<u64>().ok())
            .filter(|generation| name == format!("manifest-{generation}.json"))
        {
            manifests.insert(generation, entry.path());
        }
    }
    Ok(manifests)
}

fn select_compaction_batch(parts: &[ColdPartEntry]) -> Option<(Vec<ColdPartEntry>, bool)> {
    let has_delta = parts.iter().any(|p| p.is_cow_delta);
    let total_rows: u64 = parts.iter().map(|p| p.row_count).sum();
    if (parts.len() > 1 || has_delta) && total_rows <= MAX_COMPACTION_WORKING_SET_ROWS {
        return Some((parts.to_vec(), true));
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
    if selected.len() > 1 || (selected.len() == 1 && selected[0].is_cow_delta) {
        let full_partition = selected.len() == parts.len();
        return Some((selected, full_partition));
    }
    None
}

fn superseded_key(gateway_id: u64, hour_bucket_ms: i64, session_id: &str) -> String {
    format!("{gateway_id}:{hour_bucket_ms}:{session_id}")
}

pub(crate) fn is_superseded(
    map: &BTreeMap<String, u64>,
    gateway_id: u64,
    hour_bucket_ms: i64,
    session_id: &str,
    part_seq: u64,
) -> bool {
    map.get(&superseded_key(gateway_id, hour_bucket_ms, session_id))
        .is_some_and(|&min_seq| part_seq < min_seq)
}

pub(crate) fn sort_contrib_rows(rows: &mut [ColdContribRow]) {
    rows.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
}

#[must_use]
pub(crate) fn compute_contrib_dict_refs(rows: &[ColdContribRow]) -> ColdDictRefs {
    let cap = rows.len().min(4_096);
    let mut device_ids = Vec::with_capacity(cap);
    let mut application_ids = Vec::with_capacity(cap);
    let mut category_ids = Vec::with_capacity(cap);
    let mut organization_ids = Vec::with_capacity(cap);
    let mut protocol_ids = Vec::with_capacity(cap);
    let mut domain_ids = Vec::with_capacity(cap);
    let mut remote_ip_ids = Vec::with_capacity(cap);

    for row in rows {
        device_ids.push(row.device_id);
        application_ids.push(row.application_id);
        category_ids.push(row.category_id);
        organization_ids.push(row.organization_id);
        protocol_ids.push(row.protocol_id);
        domain_ids.push(row.domain_id);
        remote_ip_ids.push(row.remote_ip_id);
    }

    for vec in [
        &mut device_ids,
        &mut application_ids,
        &mut category_ids,
        &mut organization_ids,
        &mut protocol_ids,
        &mut domain_ids,
        &mut remote_ip_ids,
    ] {
        vec.sort_unstable();
        vec.dedup();
    }

    ColdDictRefs {
        device_ids,
        application_ids,
        category_ids,
        organization_ids,
        protocol_ids,
        domain_ids,
        remote_ip_ids,
        policy_boot_ids: Vec::new(),
        policy_flow_ids: Vec::new(),
    }
}

#[allow(clippy::too_many_lines)]
fn contrib_writer_properties() -> WriterProperties {
    static PROPERTIES: std::sync::OnceLock<WriterProperties> = std::sync::OnceLock::new();
    PROPERTIES
        .get_or_init(|| {
            let mut builder = WriterProperties::builder()
                .set_compression(Compression::ZSTD(
                    ZstdLevel::try_new(1).expect("static zstd level is valid"),
                ))
                .set_max_row_group_row_count(Some(CONTRIB_ROW_GROUP_ROWS))
                .set_statistics_enabled(EnabledStatistics::Page)
                .set_column_statistics_enabled(
                    ColumnPath::from("session_key_hash"),
                    EnabledStatistics::Page,
                )
                .set_column_statistics_enabled(
                    ColumnPath::from("minute_start_ms"),
                    EnabledStatistics::Page,
                );
            for column in [
                "session_key_hash",
                "session_id",
                "min_event_at_ms",
                "max_event_at_ms",
                "upload_bytes",
                "download_bytes",
                "packets",
                "flow_count",
            ] {
                builder = builder.set_column_dictionary_enabled(ColumnPath::from(column), false);
            }
            builder.build()
        })
        .clone()
}

pub(crate) fn seal_contrib_part_with_hasher(
    dir: &Path,
    seq: u64,
    is_cow_delta: bool,
    rows: &[ColdContribRow],
    hasher: impl Fn(&str) -> u64,
) -> io::Result<ColdPartEntry> {
    if rows.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cannot seal empty contrib part",
        ));
    }
    let gateway_id = rows[0].gateway_id;
    let hour_bucket_ms = rows[0].hour_bucket_ms();
    let mut min_hash = rows[0].session_key_hash;
    let mut max_hash = rows[0].session_key_hash;
    let mut min_minute = rows[0].minute_start_ms;
    let mut max_minute = rows[0].minute_start_ms;

    for (idx, row) in rows.iter().enumerate() {
        row.validate()?;
        let expected_hash = hasher(&row.session_id);
        if row.session_key_hash != expected_hash {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "contrib row session_key_hash disagrees with session_id hash",
            ));
        }
        if row.gateway_id != gateway_id || row.hour_bucket_ms() != hour_bucket_ms {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "contrib rows must belong to one (gateway_id, hour_bucket_ms) partition",
            ));
        }
        if idx > 0 {
            let prev = &rows[idx - 1];
            if (prev.session_key_hash, prev.minute_start_ms)
                > (row.session_key_hash, row.minute_start_ms)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "contrib rows must be sorted by (session_key_hash, minute_start_ms)",
                ));
            }
        }
        min_hash = min_hash.min(row.session_key_hash);
        max_hash = max_hash.max(row.session_key_hash);
        min_minute = min_minute.min(row.minute_start_ms);
        max_minute = max_minute.max(row.minute_start_ms);
    }

    let row_count = rows.len() as u64;
    let filename = ColdPartEntry::part_filename(
        ArchiveKind::Contrib,
        gateway_id,
        hour_bucket_ms,
        seq,
        is_cow_delta,
    );
    let index_filename = ColdPartEntry::sidecar_filename(
        ArchiveKind::Contrib,
        gateway_id,
        hour_bucket_ms,
        seq,
        is_cow_delta,
    );
    let part_path = dir.join(&filename);
    let part_temp = dir.join(format!("{filename}.tmp"));
    let cidx_path = dir.join(&index_filename);
    let cidx_temp = dir.join(format!("{index_filename}.tmp"));

    let _lock = lock_exclusive(dir, ArchiveKind::Contrib)?;
    let directory = File::open(dir)?;

    let mut file = File::create(&part_temp)?;
    let mut batches = rows.chunks(CONTRIB_BATCH_ROWS).map(contrib_batch);
    let first_batch = batches.next().expect("non-empty rows")?;
    let schema = first_batch.schema();
    let props = contrib_writer_properties();
    let mut writer = ArrowWriter::try_new(&mut file, Arc::clone(&schema), Some(props))
        .map_err(io::Error::other)?;
    writer.write(&first_batch).map_err(io::Error::other)?;
    drop(first_batch);
    for batch in batches {
        writer.write(&batch?).map_err(io::Error::other)?;
    }
    writer.close().map_err(io::Error::other)?;
    crate::sync_all(&file)?;
    drop(file);

    let reader = ParquetRecordBatchReaderBuilder::try_new(File::open(&part_temp)?)
        .map_err(io::Error::other)?;
    let footer_rows = reader.metadata().file_metadata().num_rows();
    if u64::try_from(footer_rows) != Ok(row_count) || *reader.schema() != schema {
        let _ = fs::remove_file(&part_temp);
        return Err(invalid_data(
            "staged contrib Parquet footer disagrees with schema or row count",
        ));
    }

    let rg_sizes: Vec<usize> = reader
        .metadata()
        .row_groups()
        .iter()
        .map(|rg| usize::try_from(rg.num_rows()).map_err(invalid_data))
        .collect::<io::Result<Vec<_>>>()?;
    if rg_sizes.iter().sum::<usize>() != rows.len() {
        let _ = fs::remove_file(&part_temp);
        return Err(invalid_data(
            "staged contrib Parquet row group row sum disagrees with input",
        ));
    }

    write_cidx_temp(&cidx_temp, rows, &rg_sizes)?;

    let (size_bytes, sha256) = fingerprint(&part_temp)?;
    let (index_size_bytes, index_sha256) = fingerprint(&cidx_temp)?;

    finalize_temp_file(&part_temp, &part_path, size_bytes, &sha256)?;
    finalize_temp_file(&cidx_temp, &cidx_path, index_size_bytes, &index_sha256)?;
    crate::sync_all(&directory)?;

    let dict_refs = compute_contrib_dict_refs(rows);

    Ok(ColdPartEntry {
        gateway_id,
        hour_bucket_ms,
        seq,
        is_cow_delta,
        filename,
        row_count,
        size_bytes,
        sha256,
        index_filename,
        index_size_bytes,
        index_sha256,
        stats: ColdPartStats::Contrib {
            min_session_hash: min_hash,
            max_session_hash: max_hash,
            min_minute_ms: min_minute,
            max_minute_ms: max_minute,
        },
        dict_refs: Some(dict_refs),
    })
}

fn write_cidx_temp(
    temp_path: &Path,
    rows: &[ColdContribRow],
    rg_sizes: &[usize],
) -> io::Result<()> {
    struct CidxEntry {
        hash: u64,
        row_group: u32,
        row_offset: u32,
        row_count: u32,
    }

    let mut entries: Vec<CidxEntry> = Vec::new();
    let mut hashes: Vec<u64> = Vec::new();
    let mut row_idx = 0usize;
    for (rg_idx, &rg_len) in rg_sizes.iter().enumerate() {
        let row_group = u32::try_from(rg_idx).map_err(invalid_data)?;
        let mut offset = 0usize;
        while offset < rg_len {
            let h = rows[row_idx + offset].session_key_hash;
            let start = offset;
            while offset < rg_len && rows[row_idx + offset].session_key_hash == h {
                offset += 1;
            }
            if hashes.last().copied() != Some(h) {
                hashes.push(h);
            }
            entries.push(CidxEntry {
                hash: h,
                row_group,
                row_offset: u32::try_from(start).map_err(invalid_data)?,
                row_count: u32::try_from(offset - start).map_err(invalid_data)?,
            });
        }
        row_idx += rg_len;
    }

    let bloom = BloomFilter::build(&hashes);
    let entry_count = u32::try_from(entries.len()).map_err(invalid_data)?;
    let bloom_bytes = u32::try_from(bloom.bits.len()).map_err(invalid_data)?;

    let file = File::create(temp_path)?;
    {
        let mut writer = BufWriter::new(&file);
        writer.write_all(&CIDX_MAGIC)?;
        writer.write_all(&CIDX_VERSION.to_le_bytes())?;
        writer.write_all(&entry_count.to_le_bytes())?;
        writer.write_all(&bloom_bytes.to_le_bytes())?;
        writer.write_all(&bloom.k.to_le_bytes())?;
        writer.write_all(&0u32.to_le_bytes())?;
        writer.write_all(&bloom.bits)?;
        for e in entries {
            writer.write_all(&e.hash.to_le_bytes())?;
            writer.write_all(&e.row_group.to_le_bytes())?;
            writer.write_all(&e.row_offset.to_le_bytes())?;
            writer.write_all(&e.row_count.to_le_bytes())?;
        }
        writer.flush()?;
    }
    crate::sync_all(&file)
}

struct CidxHeader {
    entry_count: u32,
    bloom_bytes: u32,
    bloom_k: u32,
}

fn read_cidx_header(file: &mut File) -> io::Result<CidxHeader> {
    let file_len = file.metadata()?.len();
    if file_len < CIDX_HEADER_BYTES as u64 {
        return Err(invalid_data("truncated cidx header"));
    }
    let mut hdr = [0u8; CIDX_HEADER_BYTES];
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut hdr)?;
    if hdr[0..4] != CIDX_MAGIC {
        return Err(invalid_data("invalid cidx magic"));
    }
    let version = u32::from_le_bytes(hdr[4..8].try_into().expect("4"));
    if version != CIDX_VERSION {
        return Err(invalid_data(format!("unsupported cidx version: {version}")));
    }
    let entry_count = u32::from_le_bytes(hdr[8..12].try_into().expect("4"));
    let bloom_bytes = u32::from_le_bytes(hdr[12..16].try_into().expect("4"));
    let bloom_k = u32::from_le_bytes(hdr[16..20].try_into().expect("4"));

    let expected_len = (CIDX_HEADER_BYTES as u64)
        .checked_add(u64::from(bloom_bytes))
        .and_then(|v| v.checked_add(u64::from(entry_count) * (CIDX_ENTRY_BYTES as u64)))
        .ok_or_else(|| invalid_data("cidx size overflow"))?;
    if file_len != expected_len {
        return Err(invalid_data(format!(
            "cidx length mismatch: expected {expected_len}, got {file_len}"
        )));
    }
    Ok(CidxHeader {
        entry_count,
        bloom_bytes,
        bloom_k,
    })
}

fn decode_cidx_entry(buf: &[u8; CIDX_ENTRY_BYTES]) -> (u64, u32, u32, u32) {
    let hash = u64::from_le_bytes(buf[0..8].try_into().expect("8"));
    let row_group = u32::from_le_bytes(buf[8..12].try_into().expect("4"));
    let row_offset = u32::from_le_bytes(buf[12..16].try_into().expect("4"));
    let row_count = u32::from_le_bytes(buf[16..20].try_into().expect("4"));
    (hash, row_group, row_offset, row_count)
}

pub(crate) fn validate_cidx_file(path: &Path, entry: &ColdPartEntry) -> io::Result<()> {
    let mut file = File::open(path)?;
    let hdr = read_cidx_header(&mut file)?;
    let entries_offset = (CIDX_HEADER_BYTES as u64) + u64::from(hdr.bloom_bytes);
    file.seek(SeekFrom::Start(entries_offset))?;
    let mut raw = vec![0u8; (hdr.entry_count as usize) * CIDX_ENTRY_BYTES];
    file.read_exact(&mut raw)?;

    let mut total_rows = 0u64;
    let mut prev: Option<(u64, u32, u32)> = None;
    for chunk in raw.chunks_exact(CIDX_ENTRY_BYTES) {
        let buf: &[u8; CIDX_ENTRY_BYTES] = chunk.try_into().expect("20");
        let (hash, rg, offset, count) = decode_cidx_entry(buf);
        if count == 0 {
            return Err(invalid_data("cidx entry has zero row_count"));
        }
        if let Some((ph, prg, prg_end)) = prev {
            if (ph, prg) > (hash, rg) || (prg == rg && offset < prg_end) {
                return Err(invalid_data("cidx entries are not sorted or overlap"));
            }
        }
        prev = Some((hash, rg, offset.saturating_add(count)));
        total_rows += u64::from(count);
    }
    if total_rows != entry.row_count {
        return Err(invalid_data(format!(
            "cidx total row_count {total_rows} != manifest row_count {}",
            entry.row_count
        )));
    }
    Ok(())
}

/// Binary searches `.cidx` on disk for `target_hash` and returns all
/// `(row_group, row_offset, row_count)` runs matching `target_hash`.
pub(crate) fn lookup_in_cidx(
    path: &Path,
    target_hash: u64,
) -> io::Result<Vec<(usize, usize, usize)>> {
    CidxLookup::open(path)?.matches(target_hash)
}

pub(crate) struct CidxLookup {
    file: File,
    header: CidxHeader,
    bloom: Vec<u8>,
}

impl CidxLookup {
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        let mut file = File::open(path)?;
        let hdr = read_cidx_header(&mut file)?;
        let mut bloom = vec![0u8; hdr.bloom_bytes as usize];
        file.read_exact(&mut bloom)?;
        Ok(Self {
            file,
            header: hdr,
            bloom,
        })
    }

    fn read_entry(&mut self, idx: u32) -> io::Result<(u64, u32, u32, u32)> {
        let entries_start = (CIDX_HEADER_BYTES as u64) + u64::from(self.header.bloom_bytes);
        self.file.seek(SeekFrom::Start(
            entries_start + u64::from(idx) * (CIDX_ENTRY_BYTES as u64),
        ))?;
        let mut buf = [0u8; CIDX_ENTRY_BYTES];
        self.file.read_exact(&mut buf)?;
        Ok(decode_cidx_entry(&buf))
    }

    fn lower_bound(&mut self, target_hash: u64) -> io::Result<u32> {
        let mut lo = 0;
        let mut hi = self.header.entry_count;
        if !BloomFilter::may_contain(&self.bloom, self.header.bloom_k, target_hash) {
            return Ok(hi);
        }
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let (hash, _, _, _) = self.read_entry(mid)?;
            if hash < target_hash {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        Ok(lo)
    }

    pub(crate) fn matches(&mut self, target_hash: u64) -> io::Result<Vec<(usize, usize, usize)>> {
        let mut out = Vec::new();
        let mut idx = self.lower_bound(target_hash)?;
        while idx < self.header.entry_count {
            let (hash, rg, offset, count) = self.read_entry(idx)?;
            if hash != target_hash {
                break;
            }
            out.push((rg as usize, offset as usize, count as usize));
            idx += 1;
        }
        Ok(out)
    }
}

pub(crate) fn contrib_batch(rows: &[ColdContribRow]) -> io::Result<RecordBatch> {
    macro_rules! col {
        ($name:expr, $array:ident, |$r:ident| $val:expr) => {
            (
                $name,
                Arc::new($array::from_iter_values(rows.iter().map(|$r| $val))) as ArrayRef,
                false,
            )
        };
    }
    RecordBatch::try_from_iter_with_nullable([
        col!("session_key_hash", UInt64Array, |r| r.session_key_hash),
        col!("session_id", StringArray, |r| r.session_id.as_str()),
        col!("minute_start_ms", Int64Array, |r| r.minute_start_ms),
        col!("min_event_at_ms", Int64Array, |r| r.min_event_at_ms),
        col!("max_event_at_ms", Int64Array, |r| r.max_event_at_ms),
        col!("gateway_id", UInt64Array, |r| r.gateway_id),
        col!("scope", UInt8Array, |r| r.scope),
        col!("direction", UInt8Array, |r| r.direction),
        col!("protocol", UInt8Array, |r| r.protocol),
        col!("ip_version", UInt8Array, |r| r.ip_version),
        col!("device_id", UInt64Array, |r| r.device_id),
        col!("application_id", UInt64Array, |r| r.application_id),
        col!("category_id", UInt64Array, |r| r.category_id),
        col!("organization_id", UInt64Array, |r| r.organization_id),
        col!("protocol_id", UInt64Array, |r| r.protocol_id),
        col!("domain_id", UInt64Array, |r| r.domain_id),
        col!("remote_ip_id", UInt64Array, |r| r.remote_ip_id),
        col!("upload_bytes", UInt64Array, |r| r.upload_bytes),
        col!("download_bytes", UInt64Array, |r| r.download_bytes),
        col!("packets", UInt64Array, |r| r.packets),
        col!("flow_count", UInt64Array, |r| r.flow_count),
        col!("traffic_role", UInt8Array, |r| r.traffic_role),
        col!("transport", UInt8Array, |r| r.transport),
        (
            "insight_tracked",
            Arc::new(BooleanArray::from(
                rows.iter().map(|r| r.insight_tracked).collect::<Vec<_>>(),
            )) as ArrayRef,
            false,
        ),
        col!("contrib_version", UInt32Array, |r| r.contrib_version),
    ])
    .map_err(io::Error::other)
}

fn read_contrib_slice(
    path: &Path,
    row_group: usize,
    row_offset: usize,
    row_count: usize,
) -> io::Result<Vec<ColdContribRow>> {
    let builder =
        ParquetRecordBatchReaderBuilder::try_new(File::open(path)?).map_err(io::Error::other)?;
    if row_group >= builder.metadata().num_row_groups() {
        return Err(invalid_data("cidx row_group out of range"));
    }
    let reader = builder
        .with_row_groups(vec![row_group])
        .with_offset(row_offset)
        .with_limit(row_count)
        .build()
        .map_err(io::Error::other)?;
    let mut rows = Vec::with_capacity(row_count);
    for batch in reader {
        let batch = batch.map_err(io::Error::other)?;
        for row in 0..batch.num_rows() {
            rows.push(decode_contrib_row(&batch, row)?);
        }
    }
    if rows.len() != row_count {
        return Err(invalid_data(
            "cidx slice read returned fewer rows than expected",
        ));
    }
    Ok(rows)
}

fn read_all_contrib_rows(path: &Path) -> io::Result<Vec<ColdContribRow>> {
    let reader = ParquetRecordBatchReaderBuilder::try_new(File::open(path)?)
        .and_then(ParquetRecordBatchReaderBuilder::build)
        .map_err(io::Error::other)?;
    let mut rows = Vec::new();
    for batch in reader {
        let batch = batch.map_err(io::Error::other)?;
        for row in 0..batch.num_rows() {
            rows.push(decode_contrib_row(&batch, row)?);
        }
    }
    Ok(rows)
}

pub(crate) fn decode_contrib_row(batch: &RecordBatch, row: usize) -> io::Result<ColdContribRow> {
    macro_rules! req {
        ($name:expr, $array:ident) => {
            batch
                .column_by_name($name)
                .and_then(|c| c.as_any().downcast_ref::<$array>())
                .filter(|c| !c.is_null(row))
                .ok_or_else(|| invalid_data(concat!("invalid contrib Parquet column: ", $name)))?
                .value(row)
        };
    }

    let decoded = ColdContribRow {
        session_key_hash: req!("session_key_hash", UInt64Array),
        session_id: req!("session_id", StringArray).to_owned(),
        minute_start_ms: req!("minute_start_ms", Int64Array),
        min_event_at_ms: req!("min_event_at_ms", Int64Array),
        max_event_at_ms: req!("max_event_at_ms", Int64Array),
        gateway_id: req!("gateway_id", UInt64Array),
        scope: req!("scope", UInt8Array),
        direction: req!("direction", UInt8Array),
        protocol: req!("protocol", UInt8Array),
        ip_version: req!("ip_version", UInt8Array),
        device_id: req!("device_id", UInt64Array),
        application_id: req!("application_id", UInt64Array),
        category_id: req!("category_id", UInt64Array),
        organization_id: req!("organization_id", UInt64Array),
        protocol_id: req!("protocol_id", UInt64Array),
        domain_id: req!("domain_id", UInt64Array),
        remote_ip_id: req!("remote_ip_id", UInt64Array),
        upload_bytes: req!("upload_bytes", UInt64Array),
        download_bytes: req!("download_bytes", UInt64Array),
        packets: req!("packets", UInt64Array),
        flow_count: req!("flow_count", UInt64Array),
        traffic_role: req!("traffic_role", UInt8Array),
        transport: req!("transport", UInt8Array),
        insight_tracked: req!("insight_tracked", BooleanArray),
        contrib_version: req!("contrib_version", UInt32Array),
    };
    decoded.validate()?;
    Ok(decoded)
}
