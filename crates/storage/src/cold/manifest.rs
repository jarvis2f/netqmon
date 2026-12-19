//! Independent COW manifest, locking, CAS, pinning, two-phase reclaim, and
//! startup integrity verification for cold session and contribution archives.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use fs2::FileExt;
use hashlink::LinkedHashMap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub(crate) const HOUR_MS: i64 = 3_600_000;
const VERIFIED_FILE_CACHE_CAPACITY: usize = 32_768;
const UNKNOWN_GENERATION: u64 = u64::MAX;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum GenerationHint {
    Known(u64),
    Unknown,
}

impl GenerationHint {
    fn from_raw(value: u64) -> Self {
        if value == UNKNOWN_GENERATION {
            Self::Unknown
        } else {
            Self::Known(value)
        }
    }
}

#[must_use]
pub(crate) fn hour_floor(ts_ms: i64) -> i64 {
    ts_ms - ts_ms.rem_euclid(HOUR_MS)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ArchiveKind {
    Sessions,
    Contrib,
}

impl ArchiveKind {
    #[must_use]
    pub(crate) const fn dir_name(self) -> &'static str {
        match self {
            Self::Sessions => "sessions-archive",
            Self::Contrib => "contrib-archive",
        }
    }

    #[must_use]
    pub(crate) const fn lock_name(self) -> &'static str {
        match self {
            Self::Sessions => ".sessions.lock",
            Self::Contrib => ".contrib.lock",
        }
    }

    #[must_use]
    pub(crate) const fn part_prefix(self) -> &'static str {
        match self {
            Self::Sessions => "spart-",
            Self::Contrib => "cpart-",
        }
    }

    #[must_use]
    pub(crate) const fn index_prefix(self) -> &'static str {
        match self {
            Self::Sessions => "sidx-",
            Self::Contrib => "cidx-",
        }
    }
}

pub(crate) trait ColdState:
    Clone + std::fmt::Debug + Eq + PartialEq + Serialize + for<'de> Deserialize<'de>
{
    fn kind() -> ArchiveKind;
    fn retained_from_ms(&self) -> i64;
    fn validate(&self) -> io::Result<()>;
    fn validate_sidecar(path: &Path, entry: &ColdPartEntry) -> io::Result<()>;
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct SessionArchiveState {
    pub sessions_retained_from_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub through: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<u64>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct ContribArchiveState {
    pub retained_from_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub through: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<u64>,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[allow(clippy::struct_field_names)]
pub(crate) struct ColdDictRefs {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub device_ids: Vec<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub application_ids: Vec<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub category_ids: Vec<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub organization_ids: Vec<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protocol_ids: Vec<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domain_ids: Vec<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_ip_ids: Vec<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policy_boot_ids: Vec<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policy_flow_ids: Vec<u64>,
}

impl ColdDictRefs {
    pub(crate) fn validate(&self, kind: ArchiveKind) -> io::Result<()> {
        let lists: &[(&[u64], bool)] = match kind {
            ArchiveKind::Sessions => &[
                (&self.device_ids, true),
                (&self.application_ids, true),
                (&self.category_ids, true),
                (&self.organization_ids, true),
                (&self.protocol_ids, true),
                (&self.domain_ids, true),
                (&self.remote_ip_ids, false),
                (&self.policy_boot_ids, false),
                (&self.policy_flow_ids, false),
            ],
            ArchiveKind::Contrib => &[
                (&self.device_ids, true),
                (&self.application_ids, true),
                (&self.category_ids, true),
                (&self.organization_ids, true),
                (&self.protocol_ids, true),
                (&self.domain_ids, true),
                (&self.remote_ip_ids, true),
                (&self.policy_boot_ids, false),
                (&self.policy_flow_ids, false),
            ],
        };
        for &(list, required) in lists {
            if (required && list.is_empty()) || list.windows(2).any(|pair| pair[0] >= pair[1]) {
                return Err(invalid_data("invalid cold part dict_refs"));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum ColdPartStats {
    Sessions {
        min_started_at_ms: i64,
        max_started_at_ms: i64,
        min_last_seen_ms: i64,
        max_last_seen_ms: i64,
    },
    Contrib {
        min_session_hash: u64,
        max_session_hash: u64,
        min_minute_ms: i64,
        max_minute_ms: i64,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct ColdPartEntry {
    pub gateway_id: u64,
    pub hour_bucket_ms: i64,
    pub seq: u64,
    #[serde(default)]
    pub is_cow_delta: bool,
    pub filename: String,
    pub row_count: u64,
    pub size_bytes: u64,
    pub sha256: String,
    pub index_filename: String,
    pub index_size_bytes: u64,
    pub index_sha256: String,
    pub stats: ColdPartStats,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dict_refs: Option<ColdDictRefs>,
}

impl ColdPartEntry {
    #[must_use]
    pub(crate) fn part_filename(
        kind: ArchiveKind,
        gateway_id: u64,
        hour_bucket_ms: i64,
        seq: u64,
        is_cow_delta: bool,
    ) -> String {
        let prefix = kind.part_prefix();
        if is_cow_delta {
            format!("{prefix}{gateway_id}-{hour_bucket_ms}-cow-{seq}.parquet")
        } else {
            format!("{prefix}{gateway_id}-{hour_bucket_ms}-{seq}.parquet")
        }
    }

    #[must_use]
    pub(crate) fn sidecar_filename(
        kind: ArchiveKind,
        gateway_id: u64,
        hour_bucket_ms: i64,
        seq: u64,
        is_cow_delta: bool,
    ) -> String {
        let prefix = kind.index_prefix();
        if is_cow_delta {
            format!("{prefix}{gateway_id}-{hour_bucket_ms}-cow-{seq}.bin")
        } else {
            format!("{prefix}{gateway_id}-{hour_bucket_ms}-{seq}.bin")
        }
    }

    #[must_use]
    pub(crate) fn time_bounds(&self) -> (i64, i64) {
        match self.stats {
            ColdPartStats::Sessions {
                min_last_seen_ms,
                max_last_seen_ms,
                ..
            } => (min_last_seen_ms, max_last_seen_ms),
            ColdPartStats::Contrib {
                min_minute_ms,
                max_minute_ms,
                ..
            } => (min_minute_ms, max_minute_ms),
        }
    }

    pub(crate) fn validate(&self, kind: ArchiveKind) -> io::Result<()> {
        let expected_part = Self::part_filename(
            kind,
            self.gateway_id,
            self.hour_bucket_ms,
            self.seq,
            self.is_cow_delta,
        );
        let expected_sidecar = Self::sidecar_filename(
            kind,
            self.gateway_id,
            self.hour_bucket_ms,
            self.seq,
            self.is_cow_delta,
        );
        if self.seq == 0
            || self.row_count == 0
            || self.size_bytes == 0
            || self.index_size_bytes == 0
            || self.hour_bucket_ms != hour_floor(self.hour_bucket_ms)
            || self.filename != expected_part
            || self.index_filename != expected_sidecar
            || !is_valid_sha256_hex(&self.sha256)
            || !is_valid_sha256_hex(&self.index_sha256)
        {
            return Err(invalid_data(format!(
                "invalid cold part entry: {}",
                self.filename
            )));
        }

        match (kind, self.stats) {
            (
                ArchiveKind::Sessions,
                ColdPartStats::Sessions {
                    min_started_at_ms,
                    max_started_at_ms,
                    min_last_seen_ms,
                    max_last_seen_ms,
                },
            ) => {
                if min_started_at_ms > max_started_at_ms
                    || min_last_seen_ms > max_last_seen_ms
                    || hour_floor(min_last_seen_ms) != self.hour_bucket_ms
                    || hour_floor(max_last_seen_ms) != self.hour_bucket_ms
                {
                    return Err(invalid_data(format!(
                        "invalid session part stats: {}",
                        self.filename
                    )));
                }
            }
            (
                ArchiveKind::Contrib,
                ColdPartStats::Contrib {
                    min_session_hash,
                    max_session_hash,
                    min_minute_ms,
                    max_minute_ms,
                },
            ) => {
                if min_session_hash > max_session_hash || min_minute_ms > max_minute_ms {
                    return Err(invalid_data(format!(
                        "invalid contrib part stats: {}",
                        self.filename
                    )));
                }
            }
            _ => {
                return Err(invalid_data(format!(
                    "cold part stats mismatch kind for {}",
                    self.filename
                )));
            }
        }

        if let Some(dict_refs) = &self.dict_refs {
            dict_refs.validate(kind)?;
        }
        Ok(())
    }

    pub(crate) fn verify_both(&self, dir: &Path) -> io::Result<()> {
        verify_file_sha256(&dir.join(&self.filename), self.size_bytes, &self.sha256)?;
        verify_file_sha256(
            &dir.join(&self.index_filename),
            self.index_size_bytes,
            &self.index_sha256,
        )
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct ColdManifest<S> {
    pub generation: u64,
    pub next_seq: u64,
    pub entries: Vec<ColdPartEntry>,
    pub total_rows: u64,
    pub min_time_ms: Option<i64>,
    pub max_time_ms: Option<i64>,
    pub state: S,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub superseded_sessions: BTreeMap<String, u64>,
}

impl<S: ColdState> ColdManifest<S> {
    #[must_use]
    pub(crate) fn new(
        generation: u64,
        next_seq: u64,
        entries: Vec<ColdPartEntry>,
        state: S,
        superseded_sessions: BTreeMap<String, u64>,
    ) -> Self {
        let total_rows = entries.iter().map(|entry| entry.row_count).sum();
        let (min_time_ms, max_time_ms) = time_bounds(&entries);
        Self {
            generation,
            next_seq,
            entries,
            total_rows,
            min_time_ms,
            max_time_ms,
            state,
            superseded_sessions,
        }
    }

    pub(crate) fn validate(&self) -> io::Result<()> {
        if self.generation == 0 || self.next_seq == 0 {
            return Err(invalid_data(
                "cold manifest generation and next_seq must be nonzero",
            ));
        }
        self.state.validate()?;
        let computed_rows: u64 = self.entries.iter().map(|entry| entry.row_count).sum();
        if computed_rows != self.total_rows {
            return Err(invalid_data(
                "cold manifest total_rows disagrees with entries",
            ));
        }
        if (self.min_time_ms, self.max_time_ms) != time_bounds(&self.entries) {
            return Err(invalid_data(
                "cold manifest time bounds disagree with entries",
            ));
        }
        let mut filenames = HashSet::new();
        let mut index_filenames = HashSet::new();
        for entry in &self.entries {
            entry.validate(S::kind())?;
            if entry.seq >= self.next_seq {
                return Err(invalid_data(format!(
                    "cold part seq {} >= manifest next_seq {}",
                    entry.seq, self.next_seq
                )));
            }
            if !filenames.insert(&entry.filename) || !index_filenames.insert(&entry.index_filename)
            {
                return Err(invalid_data(format!(
                    "duplicate cold part or index: {}",
                    entry.filename
                )));
            }
        }
        Ok(())
    }
}

fn time_bounds(entries: &[ColdPartEntry]) -> (Option<i64>, Option<i64>) {
    let mut min_t: Option<i64> = None;
    let mut max_t: Option<i64> = None;
    for entry in entries {
        let (lo, hi) = entry.time_bounds();
        min_t = Some(min_t.map_or(lo, |cur| cur.min(lo)));
        max_t = Some(max_t.map_or(hi, |cur| cur.max(hi)));
    }
    (min_t, max_t)
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct FileIdentity {
    dev: u64,
    ino: u64,
    size: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
}

impl FileIdentity {
    #[cfg(unix)]
    fn read(path: &Path) -> io::Result<Option<Self>> {
        Ok(Self::from_metadata(&path.metadata()?))
    }

    #[cfg(unix)]
    fn from_metadata(metadata: &fs::Metadata) -> Option<Self> {
        Some(Self {
            dev: metadata.dev(),
            ino: metadata.ino(),
            size: metadata.len(),
            mtime_sec: metadata.mtime(),
            mtime_nsec: metadata.mtime_nsec(),
            ctime_sec: metadata.ctime(),
            ctime_nsec: metadata.ctime_nsec(),
        })
    }

    #[cfg(not(unix))]
    fn read(_: &Path) -> io::Result<Option<Self>> {
        Ok(None)
    }

    #[cfg(not(unix))]
    fn from_metadata(_: &fs::Metadata) -> Option<Self> {
        None
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct VerifiedFileKey {
    filename: String,
    expected_sha256: String,
    identity: FileIdentity,
}

#[derive(Default)]
pub(crate) struct VerifiedFileCache {
    entries: LinkedHashMap<VerifiedFileKey, ()>,
}

impl VerifiedFileCache {
    fn verify_one<E: From<io::Error>>(
        &mut self,
        dir: &Path,
        filename: &str,
        size_bytes: u64,
        sha256: &str,
        charge: &mut impl FnMut(u64) -> Result<(), E>,
    ) -> Result<bool, E> {
        let path = dir.join(filename);
        let Some(identity) = FileIdentity::read(&path)? else {
            charge(size_bytes)?;
            verify_file_sha256(&path, size_bytes, sha256)?;
            return Ok(true);
        };
        if identity.size != size_bytes {
            return Err(invalid_data(format!("size mismatch for {filename}")).into());
        }
        let key = VerifiedFileKey {
            filename: filename.to_owned(),
            expected_sha256: sha256.to_owned(),
            identity,
        };
        if self.entries.to_back(&key).is_some() {
            return Ok(false);
        }
        charge(size_bytes)?;
        verify_file_sha256(&path, size_bytes, sha256)?;
        if FileIdentity::read(&path)? != Some(identity) {
            return Err(
                invalid_data(format!("file identity changed while verifying {filename}")).into(),
            );
        }
        self.insert(key);
        Ok(true)
    }

    pub(crate) fn verify_entry(&mut self, dir: &Path, entry: &ColdPartEntry) -> io::Result<()> {
        self.verify_entry_charged(dir, entry, |_| Ok(()))
    }

    fn verify_entry_status(
        &mut self,
        dir: &Path,
        entry: &ColdPartEntry,
    ) -> io::Result<(bool, bool)> {
        let data_new = self.verify_one(
            dir,
            &entry.filename,
            entry.size_bytes,
            &entry.sha256,
            &mut |_| Ok::<(), io::Error>(()),
        )?;
        let index_new = self.verify_one(
            dir,
            &entry.index_filename,
            entry.index_size_bytes,
            &entry.index_sha256,
            &mut |_| Ok::<(), io::Error>(()),
        )?;
        Ok((data_new, index_new))
    }

    pub(crate) fn verify_index(&mut self, dir: &Path, entry: &ColdPartEntry) -> io::Result<()> {
        self.verify_one(
            dir,
            &entry.index_filename,
            entry.index_size_bytes,
            &entry.index_sha256,
            &mut |_| Ok::<(), io::Error>(()),
        )
        .map(|_| ())
    }

    pub(crate) fn verify_data(&mut self, dir: &Path, entry: &ColdPartEntry) -> io::Result<()> {
        self.verify_one(
            dir,
            &entry.filename,
            entry.size_bytes,
            &entry.sha256,
            &mut |_| Ok::<(), io::Error>(()),
        )
        .map(|_| ())
    }

    fn verify_entry_charged<E: From<io::Error>>(
        &mut self,
        dir: &Path,
        entry: &ColdPartEntry,
        mut charge: impl FnMut(u64) -> Result<(), E>,
    ) -> Result<(), E> {
        self.verify_one(
            dir,
            &entry.filename,
            entry.size_bytes,
            &entry.sha256,
            &mut charge,
        )?;
        self.verify_one(
            dir,
            &entry.index_filename,
            entry.index_size_bytes,
            &entry.index_sha256,
            &mut charge,
        )?;
        Ok(())
    }

    pub(crate) fn record_sealed(&mut self, dir: &Path, entry: &ColdPartEntry) -> io::Result<()> {
        // Record the freshly written data file; leave the sidecar out of the
        // verified cache so its first manifest commit still hashes it and runs
        // the structural sidecar validation before later commits reuse it.
        let path = dir.join(&entry.filename);
        if let Some(identity) = FileIdentity::read(&path)?
            && identity.size == entry.size_bytes
        {
            self.insert(VerifiedFileKey {
                filename: entry.filename.clone(),
                expected_sha256: entry.sha256.clone(),
                identity,
            });
        }
        Ok(())
    }

    pub(crate) fn invalidate_and_verify(
        &mut self,
        dir: &Path,
        entry: &ColdPartEntry,
    ) -> io::Result<()> {
        self.entries.retain(|key, ()| {
            key.filename != entry.filename && key.filename != entry.index_filename
        });
        entry.verify_both(dir)
    }

    fn insert(&mut self, key: VerifiedFileKey) {
        self.entries.insert(key, ());
        while self.entries.len() > VERIFIED_FILE_CACHE_CAPACITY {
            self.entries.pop_front();
        }
    }
}

#[derive(Default)]
struct PolicyFlowRefState {
    counts: HashMap<u64, u32>,
    released: Vec<u64>,
}

impl PolicyFlowRefState {
    fn add_entry(&mut self, entry: &ColdPartEntry) {
        if let Some(refs) = &entry.dict_refs {
            for &id in &refs.policy_flow_ids {
                let count = self.counts.entry(id).or_default();
                *count = count.saturating_add(1);
            }
        }
    }

    fn rebuild(&mut self, entries: &[ColdPartEntry]) {
        self.counts.clear();
        self.released.clear();
        for entry in entries {
            self.add_entry(entry);
        }
    }

    fn apply_diff(&mut self, previous: &[ColdPartEntry], next: &[ColdPartEntry]) {
        let old_names: HashSet<&str> = previous
            .iter()
            .map(|entry| entry.filename.as_str())
            .collect();
        let new_names: HashSet<&str> = next.iter().map(|entry| entry.filename.as_str()).collect();
        let mut deltas: HashMap<u64, i64> = HashMap::new();
        for entry in previous {
            if new_names.contains(entry.filename.as_str()) {
                continue;
            }
            if let Some(refs) = &entry.dict_refs {
                for &id in &refs.policy_flow_ids {
                    *deltas.entry(id).or_default() -= 1;
                }
            }
        }
        for entry in next {
            if old_names.contains(entry.filename.as_str()) {
                continue;
            }
            if let Some(refs) = &entry.dict_refs {
                for &id in &refs.policy_flow_ids {
                    *deltas.entry(id).or_default() += 1;
                }
            }
        }
        for (id, delta) in deltas {
            let previous_count = i64::from(*self.counts.get(&id).unwrap_or(&0));
            let next_count = previous_count.saturating_add(delta);
            if next_count <= 0 {
                if previous_count > 0 {
                    self.counts.remove(&id);
                    self.released.push(id);
                }
            } else {
                self.counts
                    .insert(id, u32::try_from(next_count).unwrap_or(u32::MAX));
            }
        }
    }
}

/// Pinned immutable view of a cold manifest generation.
/// Readers hold this handle for the duration of their query to prevent `reclaim`
/// from deleting any part or sidecar referenced by this generation.
pub(crate) struct ColdQuerySnapshot<S> {
    pub manifest: Arc<ColdManifest<S>>,
    pub manifest_bytes: u64,
    _pin: File,
}

impl<S> ColdQuerySnapshot<S> {
    #[must_use]
    pub(crate) fn generation(&self) -> u64 {
        self.manifest.generation
    }
}

pub(crate) struct ColdManifestStore<S> {
    dir: PathBuf,
    verified_cache: Mutex<VerifiedFileCache>,
    manifest_cache: Mutex<Option<(FileIdentity, Arc<ColdManifest<S>>)>>,
    policy_flow_refs: Mutex<PolicyFlowRefState>,
    generation_hint: AtomicU64,
    #[cfg(test)]
    fail_directory_sync: AtomicBool,
}

impl<S: ColdState> ColdManifestStore<S> {
    /// Opens `<root>/<archive_dir>`, starts with an empty verification cache so
    /// every part and sidecar in the latest manifest undergoes full SHA-256 + sidecar
    /// validation (fail-closed), and cleans `.tmp` and unreferenced orphan files.
    pub(crate) fn open(root: &Path) -> io::Result<(Self, Option<ColdManifest<S>>)> {
        let dir = root.join(S::kind().dir_name());
        fs::create_dir_all(&dir)?;
        crate::sync_all(&File::open(root)?)?;
        let store = Self {
            dir,
            verified_cache: Mutex::new(VerifiedFileCache::default()),
            manifest_cache: Mutex::new(None),
            policy_flow_refs: Mutex::new(PolicyFlowRefState::default()),
            generation_hint: AtomicU64::new(0),
            #[cfg(test)]
            fail_directory_sync: AtomicBool::new(false),
        };
        let manifest = store.open_and_recover()?;
        store
            .policy_flow_refs
            .lock()
            .expect("policy flow ref cache poisoned")
            .rebuild(
                manifest
                    .as_ref()
                    .map_or(&[], |manifest| manifest.entries.as_slice()),
            );
        store.generation_hint.store(
            manifest.as_ref().map_or(0, |manifest| manifest.generation),
            Ordering::Release,
        );
        Ok((store, manifest))
    }

    #[must_use]
    pub(crate) fn generation_hint(&self) -> GenerationHint {
        GenerationHint::from_raw(self.generation_hint.load(Ordering::Acquire))
    }

    pub(crate) fn refresh_generation_hint(&self, generation: u64) {
        let _ = self.generation_hint.compare_exchange(
            UNKNOWN_GENERATION,
            generation,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }

    fn invalidate_generation_hint(&self) {
        self.generation_hint
            .store(UNKNOWN_GENERATION, Ordering::Release);
    }

    #[cfg(test)]
    pub(crate) fn set_fail_directory_sync(&self, fail: bool) {
        self.fail_directory_sync.store(fail, Ordering::Release);
    }

    fn sync_directory(&self, directory: &File) -> io::Result<()> {
        #[cfg(test)]
        if self.fail_directory_sync.load(Ordering::Acquire) {
            return Err(io::Error::other("injected directory sync failure"));
        }
        crate::sync_all(&directory)
    }

    #[must_use]
    pub(crate) fn directory(&self) -> &Path {
        &self.dir
    }

    fn open_and_recover(&self) -> io::Result<Option<ColdManifest<S>>> {
        let lock = lock_exclusive(&self.dir, S::kind())?;
        crate::sync_all(&File::open(&self.dir)?)?;
        let inventory = Inventory::read(&self.dir, S::kind())?;

        let mut referenced_files = HashSet::new();
        let mut latest_manifest: Option<ColdManifest<S>> = None;
        let latest_gen = inventory.manifests.last_key_value().map(|(&g, _)| g);

        for (&generation, path) in &inventory.manifests {
            let file = File::open(path)?;
            let manifest = read_manifest::<S>(generation, &file)?;
            for entry in &manifest.entries {
                referenced_files.insert(entry.filename.clone());
                referenced_files.insert(entry.index_filename.clone());
            }
            if Some(generation) == latest_gen {
                latest_manifest = Some(manifest);
            }
        }

        if let Some(manifest) = &latest_manifest {
            for entry in &manifest.entries {
                self.verify_entry_with_sidecar(entry)?;
            }
        }

        let mut removed_any = false;
        for temp in inventory.temp_files {
            match fs::remove_file(temp) {
                Ok(()) => removed_any = true,
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(err),
            }
        }
        for file_name in inventory.data_files {
            if !referenced_files.contains(&file_name) {
                match fs::remove_file(self.dir.join(file_name)) {
                    Ok(()) => removed_any = true,
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => return Err(err),
                }
            }
        }
        if removed_any {
            crate::sync_all(&File::open(&self.dir)?)?;
        }
        drop(lock);
        Ok(latest_manifest)
    }

    pub(crate) fn current_generation(&self) -> io::Result<Option<u64>> {
        let lock = open_lock(&self.dir.join(S::kind().lock_name()))?;
        FileExt::lock_shared(&lock)?;
        Ok(Inventory::read(&self.dir, S::kind())?
            .manifests
            .last_key_value()
            .map(|(&generation, _)| generation))
    }

    /// Pin the newest manifest generation with a shared file lock for reading.
    pub(crate) fn pin_for_query(&self) -> io::Result<Option<ColdQuerySnapshot<S>>> {
        let lock = open_lock(&self.dir.join(S::kind().lock_name()))?;
        FileExt::lock_shared(&lock)?;
        if let GenerationHint::Known(generation) = self.generation_hint() {
            let path = self.dir.join(format!("manifest-{generation}.json"));
            if let Ok(pin) = File::open(&path)
                && FileExt::try_lock_shared(&pin).is_ok()
                && let Ok(metadata) = pin.metadata()
                && let Ok(manifest) = self.load_manifest(generation, &pin, &metadata)
                && manifest.generation == generation
            {
                return Ok(Some(ColdQuerySnapshot {
                    manifest,
                    manifest_bytes: metadata.len(),
                    _pin: pin,
                }));
            }
        }
        let inventory = Inventory::read(&self.dir, S::kind())?;
        let Some((&generation, path)) = inventory.manifests.last_key_value() else {
            *self.manifest_cache.lock().expect("manifest cache poisoned") = None;
            return Ok(None);
        };
        let pin = File::open(path)?;
        FileExt::try_lock_shared(&pin)?;
        let metadata = pin.metadata()?;
        let manifest = self.load_manifest(generation, &pin, &metadata)?;
        self.refresh_generation_hint(generation);
        Ok(Some(ColdQuerySnapshot {
            manifest,
            manifest_bytes: metadata.len(),
            _pin: pin,
        }))
    }

    fn load_manifest(
        &self,
        generation: u64,
        file: &File,
        metadata: &fs::Metadata,
    ) -> io::Result<Arc<ColdManifest<S>>> {
        let Some(identity) = FileIdentity::from_metadata(metadata) else {
            return read_manifest(generation, file).map(Arc::new);
        };
        let mut cache = self.manifest_cache.lock().expect("manifest cache poisoned");
        if let Some((cached_identity, manifest)) = cache.as_ref()
            && *cached_identity == identity
            && manifest.generation == generation
        {
            return Ok(Arc::clone(manifest));
        }
        let manifest = Arc::new(read_manifest(generation, file)?);
        *cache = Some((identity, Arc::clone(&manifest)));
        Ok(manifest)
    }

    pub(crate) fn verify_entry_cached(&self, entry: &ColdPartEntry) -> io::Result<()> {
        self.verified_cache
            .lock()
            .expect("verified cache poisoned")
            .verify_entry(&self.dir, entry)
    }

    pub(crate) fn verify_index_cached(&self, entry: &ColdPartEntry) -> io::Result<()> {
        self.verified_cache
            .lock()
            .expect("verified cache poisoned")
            .verify_index(&self.dir, entry)
    }

    pub(crate) fn verify_data_cached(&self, entry: &ColdPartEntry) -> io::Result<()> {
        self.verified_cache
            .lock()
            .expect("verified cache poisoned")
            .verify_data(&self.dir, entry)
    }

    pub(crate) fn verify_entry_cached_charged<E: From<io::Error>>(
        &self,
        entry: &ColdPartEntry,
        charge: impl FnMut(u64) -> Result<(), E>,
    ) -> Result<(), E> {
        self.verified_cache
            .lock()
            .expect("verified cache poisoned")
            .verify_entry_charged(&self.dir, entry, charge)
    }

    pub(crate) fn invalidate_and_verify(&self, entry: &ColdPartEntry) -> io::Result<()> {
        self.verified_cache
            .lock()
            .expect("verified cache poisoned")
            .invalidate_and_verify(&self.dir, entry)
    }

    pub(crate) fn record_sealed(&self, entry: &ColdPartEntry) -> io::Result<()> {
        self.verified_cache
            .lock()
            .expect("verified cache poisoned")
            .record_sealed(&self.dir, entry)
    }

    /// Read a cached external reference count for a `PolicyFlow` dictionary ID.
    ///
    /// The count is the number of current manifest parts whose `dict_refs`
    /// include the ID. It is rebuilt on open and updated incrementally from
    /// committed manifest generations, so maintenance pruning can test
    /// references without walking every part on each tick.
    pub(crate) fn policy_flow_ref_count(&self, id: u64) -> u32 {
        *self
            .policy_flow_refs
            .lock()
            .expect("policy flow ref cache poisoned")
            .counts
            .get(&id)
            .unwrap_or(&0)
    }

    /// Take IDs whose last known cold reference disappeared in a committed manifest.
    pub(crate) fn take_released_policy_flows(&self) -> Vec<u64> {
        std::mem::take(
            &mut self
                .policy_flow_refs
                .lock()
                .expect("policy flow ref cache poisoned")
                .released,
        )
    }

    fn verify_entry_with_sidecar(&self, entry: &ColdPartEntry) -> io::Result<()> {
        let mut cache = self.verified_cache.lock().expect("verified cache poisoned");
        let (_, index_new) = cache.verify_entry_status(&self.dir, entry)?;
        if index_new {
            S::validate_sidecar(&self.dir.join(&entry.index_filename), entry)?;
        }
        Ok(())
    }

    fn update_policy_flow_refs(&self, previous: Option<&ColdManifest<S>>, next: &ColdManifest<S>) {
        let mut state = self
            .policy_flow_refs
            .lock()
            .expect("policy flow ref cache poisoned");
        if let Some(previous) = previous {
            state.apply_diff(&previous.entries, &next.entries);
        } else {
            state.rebuild(&next.entries);
        }
    }

    /// Atomically publishes a new manifest generation using `expected_generation` CAS.
    /// `expected_generation` = `None` (or `Some(0)`) requires no prior manifest and `manifest.generation == 1`.
    /// `expected_generation` = `Some(g)` (g >= 1) requires current generation == `g` and `manifest.generation == g + 1`.
    /// Retrying the exact same `manifest` when the current generation is already `manifest.generation` is idempotent.
    pub(crate) fn commit_cas(
        &self,
        expected_generation: Option<u64>,
        manifest: &ColdManifest<S>,
        require_unpinned: bool,
    ) -> io::Result<()> {
        let _lock = lock_exclusive(&self.dir, S::kind())?;
        manifest.validate()?;
        let inventory = Inventory::read(&self.dir, S::kind())?;
        let current = inventory.manifests.last_key_value();
        let directory = File::open(&self.dir)?;

        let expected_cur = expected_generation.filter(|&g| g > 0);
        let current_manifest = if let Some((&cur_gen, path)) = current {
            Some((cur_gen, read_manifest::<S>(cur_gen, &File::open(path)?)?))
        } else {
            None
        };
        let retry = current_manifest
            .as_ref()
            .is_some_and(|(cur_gen, prev)| *cur_gen == manifest.generation && prev == manifest);

        if !retry {
            let actual_cur = current.map(|(&g, _)| g);
            if actual_cur != expected_cur {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "cold manifest CAS mismatch: expected {expected_cur:?}, found {actual_cur:?}"
                    ),
                ));
            }
            let next_gen = expected_cur
                .unwrap_or(0)
                .checked_add(1)
                .ok_or_else(|| io::Error::other("cold manifest generation overflow"))?;
            if manifest.generation != next_gen {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "cold manifest generation {} does not match expected {next_gen}",
                        manifest.generation
                    ),
                ));
            }
            if let Some((_, prev)) = &current_manifest {
                if manifest.state.retained_from_ms() < prev.state.retained_from_ms() {
                    return Err(invalid_data(
                        "retained_from_ms must be monotonically non-decreasing",
                    ));
                }
                if manifest.next_seq < prev.next_seq {
                    return Err(invalid_data(
                        "next_seq must be monotonically non-decreasing",
                    ));
                }
            }
        }

        let _current_pin = if let Some((_, path)) = current.filter(|_| require_unpinned) {
            let file = File::open(path)?;
            if !try_exclusive(&file)? {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "current cold manifest generation is pinned",
                ));
            }
            Some(file)
        } else {
            None
        };

        for entry in &manifest.entries {
            self.verify_entry_with_sidecar(entry)?;
        }

        crate::sync_all(&directory)?;
        if retry {
            self.generation_hint
                .store(manifest.generation, Ordering::Release);
            return Ok(());
        }

        let final_name = format!("manifest-{}.json", manifest.generation);
        let temp_path = self.dir.join(format!("{final_name}.tmp"));
        let temp = File::create(&temp_path)?;
        let mut writer = BufWriter::new(&temp);
        serde_json::to_writer(&mut writer, manifest)?;
        writer.flush()?;
        crate::sync_all(&temp)?;
        fs::rename(temp_path, self.dir.join(final_name))?;
        self.update_policy_flow_refs(
            current_manifest.as_ref().map(|(_, manifest)| manifest),
            manifest,
        );
        if let Err(error) = self.sync_directory(&directory) {
            self.invalidate_generation_hint();
            return Err(error);
        }
        self.generation_hint
            .store(manifest.generation, Ordering::Release);
        Ok(())
    }

    /// Runs `action` only when no reader holds a shared pin on any retained manifest.
    pub(crate) fn with_unpinned_generations(
        &self,
        action: impl FnOnce(Option<ColdManifest<S>>) -> io::Result<()>,
    ) -> io::Result<()> {
        let _lock = lock_exclusive(&self.dir, S::kind())?;
        let inventory = Inventory::read(&self.dir, S::kind())?;
        let mut pins = Vec::new();
        let mut current = None;
        for (&generation, path) in &inventory.manifests {
            let file = File::open(path)?;
            if !try_exclusive(&file)? {
                return Ok(());
            }
            current = Some(read_manifest::<S>(generation, &file)?);
            pins.push(file);
        }
        action(current)
    }

    /// Two-phase reclamation:
    /// Phase 1: remove retired `manifest-{gen}.json` files (excluding newest `keep_generations.max(1)`,
    ///          `active_readers`, and any pinned generation) + `dir.sync_all()`.
    /// Phase 2: remove unreferenced `.parquet` and `.bin` files + `dir.sync_all()`.
    pub(crate) fn reclaim(&self, keep_generations: u64, active_readers: &[u64]) -> io::Result<()> {
        self.reclaim_with(keep_generations, active_readers, |retired| retired.remove())
    }

    pub(super) fn reclaim_with(
        &self,
        keep_generations: u64,
        active_readers: &[u64],
        remove_data: impl FnOnce(RetiredData<'_>) -> io::Result<()>,
    ) -> io::Result<()> {
        let _lock = lock_exclusive(&self.dir, S::kind())?;
        let inventory = Inventory::read(&self.dir, S::kind())?;
        if active_readers
            .iter()
            .any(|generation| !inventory.manifests.contains_key(generation))
        {
            return Err(invalid_data(
                "active reader references a missing cold manifest generation",
            ));
        }

        let mut newest = keep_generations.max(1);
        let mut kept_files = HashSet::new();
        let mut retired_files = BTreeSet::new();
        let mut retired_manifests = Vec::new();

        for (&generation, path) in inventory.manifests.iter().rev() {
            let file = File::open(path)?;
            let manifest = read_manifest::<S>(generation, &file)?;
            let keep = newest > 0 || active_readers.contains(&generation);
            newest = newest.saturating_sub(1);
            if !keep && try_exclusive(&file)? {
                retired_manifests.push(path);
                for entry in manifest.entries {
                    retired_files.insert(entry.filename);
                    retired_files.insert(entry.index_filename);
                }
                continue;
            }
            for entry in manifest.entries {
                kept_files.insert(entry.filename);
                kept_files.insert(entry.index_filename);
            }
        }

        if retired_manifests.is_empty() {
            return Ok(());
        }

        let directory = File::open(&self.dir)?;
        crate::sync_all(&directory)?;
        for path in retired_manifests {
            fs::remove_file(path)?;
        }
        crate::sync_all(&directory)?;
        remove_data(RetiredData {
            root: &self.dir,
            directory,
            files: retired_files
                .into_iter()
                .filter(|name| !kept_files.contains(name))
                .collect(),
        })
    }
}

pub(super) struct RetiredData<'a> {
    root: &'a Path,
    directory: File,
    files: Vec<String>,
}

impl RetiredData<'_> {
    fn remove(self) -> io::Result<()> {
        for filename in self.files {
            match fs::remove_file(self.root.join(filename)) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        crate::sync_all(&self.directory)
    }
}

struct Inventory {
    manifests: BTreeMap<u64, PathBuf>,
    data_files: BTreeSet<String>,
    temp_files: Vec<PathBuf>,
}

impl Inventory {
    fn read(dir: &Path, kind: ArchiveKind) -> io::Result<Self> {
        let mut manifests = BTreeMap::new();
        let mut data_files = BTreeSet::new();
        let mut temp_files = Vec::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if Path::new(&name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("tmp"))
            {
                temp_files.push(entry.path());
            } else if let Some(generation) = name
                .strip_prefix("manifest-")
                .and_then(|rest| rest.strip_suffix(".json"))
                .and_then(|num| num.parse::<u64>().ok())
                .filter(|generation| name == format!("manifest-{generation}.json"))
            {
                manifests.insert(generation, entry.path());
            } else if (name.starts_with(kind.part_prefix())
                && Path::new(&name)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("parquet")))
                || (name.starts_with(kind.index_prefix())
                    && Path::new(&name)
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("bin")))
            {
                data_files.insert(name);
            }
        }
        Ok(Self {
            manifests,
            data_files,
            temp_files,
        })
    }
}

/// Size of the JSON manifest as written by the publication path.
pub(crate) fn serialized_size(value: &(impl Serialize + ?Sized)) -> io::Result<u64> {
    #[derive(Default)]
    struct ByteCount(u64);
    impl Write for ByteCount {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0 = self.0.saturating_add(bytes.len() as u64);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut count = ByteCount::default();
    serde_json::to_writer(&mut count, value)?;
    Ok(count.0)
}

fn read_manifest<S: ColdState>(generation: u64, file: &File) -> io::Result<ColdManifest<S>> {
    let manifest: ColdManifest<S> = serde_json::from_reader(BufReader::new(file))
        .map_err(|err| invalid_data(format!("corrupt cold manifest-{generation}.json: {err}")))?;
    if manifest.generation != generation || generation == 0 {
        return Err(invalid_data(
            "cold manifest generation disagrees with filename",
        ));
    }
    manifest.validate()?;
    Ok(manifest)
}

pub(crate) fn lock_exclusive(dir: &Path, kind: ArchiveKind) -> io::Result<File> {
    let lock = open_lock(&dir.join(kind.lock_name()))?;
    FileExt::lock_exclusive(&lock)?;
    Ok(lock)
}

fn open_lock(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
}

fn try_exclusive(file: &File) -> io::Result<bool> {
    match FileExt::try_lock_exclusive(file) {
        Ok(()) => Ok(true),
        Err(error) if error.raw_os_error() == fs2::lock_contended_error().raw_os_error() => {
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

fn is_valid_sha256_hex(sha256: &str) -> bool {
    sha256.len() == 64
        && sha256
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn fingerprint(path: &Path) -> io::Result<(u64, String)> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut bytes = [0u8; 16 * 1024];
    let mut size = 0u64;
    loop {
        let len = file.read(&mut bytes)?;
        if len == 0 {
            break;
        }
        size += len as u64;
        hasher.update(&bytes[..len]);
    }
    let mut checksum = String::with_capacity(64);
    for byte in hasher.finalize() {
        write!(checksum, "{byte:02x}").expect("writing to String cannot fail");
    }
    Ok((size, checksum))
}

fn verify_file_sha256(path: &Path, expected_size: u64, expected_sha256: &str) -> io::Result<()> {
    let meta = path.metadata()?;
    if meta.len() != expected_size {
        return Err(invalid_data(format!(
            "size mismatch for {}: expected {}, got {}",
            path.display(),
            expected_size,
            meta.len()
        )));
    }
    let (size, sha256) = fingerprint(path)?;
    if size != expected_size || sha256 != expected_sha256 {
        return Err(invalid_data(format!(
            "SHA-256 mismatch for {}",
            path.display()
        )));
    }
    Ok(())
}

/// Atomically publishes a sealed `.tmp` file to `final_path` with idempotent replay check.
pub(crate) fn finalize_temp_file(
    temp_path: &Path,
    final_path: &Path,
    size_bytes: u64,
    sha256: &str,
) -> io::Result<()> {
    match fingerprint(final_path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::rename(temp_path, final_path)?;
        }
        Ok((existing_size, existing_sha))
            if existing_size == size_bytes && existing_sha == sha256 =>
        {
            fs::remove_file(temp_path)?;
        }
        Ok(_) => {
            let _ = fs::remove_file(temp_path);
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("sealed file differs from replay: {}", final_path.display()),
            ));
        }
        Err(error) => return Err(error),
    }
    Ok(())
}

pub(crate) fn invalid_data(
    error: impl Into<Box<dyn std::error::Error + Send + Sync>>,
) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}
