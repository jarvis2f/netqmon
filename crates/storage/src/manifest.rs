//! Immutable archive snapshots. The highest final manifest is the publication point.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use fs2::FileExt;
use hashlink::LinkedHashMap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::archive::ArchiveState;

const VERIFIED_PART_CACHE_CAPACITY: usize = 4_096;

#[derive(Debug)]
struct ManifestRenamed {
    directory: PathBuf,
    error: io::Error,
}

impl std::fmt::Display for ManifestRenamed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "manifest renamed but directory sync failed: {}",
            self.error
        )
    }
}

impl std::error::Error for ManifestRenamed {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

pub(crate) fn was_renamed(dir: &Path, error: &io::Error) -> bool {
    error
        .get_ref()
        .and_then(|source| source.downcast_ref::<ManifestRenamed>())
        .is_some_and(|failure| failure.directory == dir)
}

#[cfg(test)]
std::thread_local! {
    pub(crate) static FAIL_NEXT_MANIFEST_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct PartDictRefs {
    pub domain_ids: Vec<u64>,
    pub remote_ip_ids: Vec<u64>,
}

impl PartDictRefs {
    pub(crate) fn validate(&self) -> io::Result<()> {
        if self.domain_ids.is_empty()
            || self.remote_ip_ids.is_empty()
            || self.domain_ids.windows(2).any(|pair| pair[0] >= pair[1])
            || self.remote_ip_ids.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(invalid_data("invalid part dict_refs"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct PartFileIdentity {
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
    pub ctime_sec: i64,
    pub ctime_nsec: i64,
}

impl PartFileIdentity {
    #[cfg(unix)]
    pub(crate) fn read(path: &Path) -> io::Result<Option<Self>> {
        let metadata = path.metadata()?;
        Ok(Self::from_metadata(&metadata))
    }

    #[cfg(unix)]
    pub(crate) fn from_metadata(metadata: &fs::Metadata) -> Option<Self> {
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
    pub(crate) fn from_metadata(_metadata: &fs::Metadata) -> Option<Self> {
        None
    }

    #[cfg(not(unix))]
    pub(crate) fn read(_: &Path) -> io::Result<Option<Self>> {
        Ok(None)
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct VerifiedPart {
    pub filename: String,
    pub expected_sha256: String,
    pub identity: PartFileIdentity,
}

#[derive(Default)]
pub(crate) struct VerifiedPartCache {
    entries: LinkedHashMap<VerifiedPart, ()>,
}

impl VerifiedPartCache {
    pub(crate) fn verify(&mut self, dir: &Path, entry: &PartEntry) -> io::Result<()> {
        let path = dir.join(&entry.filename);
        let Some(identity) = PartFileIdentity::read(&path)? else {
            return entry.verify(dir);
        };
        if identity.size != entry.size_bytes {
            return Err(invalid_data(format!(
                "size mismatch for {}",
                entry.filename
            )));
        }
        let key = VerifiedPart {
            filename: entry.filename.clone(),
            expected_sha256: entry.sha256.clone(),
            identity,
        };
        if self.entries.to_back(&key).is_some() {
            return Ok(());
        }
        entry.verify(dir)?;
        if PartFileIdentity::read(&path)? != Some(identity) {
            return Err(invalid_data(format!(
                "part identity changed while verifying {}",
                entry.filename
            )));
        }
        self.insert(key);
        Ok(())
    }

    pub(crate) fn record_sealed(&mut self, dir: &Path, entry: &PartEntry) -> io::Result<()> {
        let path = dir.join(&entry.filename);
        if let Some(identity) = PartFileIdentity::read(&path)?
            && identity.size == entry.size_bytes
        {
            self.insert(VerifiedPart {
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
        entry: &PartEntry,
    ) -> io::Result<()> {
        self.entries.retain(|key, _| key.filename != entry.filename);
        entry.verify(dir)
    }

    fn insert(&mut self, key: VerifiedPart) {
        self.entries.insert(key, ());
        while self.entries.len() > VERIFIED_PART_CACHE_CAPACITY {
            self.entries.pop_front();
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub(crate) fn contains_filename(&self, filename: &str) -> bool {
        self.entries.keys().any(|key| key.filename == filename)
    }

    #[cfg(test)]
    pub(crate) fn insert_for_test(&mut self, key: VerifiedPart) {
        self.insert(key);
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct PartEntry {
    pub filename: String,
    pub row_count: u64,
    pub min_bucket_ms: i64,
    pub max_bucket_ms: i64,
    pub size_bytes: u64,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dict_refs: Option<PartDictRefs>,
}

impl PartEntry {
    pub(crate) fn filename(min: i64, max: i64, seq: u64) -> String {
        format!("part-{min}-{max}-{seq}.parquet")
    }

    fn validate(&self) -> io::Result<()> {
        let prefix = format!("part-{}-{}-", self.min_bucket_ms, self.max_bucket_ms);
        let seq = self
            .filename
            .strip_prefix(&prefix)
            .and_then(|name| name.strip_suffix(".parquet"))
            .and_then(|seq| seq.parse::<u64>().ok());
        if self.row_count == 0
            || self.min_bucket_ms > self.max_bucket_ms
            || self.size_bytes == 0
            || self.sha256.len() != 64
            || !self.sha256.bytes().all(|byte| byte.is_ascii_hexdigit())
            || seq.is_none_or(|seq| {
                self.filename != Self::filename(self.min_bucket_ms, self.max_bucket_ms, seq)
            })
        {
            return Err(invalid_data(format!(
                "invalid part entry: {}",
                self.filename
            )));
        }
        if let Some(dict_refs) = &self.dict_refs {
            dict_refs.validate()?;
        }
        Ok(())
    }

    fn verify(&self, dir: &Path) -> io::Result<()> {
        self.verify_for_query(dir, || Ok(()))
    }

    pub(crate) fn verify_for_query(
        &self,
        dir: &Path,
        check_deadline: impl FnMut() -> io::Result<()>,
    ) -> io::Result<()> {
        let path = dir.join(&self.filename);
        if path.metadata()?.len() != self.size_bytes {
            return Err(invalid_data(format!("size mismatch for {}", self.filename)));
        }
        let (size, sha256) = fingerprint_checked(&path, check_deadline)?;
        if size != self.size_bytes || sha256 != self.sha256 {
            return Err(invalid_data(format!(
                "size or SHA-256 mismatch for {}",
                self.filename
            )));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Manifest {
    pub generation: u64,
    pub entries: Vec<PartEntry>,
    /// Inclusive extrema of bucket starts. Both are absent for an empty snapshot.
    pub min_bucket_ms: Option<i64>,
    pub max_bucket_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive: Option<ArchiveState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<u64>,
}

impl Manifest {
    pub(crate) fn new(generation: u64, entries: Vec<PartEntry>) -> Self {
        let (min_bucket_ms, max_bucket_ms) = bucket_bounds(&entries);
        Self {
            generation,
            entries,
            min_bucket_ms,
            max_bucket_ms,
            archive: None,
            checkpoint: None,
        }
    }

    fn validate(&self) -> io::Result<()> {
        if (self.min_bucket_ms, self.max_bucket_ms) != bucket_bounds(&self.entries) {
            return Err(invalid_data("manifest bucket bounds disagree with entries"));
        }
        let mut filenames = HashSet::new();
        for entry in &self.entries {
            entry.validate()?;
            if !filenames.insert(&entry.filename) {
                return Err(invalid_data(format!("duplicate part: {}", entry.filename)));
            }
        }
        if let Some(archive) = self.archive {
            archive.validate(&self.entries)?;
        }
        Ok(())
    }
}

fn bucket_bounds(entries: &[PartEntry]) -> (Option<i64>, Option<i64>) {
    (
        entries.iter().map(|entry| entry.min_bucket_ms).min(),
        entries.iter().map(|entry| entry.max_bucket_ms).max(),
    )
}

/// Keep this handle alive through the last read of the returned part names.
pub(crate) struct Snapshot {
    manifest: Arc<Manifest>,
    invalid_parts: Vec<(String, io::Error)>,
    _pin: File,
}

impl Snapshot {
    pub(crate) fn generation(&self) -> u64 {
        self.manifest.generation
    }

    pub(crate) fn checkpoint(&self) -> Option<u64> {
        self.manifest.checkpoint
    }

    pub(crate) fn archive(&self) -> Option<ArchiveState> {
        self.manifest.archive
    }

    #[cfg(test)]
    pub(crate) fn invalid_parts(&self) -> &[(String, io::Error)] {
        &self.invalid_parts
    }

    /// Fail closed for incomplete snapshots so a checksum failure cannot yield partial totals.
    pub(crate) fn entries_for_query(&self) -> io::Result<&[PartEntry]> {
        if let Some((filename, error)) = self.invalid_parts.first() {
            return Err(invalid_data(format!("{filename}: {error}")));
        }
        Ok(&self.manifest.entries)
    }
}

pub(crate) fn current_generation(dir: &Path) -> io::Result<Option<u64>> {
    let lock = open_lock(&dir.join(".archive.lock"))?;
    FileExt::try_lock_shared(&lock)?;
    Ok(Inventory::read(dir)?
        .manifests
        .last_key_value()
        .map(|(&generation, _)| generation))
}

/// Pin a generation before selecting parts. The query must verify every selected part
/// before opening it. Recovery uses `load_current` to verify the entire generation.
pub(crate) struct QuerySnapshot {
    pub(crate) manifest: Manifest,
    _pin: File,
}

pub(crate) fn pin_for_query(dir: &Path) -> io::Result<Option<QuerySnapshot>> {
    let lock = open_lock(&dir.join(".archive.lock"))?;
    FileExt::try_lock_shared(&lock)?;
    let inventory = Inventory::read(dir)?;
    let Some((&generation, path)) = inventory.manifests.last_key_value() else {
        return Ok(None);
    };
    let pin = File::open(path)?;
    FileExt::try_lock_shared(&pin)?;
    let manifest = read_manifest(generation, &pin)?;
    Ok(Some(QuerySnapshot {
        manifest,
        _pin: pin,
    }))
}

pub(crate) struct LoadReport {
    pub snapshot: Option<Snapshot>,
    pub orphan_parts: Vec<PathBuf>,
}

/// Pin the newest final manifest and report parts unreferenced by any retained generation.
#[cfg(test)]
pub(crate) fn load_current(dir: &Path) -> io::Result<LoadReport> {
    load_current_inner(dir, None, None)
}

pub(crate) fn load_current_cached(
    dir: &Path,
    cache: &Mutex<VerifiedPartCache>,
    manifest_cache: &Mutex<Option<(PartFileIdentity, Arc<Manifest>)>>,
) -> io::Result<LoadReport> {
    load_current_inner(dir, Some(cache), Some(manifest_cache))
}

pub(crate) fn load_current_snapshot_cached(
    dir: &Path,
    cache: &Mutex<VerifiedPartCache>,
    manifest_cache: &Mutex<Option<(PartFileIdentity, Arc<Manifest>)>>,
) -> io::Result<Option<Snapshot>> {
    let lock = open_lock(&dir.join(".archive.lock"))?;
    FileExt::lock_shared(&lock)?;
    let inventory = Inventory::read(dir)?;
    let Some((&generation, path)) = inventory.manifests.last_key_value() else {
        *manifest_cache.lock().expect("manifest cache poisoned") = None;
        return Ok(None);
    };
    let pin = File::open(path)?;
    FileExt::lock_shared(&pin)?;
    let metadata = pin.metadata()?;
    let manifest = cached_or_read_manifest(generation, &pin, &metadata, Some(manifest_cache))?;
    drop(lock);
    let invalid_parts = verify_manifest_parts(dir, &manifest, Some(cache));
    Ok(Some(Snapshot {
        manifest,
        invalid_parts,
        _pin: pin,
    }))
}

fn cached_or_read_manifest(
    generation: u64,
    file: &File,
    metadata: &fs::Metadata,
    manifest_cache: Option<&Mutex<Option<(PartFileIdentity, Arc<Manifest>)>>>,
) -> io::Result<Arc<Manifest>> {
    let identity = PartFileIdentity::from_metadata(metadata);
    if let (Some(cache), Some(identity)) = (manifest_cache, identity) {
        let guard = cache.lock().expect("manifest cache poisoned");
        if let Some((cached_identity, manifest)) = guard.as_ref()
            && *cached_identity == identity
            && manifest.generation == generation
        {
            return Ok(Arc::clone(manifest));
        }
    }
    let manifest = Arc::new(read_manifest(generation, file)?);
    if let (Some(cache), Some(identity)) = (manifest_cache, identity) {
        *cache.lock().expect("manifest cache poisoned") = Some((identity, Arc::clone(&manifest)));
    }
    Ok(manifest)
}

fn verify_manifest_parts(
    dir: &Path,
    manifest: &Manifest,
    cache: Option<&Mutex<VerifiedPartCache>>,
) -> Vec<(String, io::Error)> {
    manifest
        .entries
        .iter()
        .filter_map(|entry| {
            let result = match cache {
                Some(cache) => cache
                    .lock()
                    .expect("verified cache poisoned")
                    .verify(dir, entry),
                None => entry.verify(dir),
            };
            result.err().map(|error| (entry.filename.clone(), error))
        })
        .collect()
}

fn load_current_inner(
    dir: &Path,
    cache: Option<&Mutex<VerifiedPartCache>>,
    manifest_cache: Option<&Mutex<Option<(PartFileIdentity, Arc<Manifest>)>>>,
) -> io::Result<LoadReport> {
    let lock = open_lock(&dir.join(".archive.lock"))?;
    FileExt::lock_shared(&lock)?;
    let inventory = Inventory::read(dir)?;
    crate::sync_all(&File::open(dir)?)?;
    let snapshot = if let Some((&generation, path)) = inventory.manifests.last_key_value() {
        let pin = File::open(path)?;
        FileExt::lock_shared(&pin)?;
        let metadata = pin.metadata()?;
        Some((
            cached_or_read_manifest(generation, &pin, &metadata, manifest_cache)?,
            pin,
        ))
    } else {
        None
    };
    let mut orphans = inventory.parts;
    for (&generation, path) in &inventory.manifests {
        let manifest;
        let entries = match &snapshot {
            Some((current, _)) if current.generation == generation => &current.entries,
            _ => {
                manifest = read_manifest(generation, &File::open(path)?)?;
                &manifest.entries
            }
        };
        for entry in entries {
            orphans.remove(&entry.filename);
        }
    }
    drop(lock);

    let snapshot = snapshot.map(|(manifest, pin)| {
        let invalid_parts = verify_manifest_parts(dir, &manifest, cache);
        Snapshot {
            manifest,
            invalid_parts,
            _pin: pin,
        }
    });
    Ok(LoadReport {
        snapshot,
        orphan_parts: orphans
            .into_iter()
            .map(|filename| dir.join(filename))
            .collect(),
    })
}

/// Use generation 1 for the initial snapshot and compare-and-swap subsequent generations.
/// Retrying the identical current manifest is safe after an ambiguous commit.
#[cfg(test)]
pub(crate) fn commit(dir: &Path, manifest: &Manifest) -> io::Result<()> {
    commit_inner(dir, manifest, false, None)
}

pub(crate) fn commit_cached(
    dir: &Path,
    manifest: &Manifest,
    cache: &Mutex<VerifiedPartCache>,
) -> io::Result<()> {
    commit_inner(dir, manifest, false, Some(cache))
}

pub(crate) fn commit_unpinned_cached(
    dir: &Path,
    manifest: &Manifest,
    cache: &Mutex<VerifiedPartCache>,
) -> io::Result<()> {
    commit_inner(dir, manifest, true, Some(cache))
}

fn commit_inner(
    dir: &Path,
    manifest: &Manifest,
    require_unpinned: bool,
    cache: Option<&Mutex<VerifiedPartCache>>,
) -> io::Result<()> {
    let _lock = lock_exclusive(dir)?;
    manifest.validate()?;
    let inventory = Inventory::read(dir)?;
    let current = inventory.manifests.last_key_value();
    let directory = File::open(dir)?;
    let expected = current.map_or(Some(1), |(&generation, _)| generation.checked_add(1));
    let retry = if let Some((&generation, path)) = current {
        generation == manifest.generation
            && read_manifest(generation, &File::open(path)?)? == *manifest
    } else {
        false
    };
    if !retry && expected != Some(manifest.generation) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "manifest generation is not the successor of the current generation",
        ));
    }
    let _current_pin = if let Some((_, path)) = current.filter(|_| require_unpinned) {
        let file = File::open(path)?;
        if !try_exclusive(&file)? {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "current manifest generation is pinned",
            ));
        }
        Some(file)
    } else {
        None
    };
    if let Some(cache) = cache {
        let mut cache = cache.lock().expect("verified cache poisoned");
        for entry in &manifest.entries {
            cache.verify(dir, entry)?;
        }
    } else {
        for entry in &manifest.entries {
            entry.verify(dir)?;
        }
    }
    if retry {
        return sync_published_manifest(dir, &directory);
    }
    crate::sync_all(&directory)?;
    let final_name = format!("manifest-{}.json", manifest.generation);
    let temp_path = dir.join(format!("{final_name}.tmp"));
    let temp = File::create(&temp_path)?;
    let mut writer = BufWriter::new(&temp);
    serde_json::to_writer(&mut writer, manifest)?;
    writer.flush()?;
    crate::sync_all(&temp)?;
    fs::rename(temp_path, dir.join(final_name))?;
    sync_published_manifest(dir, &directory)
}

fn sync_published_manifest(dir: &Path, directory: &File) -> io::Result<()> {
    #[cfg(test)]
    let sync = if FAIL_NEXT_MANIFEST_SYNC.replace(false) {
        Err(io::Error::other("injected post-rename sync failure"))
    } else {
        crate::sync_all(&directory)
    };
    #[cfg(not(test))]
    let sync = crate::sync_all(&directory);
    sync.map_err(|error| {
        io::Error::new(
            error.kind(),
            ManifestRenamed {
                directory: dir.to_path_buf(),
                error,
            },
        )
    })
}

/// Run reclamation while query pin acquisition and manifest publication are excluded.
pub(crate) fn with_unpinned_generations(
    dir: &Path,
    action: impl FnOnce(Option<Manifest>) -> io::Result<()>,
) -> io::Result<()> {
    let _lock = lock_exclusive(dir)?;
    let inventory = Inventory::read(dir)?;
    let mut pins = Vec::new();
    let mut current = None;
    for (&generation, path) in &inventory.manifests {
        let file = File::open(path)?;
        if !try_exclusive(&file)? {
            return Ok(());
        }
        current = Some(read_manifest(generation, &file)?);
        pins.push(file);
    }
    action(current)
}

/// Retain the newest generations and all active snapshots. A zero retention still keeps current.
/// Unreferenced parts with no committed provenance are left for recovery to inspect.
pub(crate) fn reclaim(dir: &Path, keep_generations: u64, active_readers: &[u64]) -> io::Result<()> {
    let _lock = lock_exclusive(dir)?;
    let inventory = Inventory::read(dir)?;
    if active_readers
        .iter()
        .any(|generation| !inventory.manifests.contains_key(generation))
    {
        return Err(invalid_data(
            "active reader references a missing generation",
        ));
    }

    let mut newest = keep_generations.max(1);
    let mut kept_parts = HashSet::new();
    let mut retired_parts = BTreeSet::new();
    let mut retired_manifests = Vec::new();
    for (&generation, path) in inventory.manifests.iter().rev() {
        let file = File::open(path)?;
        let manifest = read_manifest(generation, &file)?;
        let filenames = manifest.entries.into_iter().map(|entry| entry.filename);
        let keep = newest > 0 || active_readers.contains(&generation);
        newest = newest.saturating_sub(1);
        if !keep && try_exclusive(&file)? {
            retired_manifests.push(path);
            retired_parts.extend(filenames);
            continue;
        }
        kept_parts.extend(filenames);
    }
    if retired_manifests.is_empty() {
        return Ok(());
    }

    let directory = File::open(dir)?;
    crate::sync_all(&directory)?;
    for path in retired_manifests {
        fs::remove_file(path)?;
    }
    crate::sync_all(&directory)?;
    for filename in retired_parts {
        if !kept_parts.contains(&filename) {
            match fs::remove_file(dir.join(filename)) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
    }
    crate::sync_all(&directory)
}

struct Inventory {
    manifests: BTreeMap<u64, PathBuf>,
    parts: BTreeSet<String>,
}

impl Inventory {
    fn read(dir: &Path) -> io::Result<Self> {
        let mut manifests = BTreeMap::new();
        let mut parts = BTreeSet::new();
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
                .and_then(|name| name.strip_suffix(".json"))
                .and_then(|number| number.parse::<u64>().ok())
                .filter(|generation| name == format!("manifest-{generation}.json"))
            {
                manifests.insert(generation, entry.path());
            } else if name.ends_with(".parquet") {
                parts.insert(name);
            }
        }
        Ok(Self { manifests, parts })
    }
}

pub(crate) fn read_manifest(generation: u64, file: &File) -> io::Result<Manifest> {
    let manifest: Manifest = serde_json::from_reader(BufReader::new(file))?;
    if manifest.generation != generation || generation == 0 {
        return Err(invalid_data("manifest generation disagrees with filename"));
    }
    manifest.validate()?;
    Ok(manifest)
}

fn open_lock(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
}

pub(crate) fn lock_exclusive(dir: &Path) -> io::Result<File> {
    let lock = open_lock(&dir.join(".archive.lock"))?;
    FileExt::lock_exclusive(&lock)?;
    Ok(lock)
}

pub(crate) fn lock_writer(dir: &Path) -> io::Result<File> {
    let lock = open_lock(&dir.join(".traffic-writer.lock"))?;
    if try_exclusive(&lock)? {
        return Ok(lock);
    }
    // Test binaries fork: a child test process inherits a duplicate of every
    // open file description until it execs, which keeps this flock held for a
    // moment after the owning engine in the parent was dropped. Production has
    // one writer process and never forks, so only tests tolerate that window
    // instead of failing an unrelated reopen.
    #[cfg(test)]
    if retry_exclusive(&lock)? {
        return Ok(lock);
    }
    Err(io::Error::new(
        io::ErrorKind::WouldBlock,
        "traffic writer is active",
    ))
}

#[cfg(test)]
fn retry_exclusive(lock: &File) -> io::Result<bool> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(5));
        if try_exclusive(lock)? {
            return Ok(true);
        }
    }
    Ok(false)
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

pub(crate) fn fingerprint(path: &Path) -> io::Result<(u64, String)> {
    fingerprint_checked(path, || Ok(()))
}

#[cfg(test)]
thread_local! {
    pub(crate) static FINGERPRINT_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn fingerprint_checked(
    path: &Path,
    mut check_deadline: impl FnMut() -> io::Result<()>,
) -> io::Result<(u64, String)> {
    let mut file = File::open(path)?;
    #[cfg(test)]
    FINGERPRINT_READS.with(|reads| reads.set(reads.get() + 1));
    let mut hasher = Sha256::new();
    let mut bytes = [0; 16 * 1024];
    let mut size = 0;
    loop {
        check_deadline()?;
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

fn invalid_data(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

#[cfg(test)]
mod tests;
