//! Immutable archive snapshots. The highest final manifest is the publication point.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use fs2::FileExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::archive::ArchiveState;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct PartEntry {
    pub filename: String,
    pub row_count: u64,
    pub min_bucket_ms: i64,
    pub max_bucket_ms: i64,
    pub size_bytes: u64,
    pub sha256: String,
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
    manifest: Manifest,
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
pub(crate) fn load_current(dir: &Path) -> io::Result<LoadReport> {
    let lock = open_lock(&dir.join(".archive.lock"))?;
    FileExt::lock_shared(&lock)?;
    let inventory = Inventory::read(dir)?;
    // A previous writer may have stopped after rename and before the directory sync.
    File::open(dir)?.sync_all()?;
    let snapshot = if let Some((&generation, path)) = inventory.manifests.last_key_value() {
        let pin = File::open(path)?;
        FileExt::lock_shared(&pin)?;
        Some((read_manifest(generation, &pin)?, pin))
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
        let invalid_parts = manifest
            .entries
            .iter()
            .filter_map(|entry| {
                entry
                    .verify(dir)
                    .err()
                    .map(|error| (entry.filename.clone(), error))
            })
            .collect();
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
pub(crate) fn commit(dir: &Path, manifest: &Manifest) -> io::Result<()> {
    commit_inner(dir, manifest, false)
}

pub(crate) fn commit_unpinned(dir: &Path, manifest: &Manifest) -> io::Result<()> {
    commit_inner(dir, manifest, true)
}

fn commit_inner(dir: &Path, manifest: &Manifest, require_unpinned: bool) -> io::Result<()> {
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
    for entry in &manifest.entries {
        entry.verify(dir)?;
    }
    // Order the durable part names before the new manifest name.
    directory.sync_all()?;
    if retry {
        return Ok(());
    }
    let final_name = format!("manifest-{}.json", manifest.generation);
    let temp_path = dir.join(format!("{final_name}.tmp"));
    let temp = File::create(&temp_path)?;
    let mut writer = BufWriter::new(&temp);
    serde_json::to_writer(&mut writer, manifest)?;
    writer.flush()?;
    temp.sync_all()?;
    fs::rename(temp_path, dir.join(final_name))?;
    directory.sync_all()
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
    directory.sync_all()?;
    for path in retired_manifests {
        fs::remove_file(path)?;
    }
    // A crash during reclaim can leave orphans, but never a manifest pointing to deleted data.
    directory.sync_all()?;
    for filename in retired_parts {
        if !kept_parts.contains(&filename) {
            match fs::remove_file(dir.join(filename)) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
    }
    directory.sync_all()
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

fn read_manifest(generation: u64, file: &File) -> io::Result<Manifest> {
    let manifest: Manifest = serde_json::from_reader(BufReader::new(file))?;
    if manifest.generation != generation || generation == 0 {
        return Err(invalid_data("manifest generation disagrees with filename"));
    }
    manifest.validate()?;
    Ok(manifest)
}

// The store owns this local directory and never replaces the lock file. All mutations use
// the exclusive lock. Existing snapshots pin a manifest separately while doing query I/O.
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
    let lock = open_lock(&dir.join(".v2-writer.lock"))?;
    if !try_exclusive(&lock)? {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "V2 writer is active",
        ));
    }
    Ok(lock)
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
