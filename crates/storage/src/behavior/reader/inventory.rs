use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufReader};
use std::path::{Component, Path, PathBuf};

use arrow_array::{Array, Int64Array, StringArray, UInt64Array};
use parquet::arrow::{ProjectionMask, arrow_reader::ParquetRecordBatchReaderBuilder as Builder};
use parquet::file::statistics::Statistics;
use serde::{Deserialize, Serialize, de::IgnoredAny};

use super::{FrozenBehaviorReader, SnapshotInconsistent, check, invalid};
use crate::archive::ArchiveState;
use crate::cold::contrib::contrib_batch;
use crate::cold::manifest::{
    ArchiveKind, ColdManifest, ColdState, ContribArchiveState, SessionArchiveState, hour_floor,
};
use crate::engine::{self, FrozenSession, session_id_string};
use crate::ingest::FrozenDictionary;
use crate::manifest::{PartFileIdentity, fingerprint, read_manifest};

/// Capture-time configuration. Never infer a disabled archive from missing files.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ColdEnablement {
    pub contributions: bool,
    pub sessions: bool,
}

impl Default for ColdEnablement {
    fn default() -> Self {
        Self {
            contributions: true,
            sessions: true,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FrozenFile {
    pub size_bytes: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SessionDrops {
    pub dropped_contributions: u64,
    pub first_ms: Option<i64>,
    pub last_ms: Option<i64>,
}

impl SessionDrops {
    fn observe(&mut self, count: u64, first: i64, last: i64) -> io::Result<()> {
        if count > 0 {
            self.dropped_contributions = self
                .dropped_contributions
                .checked_add(count)
                .ok_or_else(invalid)?;
            self.first_ms = Some(self.first_ms.map_or(first, |old| old.min(first)));
            self.last_ms = Some(self.last_ms.map_or(last, |old| old.max(last)));
        }
        Ok(())
    }
}

/// Trusted external inventory captured at a stopped checkpoint or atomic cut.
/// File names are compared with a fresh walk, never used as input paths.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrozenSnapshotInventory {
    pub version: u32,
    pub files: BTreeMap<PathBuf, FrozenFile>,
    pub cold: ColdEnablement,
    pub seal_sha256: String,
    pub through: Option<u64>,
    pub traffic_generation: u64,
    pub checkpoint: u64,
    pub contribution_generation: Option<u64>,
    pub session_generation: Option<u64>,
    pub session_drops: Option<SessionDrops>,
}

impl FrozenSnapshotInventory {
    /// Capture only a quiescent, fully checkpointed traffic directory. Keep
    /// the resulting JSON outside the directory, together with its provenance.
    ///
    /// # Errors
    /// Rejects a changing, unsealed or inconsistent cut.
    pub fn capture(
        root: impl AsRef<Path>,
        cold: ColdEnablement,
    ) -> Result<Self, SnapshotInconsistent> {
        Ok(load(root.as_ref(), cold, None)?.inventory)
    }
}

pub(super) type Identities = BTreeMap<PathBuf, Option<PartFileIdentity>>;

fn walk(dir: &Path, root: &Path, files: &mut Identities) -> io::Result<()> {
    check(fs::symlink_metadata(dir)?.is_dir())?;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let path = entry.path();
        if kind.is_dir() {
            walk(&path, root, files)?;
        } else {
            let relative = path.strip_prefix(root).map_err(io::Error::other)?;
            check(
                kind.is_file()
                    && relative.to_str().is_some()
                    && relative.extension().is_none_or(|ext| ext != "tmp"),
            )?;
            files.insert(relative.to_owned(), PartFileIdentity::read(&path)?);
        }
    }
    Ok(())
}

fn identities(root: &Path) -> io::Result<Identities> {
    let mut prefix = PathBuf::new();
    for component in root.components() {
        check(component != Component::ParentDir)?;
        prefix.push(component);
        check(!fs::symlink_metadata(&prefix)?.is_symlink())?;
    }
    let mut files = Identities::new();
    walk(root, root, &mut files)?;
    Ok(files)
}

fn digest(path: &Path) -> io::Result<FrozenFile> {
    let (size_bytes, sha256) = fingerprint(path)?;
    Ok(FrozenFile { size_bytes, sha256 })
}

impl FrozenBehaviorReader {
    pub(super) fn unchanged(&self) -> io::Result<()> {
        let files = identities(&self.root)?;
        check(files == self.identities)?;
        // On platforms without stable file identities re-hash instead.
        for (path, id) in files {
            if id.is_none() {
                check(self.inventory.files[&path] == digest(&self.root.join(path))?)?;
            }
        }
        Ok(())
    }
}

fn head(dir: &Path) -> io::Result<Option<u64>> {
    let mut generation = None;
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name();
        let name = name.to_str().ok_or_else(invalid)?;
        if let Some(number) = name.strip_prefix("manifest-") {
            let n: u64 = number
                .strip_suffix(".json")
                .ok_or_else(invalid)?
                .parse()
                .map_err(io::Error::other)?;
            check(n > 0 && name == format!("manifest-{n}.json"))?;
            generation = generation.max(Some(n));
        }
    }
    Ok(generation)
}

fn parquet(path: &Path, count: u64) -> io::Result<Builder<File>> {
    let reader = Builder::try_new(File::open(path)?).map_err(io::Error::other)?;
    check(u64::try_from(reader.metadata().file_metadata().num_rows()) == Ok(count))?;
    Ok(reader)
}

fn cold_head<S: ColdState>(root: &Path, enabled: bool) -> io::Result<Option<ColdManifest<S>>> {
    let dir = root.join(S::kind().dir_name());
    if !enabled && !dir.try_exists()? {
        return Ok(None);
    }
    let Some(generation) = head(&dir)? else {
        for entry in fs::read_dir(dir)? {
            let name = entry?.file_name();
            let name = name.to_str().ok_or_else(invalid)?;
            check(
                !name.starts_with(S::kind().part_prefix())
                    && !name.starts_with(S::kind().index_prefix()),
            )?;
        }
        return Ok(None);
    };
    let manifest: ColdManifest<S> = serde_json::from_reader(BufReader::new(File::open(
        dir.join(format!("manifest-{generation}.json")),
    )?))?;
    check(manifest.generation == generation && (enabled || manifest.entries.is_empty()))?;
    let mut seqs = HashSet::new();
    for part in &manifest.entries {
        check(part.hour_bucket_ms >= 0 && part.time_bounds().0 >= 0 && seqs.insert(part.seq))?;
    }
    check(
        manifest
            .entries
            .iter()
            .try_fold(0u64, |n, e| n.checked_add(e.row_count))
            == Some(manifest.total_rows),
    )?;
    manifest.validate()?;
    for (key, seq) in &manifest.superseded_sessions {
        check(*seq > 0 && *seq <= manifest.next_seq && !key.is_empty())?;
        if S::kind() == ArchiveKind::Contrib {
            let mut fields = key.splitn(3, ':');
            let gateway: u64 = fields
                .next()
                .ok_or_else(invalid)?
                .parse()
                .map_err(io::Error::other)?;
            let hour: i64 = fields
                .next()
                .ok_or_else(invalid)?
                .parse()
                .map_err(io::Error::other)?;
            let id = fields.next().ok_or_else(invalid)?;
            check(
                hour >= 0
                    && hour_floor(hour) == hour
                    && !id.is_empty()
                    && *key == format!("{gateway}:{hour}:{id}"),
            )?;
        }
    }
    for part in &manifest.entries {
        part.verify_both(&dir)?;
        S::validate_sidecar(&dir.join(&part.index_filename), part)?;
        if S::kind() == ArchiveKind::Contrib {
            let builder = parquet(&dir.join(&part.filename), part.row_count)?;
            check(*builder.schema() == contrib_batch(&[])?.schema())?;
            let (mut min, mut max) = (i64::MAX, i64::MIN);
            for group in builder.metadata().row_groups() {
                // Schema equality above fixes minute_start_ms at column 2.
                let Some(Statistics::Int64(stats)) = group.column(2).statistics() else {
                    return Err(invalid());
                };
                min = min.min(*stats.min_opt().ok_or_else(invalid)?);
                max = max.max(*stats.max_opt().ok_or_else(invalid)?);
            }
            check(
                (min, max) == part.time_bounds()
                    && [min, max].iter().all(|&t| {
                        t >= 0 && hour_floor(t) == part.hour_bucket_ms && t % super::MINUTE_MS == 0
                    }),
            )?;
        }
    }
    Ok(Some(manifest))
}

// This projection deliberately excludes addresses and ports. It only checks
// retained drop evidence, independently of the contribution scan.
fn session_drops(
    root: &Path,
    manifest: &ColdManifest<SessionArchiveState>,
    hot: &HashSet<String>,
) -> io::Result<SessionDrops> {
    let mut summary = SessionDrops::default();
    for part in &manifest.entries {
        let builder = parquet(
            &root
                .join(ArchiveKind::Sessions.dir_name())
                .join(&part.filename),
            part.row_count,
        )?;
        let columns = [
            "session_id",
            "started_at_ms",
            "last_seen_at_ms",
            "dropped_contributions",
        ];
        let indices = columns
            .iter()
            .map(|name| builder.schema().index_of(name).map_err(io::Error::other))
            .collect::<io::Result<Vec<_>>>()?;
        let mask = ProjectionMask::leaves(builder.parquet_schema(), indices);
        let mut count = 0;
        for batch in builder
            .with_projection(mask)
            .with_batch_size(512)
            .build()
            .map_err(io::Error::other)?
        {
            let batch = batch.map_err(io::Error::other)?;
            let col = |name| {
                batch
                    .column_by_name(name)
                    .filter(|c| c.null_count() == 0)
                    .ok_or_else(invalid)
            };
            let ids = col("session_id")?
                .as_any()
                .downcast_ref::<StringArray>()
                .ok_or_else(invalid)?;
            let first = col("started_at_ms")?
                .as_any()
                .downcast_ref::<Int64Array>()
                .ok_or_else(invalid)?;
            let last = col("last_seen_at_ms")?
                .as_any()
                .downcast_ref::<Int64Array>()
                .ok_or_else(invalid)?;
            let drops = col("dropped_contributions")?
                .as_any()
                .downcast_ref::<UInt64Array>()
                .ok_or_else(invalid)?;
            count += batch.num_rows() as u64;
            for i in 0..batch.num_rows() {
                let id = ids.value(i);
                if last.value(i) >= manifest.state.sessions_retained_from_ms
                    && !hot.contains(id)
                    && manifest
                        .superseded_sessions
                        .get(id)
                        .is_none_or(|&seq| part.seq >= seq)
                {
                    summary.observe(drops.value(i), first.value(i), last.value(i))?;
                }
            }
        }
        check(count == part.row_count)?;
    }
    Ok(summary)
}

fn projection(root: &Path, checkpoint: u64, state: ArchiveState) -> io::Result<Vec<FrozenSession>> {
    type Projection = (
        u32,
        u64,
        ArchiveState,
        IgnoredAny,
        IgnoredAny,
        Vec<FrozenSession>,
        u64,
        u64,
        IgnoredAny,
        IgnoredAny,
        IgnoredAny,
    );
    let file = File::open(root.join(format!("projection-{checkpoint}.json.zst")))?;
    let decoder = zstd::stream::read::Decoder::new(file)?;
    let (version, generation, embedded, _, _, sessions, ..): Projection =
        serde_json::from_reader(BufReader::new(decoder))?;
    check(version == engine::PROJECTION_VERSION && generation == checkpoint && embedded == state)?;
    let mut keys = HashSet::new();
    for session in &sessions {
        let key = session.fact.key;
        check(
            keys.insert(key)
                && key.client_ip.is_ipv4() == key.remote_ip.is_ipv4()
                && key.client_ip.is_ipv4() == (key.ip_version == engine::IpVersion::V4),
        )?;
        for fact in session.minutes() {
            check(fact.bucket_start_ms >= state.layout.day_from())?;
            super::verify_key(key, &fact)?;
        }
    }
    Ok(sessions)
}

pub(super) fn load(
    root: &Path,
    cold: ColdEnablement,
    expected: Option<&FrozenSnapshotInventory>,
) -> io::Result<FrozenBehaviorReader> {
    let identities = identities(root)?;
    let files = identities
        .keys()
        .map(|path| Ok((path.clone(), digest(&root.join(path))?)))
        .collect::<io::Result<BTreeMap<_, _>>>()?;
    check(expected.is_none_or(|inv| inv.files == files))?;
    let dir = root.join("traffic-archive");
    let generation = head(&dir)?.ok_or_else(invalid)?;
    let traffic = read_manifest(
        generation,
        &File::open(dir.join(format!("manifest-{generation}.json")))?,
    )?;
    let state = traffic.archive.ok_or_else(invalid)?;
    let checkpoint = traffic.checkpoint.ok_or_else(invalid)?;
    check(checkpoint > 0 && checkpoint <= generation)?;
    let limit = serde_json::from_reader(File::open(root.join("session-contribution-limit.json"))?)?;
    check(state.contribution_limit == Some(limit))?;
    for entry in traffic.entries {
        entry.verify_for_query(&dir, || Ok(()))?;
        parquet(&dir.join(&entry.filename), entry.row_count)?;
    }
    let dict = FrozenDictionary::load(root, state.through)?;
    let hot = projection(root, checkpoint, state)?;
    let contrib = cold_head::<ContribArchiveState>(root, cold.contributions)?;
    let sessions = cold_head::<SessionArchiveState>(root, cold.sessions)?;
    let mut retained = state.layout.day_from();
    if let Some(head) = &contrib {
        check(
            head.state
                .checkpoint
                .is_some_and(|cp| cp > 0 && cp <= checkpoint)
                && head.state.through <= state.through
                && head.state.through.is_some()
                && head.state.retained_from_ms % super::MINUTE_MS == 0,
        )?;
        retained = retained.max(head.state.retained_from_ms);
    }
    let mut drops = SessionDrops::default();
    if let Some(head) = &sessions {
        check(head.state.checkpoint <= Some(checkpoint) && head.state.through <= state.through)?;
        let hot_ids = hot
            .iter()
            .filter_map(|s| {
                let key = s.fact.key;
                Some(session_id_string(
                    &key,
                    dict.resolve(engine::DictionaryKind::Gateway, key.gateway_id.0)?,
                ))
            })
            .collect();
        drops = session_drops(root, head, &hot_ids)?;
    }
    let inventory = FrozenSnapshotInventory {
        version: 1,
        seal_sha256: files
            .get(Path::new("ingest-seal.json"))
            .ok_or_else(invalid)?
            .sha256
            .clone(),
        files,
        cold,
        through: state.through,
        traffic_generation: generation,
        checkpoint,
        contribution_generation: contrib.as_ref().map(|m| m.generation),
        session_generation: sessions.as_ref().map(|m| m.generation),
        session_drops: expected
            .is_none_or(|e| e.session_drops.is_some())
            .then(|| drops.clone()),
    };
    check(expected.is_none_or(|e| *e == inventory))?;
    let reader = FrozenBehaviorReader {
        root: root.to_owned(),
        inventory,
        identities,
        dict,
        hot,
        contrib,
        retained,
        loss: engine::frozen_detail_loss(root),
        drops,
    };
    reader.unchanged()?;
    Ok(reader)
}
