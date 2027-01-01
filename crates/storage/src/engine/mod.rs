//! Single-writer journal-backed traffic storage engine, independent of the collector.

use std::cell::OnceCell;
use std::collections::{
    BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet, VecDeque, btree_map::Entry,
};
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, ErrorKind, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroUsize;
use std::ops::Bound::{Excluded, Included, Unbounded};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use netqmon_protocol::v1::{Direction, FlowDelta, FlowLifecycle, FlowScope, TelemetryBatch};
use serde::{
    Deserialize, Serialize,
    de::Deserializer,
    ser::{SerializeSeq, Serializer},
};

use crate::aggregate::{AggregateError, Correction, Counter, FactRef, HotAggregator};
use crate::archive::{Archive, ArchiveState, TierLayout};
pub use crate::archive::{RoutedTraffic, Tier, TrafficRetention};
use crate::cold::contrib::{CidxLookup, ColdContribRow, ContribArchive, ContribCorrections};
use crate::cold::manifest::{
    ArchiveKind, ColdDictRefs, ColdPartStats, ColdQuerySnapshot, ContribArchiveState,
    SessionArchiveState, serialized_size,
};
use crate::cold::session::{
    ColdRowGroupPlan, ColdRowGroupRowIter, ColdSessionPageStats, ColdSessionRow,
    ColdUniqueCountStats, FilteredColdMatch, FilteredColdRowGroupIter, HotSessionCandidate,
    SessionArchive,
};
use crate::cold::xxh3::xxh3_64;
use crate::dedup::BatchIdentity;
pub use crate::dictionary::DictionaryKind;
use crate::dictionary::DictionaryKind::{
    Application, Boot, Category, Device, Domain, Gateway, Organization, PolicyFlow, Protocol,
    RemoteIp,
};
use crate::ingest::{AcceptOutcome, DurabilityPipeline};
use crate::insight_minutes::{
    ContributionMeta, InsightCounts, InsightDelta, InsightKey, InsightMinutes,
};
use crate::journal::JournalRecord;
use crate::manifest::Snapshot;
use crate::query::{QueryEngine, QueryError, QueryLimits, SessionScanBudget};
use crate::store::{count_sessions, has_traffic};
use crate::{FlowAttribution, PersistDisposition};

pub use crate::fact::{
    ApplicationId, BootId, CategoryId, DeviceId, DomainId, FlowSessionFact, FlowSessionKey,
    GatewayId, IpVersion, OrganizationId, PolicyFlowId, PolicyFlowRef, ProtocolId, RemoteIpId,
    TrafficFact,
};
pub use crate::store::TimeWindow;

mod behavior;
mod client_scan;
mod maintenance;
mod projection;
mod session;
mod session_query;
mod summaries;

pub use session_query::DiagnosticsColdScan;
mod types;

pub use behavior::{BehaviorChange, BehaviorChanges, InternetSlice, clickhouse_behavior_changes};
pub use client_scan::ClientAssociationRecord;
use projection::*;
use session::*;
use session_query::*;
use summaries::*;
use types::*;
pub use types::{
    AppClassificationSummary, DestinationMetadata, FlowGroupSessionStats, FlowSessionRecord,
    InsightRow, InsightWindow, MaintainRetentionError, OwnedSessionRecord, RecognitionSessionGroup,
    RecognitionSessionSummary, RetentionCommitStage, SessionClientScanStats, SessionCountsSummary,
    SessionDictMatch, SessionPageFilter, SessionPageFilteredStats, session_id_string,
};

pub(crate) const FIRST_SEQ: u64 = 0;
pub(crate) const PROJECTION_VERSION: u32 = 5;

/// Archives whose manifest part count exceeds the early-compaction trigger.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ArchiveCompactionNeeds {
    pub traffic: bool,
    pub sessions: bool,
    pub contrib: bool,
}

impl ArchiveCompactionNeeds {
    /// True when any archive is above the trigger.
    #[must_use]
    pub fn any(self) -> bool {
        self.traffic || self.sessions || self.contrib
    }
}

fn compaction_needs_for_counts(
    traffic_parts: usize,
    session_parts: usize,
    contrib_parts: usize,
    max_parts: usize,
) -> ArchiveCompactionNeeds {
    let exceeds = |parts: usize| max_parts > 0 && parts > max_parts;
    ArchiveCompactionNeeds {
        traffic: exceeds(traffic_parts),
        sessions: exceeds(session_parts),
        contrib: exceeds(contrib_parts),
    }
}

fn projection_checkpoint_interval_ms() -> u64 {
    std::env::var("NETQMON_PROJECTION_CHECKPOINT_INTERVAL_MS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(0)
}

const COMPACTION_PART_TRIGGER_PARTS: usize = crate::query::DEFAULT_SCAN_PARTS / 2;
const DEFAULT_CONTRIBUTION_LIMIT: usize = 4096;
const CONTRIBUTION_COOLING_WINDOW_MS: i64 = crate::aggregate::ATTRIBUTION_WINDOW_MS;

const DEFAULT_MAX_APP_ORG_ENTRIES: usize = 4_096;
const DEFAULT_MAX_DEST_META_ENTRIES: usize = 16_384;
const DEFAULT_MAX_GROUP_SESSION_ENTRIES: usize = 4_096;
const DEFAULT_MAX_SUMMARY_DEVICES_PER_KEY: usize = 4_096;
const DEFAULT_MAX_DEVICE_TRAFFIC_TIMESTAMPS: usize = 65_536;
const MAX_COLD_APP_CLIENT_LAST_SEEN: usize = 262_144;
const DEFAULT_MAX_TIMESTAMPS_PER_DEVICE: usize = 4_096;

const HOT_CONTRIB_BUDGET_ENV: &str = "NETQMON_HOT_CONTRIB_MAX_BYTES";
const COLD_CONTRIB_BUDGET_ENV: &str = "NETQMON_COLD_CONTRIB_MAX_BYTES";
const COLD_DISK_BUDGET_ENV: &str = "NETQMON_COLD_DISK_MAX_BYTES";
const CONTRIB_TEMP_BUDGET_ENV: &str = "NETQMON_CONTRIB_TEMP_MAX_BYTES";
const COMPACT_TEMP_BUDGET_ENV: &str = "NETQMON_COMPACT_TEMP_MAX_BYTES";
const DEFAULT_HOT_CONTRIB_BUDGET: u64 = 8 * 1024 * 1024;
const HOT_CONTRIB_BYTES_PER_ENTRY: u64 = 256;
const COOLING_PROBE_INTERVAL_MS: u64 = 15_000;
const DEFAULT_COLD_CONTRIB_BUDGET: u64 = 4 * 1024 * 1024 * 1024;
const DEFAULT_CONTRIB_TEMP_BUDGET: u64 = 256 * 1024 * 1024;
const FILESYSTEM_HEADROOM_BYTES: u64 = 1024 * 1024;
const COLD_PART_OVERHEAD_BYTES: u64 = 16 * 1024;
const COLD_FIXED_ROW_BYTES: u64 = 512;

const HOT_SESSION_EVICT_ENV: &str = "NETQMON_HOT_SESSION_EVICT";
const HOT_SESSION_BUDGET_ENV: &str = "NETQMON_HOT_SESSION_MAX_BYTES";
const DEFAULT_HOT_SESSION_BUDGET: u64 = 64 * 1024 * 1024;
const HOT_SESSION_INDEX_BYTES_PER_ENTRY: u64 = 128;

// Leave room for session metadata and unrelated collector allocations. Read
// resource files once per open, never during batch admission or journal replay.
fn contribution_target(session_limit: u64, memory: Option<u64>) -> u64 {
    (session_limit / 8)
        .min(memory.map_or(DEFAULT_HOT_CONTRIB_BUDGET, |bytes| bytes / 64))
        .min(64 * 1024 * 1024)
}

fn memory_ceiling() -> Option<u64> {
    let host = fs::read_to_string("/proc/meminfo").ok().and_then(|data| {
        data.lines().find_map(|line| {
            line.strip_prefix("MemTotal:")?
                .split_whitespace()
                .next()?
                .parse::<u64>()
                .ok()?
                .checked_mul(1024)
        })
    });
    let mut limit = host;
    let groups = fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    for (root, name, controller) in [
        ("/sys/fs/cgroup", "memory.max", ""),
        ("/sys/fs/cgroup/memory", "memory.limit_in_bytes", "memory"),
    ] {
        let root = Path::new(root);
        let relative = groups
            .lines()
            .find_map(|line| {
                let mut fields = line.splitn(3, ':');
                fields.next()?;
                fields
                    .next()?
                    .split(',')
                    .any(|c| c == controller)
                    .then_some(fields.next()?)
            })
            .unwrap_or("/")
            .trim_start_matches('/');
        let path = if Path::new(relative)
            .components()
            .all(|part| matches!(part, std::path::Component::Normal(_)))
        {
            root.join(relative)
        } else {
            root.to_owned()
        };
        for dir in path.ancestors().take_while(|dir| dir.starts_with(root)) {
            if let Some(bytes) = fs::read_to_string(dir.join(name))
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
            {
                limit = Some(limit.unwrap_or(u64::MAX).min(bytes));
            }
        }
    }
    limit
}

fn configured_budget(name: &str, default: u64) -> io::Result<u64> {
    match std::env::var(name) {
        Ok(value) => value.parse().map_err(invalid),
        Err(std::env::VarError::NotPresent) => Ok(default),
        Err(error) => Err(invalid(error)),
    }
}

fn configured_budget_pair(primary: &str, secondary: &str, default: u64) -> io::Result<u64> {
    let parse_opt = |name: &str| match std::env::var(name) {
        Ok(value) => value.parse::<u64>().map(Some).map_err(invalid),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(error) => Err(invalid(error)),
    };
    match (parse_opt(primary)?, parse_opt(secondary)?) {
        (Some(a), Some(b)) => Ok(a.min(b)),
        (Some(a), None) | (None, Some(a)) => Ok(a),
        (None, None) => Ok(default),
    }
}

fn capacity_exhausted(resource: &str) -> io::Error {
    let suffix = if resource == "hot session" {
        "budget exceeded"
    } else {
        "contribution budget exceeded"
    };
    io::Error::new(
        io::ErrorKind::StorageFull,
        format!("CapacityExhausted: {resource} {suffix}"),
    )
}

fn cold_contrib_enabled() -> bool {
    std::env::var("NETQMON_COLD_CONTRIB").as_deref() != Ok("false")
}

fn hot_session_evict_enabled() -> bool {
    !matches!(
        std::env::var(HOT_SESSION_EVICT_ENV).as_deref(),
        Ok("false" | "0")
    )
}
const STALE_OPEN_GRACE_MS: u64 = 30 * 60 * 1_000;

/// Absolute ceiling for resident sessions while the cold session archive is
/// failing. Reaching it is an explicit degradation: the oldest detail is
/// dropped with an error log, while rollup bytes stay accounted.
const SESSION_HARD_CEILING_FACTOR: usize = 2;

/// Floor for the degraded-mode ceiling so a small or zero configured cap cannot
/// turn a single unarchived session into an immediate detail drop.
const SESSION_HARD_CEILING_FLOOR: usize = 1_024;
/// Safety-valve upper bound on retained hot session rows when budget-driven
/// cold offloading cannot shrink the active window (for example burst un-ended flows).
const MAX_SESSIONS: usize = 32_768;
const CONTRIBUTION_LIMIT_FILE: &str = "session-contribution-limit.json";
const CONTRIBUTION_LIMIT_ENV: &str = "NETQMON_MAX_SESSION_CONTRIBUTIONS";

struct DurableContributionLimit(NonZeroUsize);

fn contribution_limit(
    dir: &Path,
    configured: Result<String, std::env::VarError>,
    archived: Option<NonZeroUsize>,
) -> io::Result<DurableContributionLimit> {
    let configured = match configured {
        Ok(value) => Some(value.parse::<NonZeroUsize>().map_err(invalid)?),
        Err(std::env::VarError::NotPresent) => None,
        Err(error) => return Err(invalid(error)),
    };
    let stored = match fs::read(dir.join(CONTRIBUTION_LIMIT_FILE)) {
        Ok(contents) => Some(serde_json::from_slice(&contents)?),
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    if archived
        .zip(stored)
        .is_some_and(|(archive, file)| archive != file)
    {
        return Err(invalid(
            "archive and store session contribution limits differ",
        ));
    }

    let durable = archived.or(stored);
    if configured
        .zip(durable)
        .is_some_and(|(env, limit)| env != limit)
    {
        return Err(invalid(
            "configured session contribution limit differs from the durable store limit",
        ));
    }
    let limit = durable
        .or(configured)
        .unwrap_or(NonZeroUsize::new(DEFAULT_CONTRIBUTION_LIMIT).unwrap());
    if stored.is_none() {
        crate::ingest::publish(dir, CONTRIBUTION_LIMIT_FILE, &limit)?;
    }
    Ok(DurableContributionLimit(limit))
}

#[derive(Clone, Copy, Debug)]
struct CachedAppClient {
    observation: AppClientLastSeen,
    id_hash: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ColdAppClientCacheKey {
    generation: u64,
    day_from: i64,
    retained_from: i64,
}

struct AppClientColdCache {
    key: ColdAppClientCacheKey,
    entries: std::sync::Arc<Vec<CachedAppClient>>,
}

impl AppClientColdCache {
    fn matches_hint(&self, generation: u64, day_from: i64) -> bool {
        self.key.generation == generation && self.key.day_from == day_from
    }

    fn matches_snapshot(&self, key: ColdAppClientCacheKey) -> bool {
        self.key == key
    }
}

/// Process-local session storage health plus the durable detail-loss marker.
#[derive(Clone, Debug, Default, Serialize)]
pub struct SessionStorageHealth {
    /// Maintenance ticks that returned an error since process start.
    pub maintenance_failures: u64,
    /// Traffic sessions kept hot because their cold row was not durable.
    pub retained_unarchived: u64,
    /// Session rows dropped by the degraded ceiling since process start.
    pub detail_dropped: u64,
    /// Duration of the last retention tick.
    pub last_tick_duration_ms: u64,
    pub last_error: Option<String>,
    pub detail_loss: SessionDetailLossView,
}

/// Durable summary of session detail that was dropped while the archive was
/// unavailable. Fixed size; no per-session state.
#[derive(Clone, Debug, Default, Serialize)]
pub struct SessionDetailLossView {
    /// False when the marker is missing or unreadable: completeness cannot be
    /// confirmed for the period before it was written.
    pub known: bool,
    pub rows: u64,
    pub bytes: u64,
    pub first_ms: Option<i64>,
    pub last_ms: Option<i64>,
    /// Completeness is confirmed only from this time onward.
    pub since_ms: Option<i64>,
}

/// Whether the durable marker describes committed state. A `Dirty` marker was
/// written ahead of a detail drop and is only an intent: it must never be
/// reported as complete coverage, because the checkpoint that persists the
/// drop may not have been published.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SessionDetailLossState {
    Dirty,
    #[default]
    Clean,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SessionDetailLossFile {
    version: u32,
    /// Defaults to `Clean` so a version-1 marker (written after the drop) is
    /// still interpreted conservatively as a completed summary.
    #[serde(default)]
    state: SessionDetailLossState,
    rows: u64,
    bytes: u64,
    first_ms: Option<i64>,
    last_ms: Option<i64>,
    since_ms: i64,
    updated_ms: i64,
}

impl SessionDetailLossFile {
    fn empty(state: SessionDetailLossState, now_ms: i64) -> Self {
        Self {
            version: SESSION_DETAIL_LOSS_VERSION,
            state,
            rows: 0,
            bytes: 0,
            first_ms: None,
            last_ms: None,
            since_ms: now_ms,
            updated_ms: now_ms,
        }
    }
}

/// Planned (or applied) detail loss, used for the write-ahead marker.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct DetailLossDelta {
    pub(super) rows: u64,
    pub(super) bytes: u64,
    pub(super) first_ms: i64,
    pub(super) last_ms: i64,
}

const SESSION_DETAIL_LOSS_FILE: &str = "session-detail-loss.json";
const SESSION_DETAIL_LOSS_VERSION: u32 = 2;
/// First retry delay after a marker write failure. The delay grows per failed
/// attempt up to [`DETAIL_LOSS_RETRY_MAX_MS`]; the cap keeps retries bounded and
/// prevents a tight loop while still recovering in-process.
const DETAIL_LOSS_RETRY_BASE_MS: u64 = 1_000;
const DETAIL_LOSS_RETRY_MAX_MS: u64 = 5 * 60 * 1_000;

fn read_session_detail_loss(dir: &Path) -> io::Result<Option<SessionDetailLossFile>> {
    match File::open(dir.join(SESSION_DETAIL_LOSS_FILE)) {
        Ok(file) => {
            let loss = serde_json::from_reader::<_, SessionDetailLossFile>(BufReader::new(file))
                .map_err(|error| io::Error::new(ErrorKind::InvalidData, error))?;
            // An unknown marker version cannot be interpreted: report
            // unconfirmed instead of assuming the old summary still applies.
            // Version 1 predates the dirty/clean split; it was written after
            // the drop, so it is treated as clean.
            Ok(matches!(loss.version, 1 | SESSION_DETAIL_LOSS_VERSION).then_some(loss))
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn persist_session_detail_loss(dir: &Path, loss: &SessionDetailLossFile) -> io::Result<()> {
    let temporary = dir.join(format!("{SESSION_DETAIL_LOSS_FILE}.tmp"));
    {
        let mut file = File::create(&temporary)?;
        serde_json::to_writer(&mut file, loss)
            .map_err(|error| io::Error::new(ErrorKind::InvalidData, error))?;
        crate::sync_all(&file)?;
    }
    fs::rename(&temporary, dir.join(SESSION_DETAIL_LOSS_FILE))?;
    // Best effort: some filesystems (notably APFS) reject fsync on a directory.
    if let Ok(directory) = File::open(dir) {
        let _ = crate::sync_all(&directory);
    }
    Ok(())
}

/// File-reclamation work detached from [`TrafficEngine`] so periodic
/// maintenance can drop the engine mutex before scanning directories, unlinking
/// retired files, and running directory `fsync`s.
pub struct DeferredReclaim {
    archive_dir: std::path::PathBuf,
    contrib_archive: Arc<ContribArchive>,
    session_archive: Option<Arc<SessionArchive>>,
    ingest_dir: std::path::PathBuf,
    segment_start: Option<u64>,
    committed_checkpoint: Option<u64>,
    tick_id: u64,
}

impl DeferredReclaim {
    /// Execute retired-file reclamation without holding the `TrafficEngine` lock.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if archive or journal directory cleanup fails.
    pub fn run(self) -> io::Result<()> {
        let stage_started = Instant::now();
        reclaim_dirs(
            &self.archive_dir,
            &self.contrib_archive,
            self.session_archive.as_deref(),
            &self.ingest_dir,
            self.segment_start,
            self.committed_checkpoint,
            false,
        )?;
        tracing::info!(
            target: "netqmon::maintenance",
            tick_id = self.tick_id,
            stage = "reclaim",
            elapsed_ms = stage_started.elapsed().as_millis() as u64,
            input_rows = 0u64,
            output_rows = 0u64,
            estimated_bytes = 0u64,
            executed = true,
            "maintenance stage complete"
        );
        Ok(())
    }
}

fn reclaim_dirs(
    archive_dir: &Path,
    contrib_archive: &ContribArchive,
    session_archive: Option<&SessionArchive>,
    ingest_dir: &Path,
    segment_start: Option<u64>,
    committed_checkpoint: Option<u64>,
    remove_projection_temps: bool,
) -> io::Result<()> {
    crate::manifest::reclaim(archive_dir, 1, &[])?;
    let committed_contrib = contrib_archive.latest_committed_generation(committed_checkpoint)?;
    let active_readers: Vec<u64> = committed_contrib.into_iter().collect();
    contrib_archive.store().reclaim(1, &active_readers)?;
    if let Some(archive) = session_archive {
        archive.store().reclaim(1, &[])?;
    }
    crate::manifest::with_unpinned_generations(archive_dir, |manifest| {
        let generation = manifest.as_ref().and_then(|manifest| manifest.checkpoint);
        let through = manifest.and_then(|manifest| {
            manifest.checkpoint?;
            manifest.archive?.through
        });
        crate::ingest::reclaim_segments_in_dir(ingest_dir, segment_start, through)?;
        let mut removed_projection = false;
        for entry in fs::read_dir(ingest_dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name
                .to_str()
                .and_then(|name| name.strip_prefix("projection-"))
            else {
                continue;
            };
            let temporary = name.ends_with(".tmp");
            if temporary && !remove_projection_temps {
                // Concurrent appends may be staging a newer `.tmp` checkpoint.
                continue;
            }
            let name = name.strip_suffix(".tmp").unwrap_or(name);
            let candidate = name
                .strip_suffix(".json.zst")
                .and_then(|name| name.parse::<u64>().ok());
            let should_remove = if remove_projection_temps {
                candidate.is_some() && (temporary || candidate != generation)
            } else {
                // When detached from the engine lock, only remove checkpoints
                // strictly older than the pinned manifest generation so a
                // concurrent hot-pressure checkpoint is never deleted.
                matches!((candidate, generation), (Some(cand), Some(gen_id)) if cand < gen_id)
            };
            if should_remove {
                match fs::remove_file(entry.path()) {
                    Ok(()) => removed_projection = true,
                    Err(err) if err.kind() == ErrorKind::NotFound => {}
                    Err(err) => return Err(err),
                }
            }
        }
        if removed_projection {
            crate::sync_all(&File::open(ingest_dir)?)?;
        }
        Ok(())
    })
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TrafficDiskUsage {
    pub traffic_archive_bytes: u64,
    pub session_archive_bytes: u64,
    pub contrib_archive_bytes: u64,
    pub journal_bytes: u64,
}

impl TrafficDiskUsage {
    #[must_use]
    pub const fn parquet_bytes(self) -> u64 {
        self.traffic_archive_bytes
            .saturating_add(self.session_archive_bytes)
            .saturating_add(self.contrib_archive_bytes)
    }

    #[must_use]
    pub const fn total_bytes(self) -> u64 {
        self.parquet_bytes().saturating_add(self.journal_bytes)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct MemoryBreakdown {
    pub summary_app_org_entries: usize,
    pub summary_destination_entries: usize,
    pub summary_destination_client_entries: usize,
    pub summary_org_group_entries: usize,
    pub summary_proto_group_entries: usize,
    pub summary_group_client_entries: usize,
    pub summary_device_traffic_devices: usize,
    pub summary_device_traffic_timestamps: usize,
    pub summary_app_classification_entries: usize,
    pub summary_app_clients_hot_entries: usize,
    pub session_manifest_entries: usize,
    pub session_manifest_rows: u64,
    pub session_manifest_dict_ref_ids: usize,
    pub contrib_manifest_entries: usize,
    pub contrib_manifest_dict_ref_ids: usize,
    pub traffic_manifest_entries: usize,
}

pub struct TrafficEngine {
    ingest: DurabilityPipeline,
    archive: Archive,
    contrib_archive: Arc<ContribArchive>,
    session_archive: Option<Arc<SessionArchive>>,
    sessions_retained_from_ms: Option<i64>,
    projection: Option<Projection>,
    pending_admission_checkpoint: Option<AdmissionCheckpoint>,
    contribution_target: u64,
    explicit_contribution_target: bool,
    next_cooling_probe_ms: u64,
    pending_retention_checkpoint: bool,
    pending_retention_rotate: bool,
    pending_retention_manifest_sync: bool,
    pending_retention_session_recovery: bool,
    retention_continuation_policy: Option<[u32; 4]>,
    last_retention_post_commit_failure: bool,
    app_client_cold: std::sync::Mutex<Option<AppClientColdCache>>,
    app_client_build: std::sync::Mutex<()>,
    pending_app_client_observations: Vec<CachedAppClient>,
    last_projection_checkpoint_ms: Option<u64>,
    projection_checkpoint_interval_ms: u64,
    last_policy_flow_prune_ms: Option<u64>,
    policy_flow_prune_interval_ms: u64,
    policy_flow_prune_full_pending: bool,
    pending_policy_flow_prune_candidates: HashSet<u64>,
    traffic_part_json_sizes: std::sync::Mutex<HashMap<String, u64>>,
    session_health: SessionStorageHealth,
    published_session_health: Arc<std::sync::RwLock<SessionStorageHealth>>,
    reopen_required: Arc<AtomicBool>,
    session_detail_loss: Option<SessionDetailLossFile>,
    /// True only when a clean marker matching the in-memory summary is durable.
    detail_loss_persisted: bool,
    /// True when the dirty marker was written by this process and its planned
    /// drops can be sealed by a successful checkpoint. A dirty marker loaded
    /// from disk stays unconfirmed: the checkpoint that would prove the drop
    /// may never have been published.
    detail_loss_sealable: bool,
    /// True once a published checkpoint covers the current dirty summary.
    detail_loss_checkpointed: bool,
    detail_loss_retry_attempts: u32,
    detail_loss_retry_at_ms: Option<u64>,
    disk_usage_cache: std::sync::Mutex<
        Option<(
            std::time::Instant,
            [Option<std::time::SystemTime>; 3],
            u64,
            u64,
            u64,
        )>,
    >,
    #[cfg(test)]
    app_client_rebuilds: std::sync::atomic::AtomicU64,
    _writer: File,
    #[cfg(any(test, feature = "test-support"))]
    test_budgets: Option<(u64, u64, u64)>,
    #[cfg(test)]
    test_cold_contrib_enabled: Option<bool>,
    #[cfg(any(test, feature = "test-support"))]
    test_force_rotate_once: bool,
    #[cfg(test)]
    test_hot_session_evict_enabled: Option<bool>,
    #[cfg(any(test, feature = "test-support"))]
    test_hot_session_max_bytes: Option<u64>,
}

/// Retention and rotation mark the same high-cardinality IDs. Only allocate
/// words for referenced ranges, even if the durable ID space has large gaps.
#[derive(Default)]
struct ReferencedFlows(HashMap<u64, u64>);

impl ReferencedFlows {
    fn insert(&mut self, id: u64) {
        *self.0.entry(id / 64).or_default() |= 1 << (id % 64);
    }

    fn mark(&mut self, ids: &[u64]) {
        for &id in ids {
            self.insert(id);
        }
    }

    fn contains(&self, id: u64) -> bool {
        self.0
            .get(&(id / 64))
            .is_some_and(|word| word & (1 << (id % 64)) != 0)
    }
}

impl TrafficEngine {
    /// Approximate allocated bytes for live dictionary values and their indexes.
    /// Excludes allocator rounding, tombstones and archive references.
    pub fn dictionary_estimated_bytes(&self) -> u64 {
        self.ingest.dictionary_estimated_bytes()
    }

    /// Structural memory breakdown used by the virtual-time memory simulator.
    /// Counts are intentionally cheap and exclude allocator overhead.
    ///
    /// # Errors
    ///
    /// Returns an error if the projection or archive manifests cannot be read.
    pub fn memory_breakdown(&self) -> io::Result<MemoryBreakdown> {
        let projection = self.projection()?;
        let summaries = &projection.summaries;
        let (session_manifest_entries, session_manifest_rows, session_manifest_dict_ref_ids) = self
            .session_archive
            .as_ref()
            .and_then(|archive| archive.pin_for_query().ok().flatten())
            .map_or((0, 0, 0), |pin| {
                let ids = pin
                    .manifest
                    .entries
                    .iter()
                    .filter_map(|entry| entry.dict_refs.as_ref())
                    .map(|refs| {
                        refs.device_ids.len()
                            + refs.application_ids.len()
                            + refs.category_ids.len()
                            + refs.organization_ids.len()
                            + refs.protocol_ids.len()
                            + refs.domain_ids.len()
                            + refs.remote_ip_ids.len()
                            + refs.policy_boot_ids.len()
                            + refs.policy_flow_ids.len()
                    })
                    .sum();
                (pin.manifest.entries.len(), pin.manifest.total_rows, ids)
            });
        let (contrib_manifest_entries, contrib_manifest_dict_ref_ids) = self
            .contrib_archive
            .pin_for_query()
            .ok()
            .flatten()
            .map_or((0, 0), |pin| {
                let ids = pin
                    .manifest
                    .entries
                    .iter()
                    .filter_map(|entry| entry.dict_refs.as_ref())
                    .map(|refs| {
                        refs.device_ids.len()
                            + refs.application_ids.len()
                            + refs.category_ids.len()
                            + refs.organization_ids.len()
                            + refs.protocol_ids.len()
                            + refs.domain_ids.len()
                            + refs.remote_ip_ids.len()
                            + refs.policy_boot_ids.len()
                            + refs.policy_flow_ids.len()
                    })
                    .sum();
                (pin.manifest.entries.len(), ids)
            });
        let traffic_manifest_entries = self
            .archive
            .snapshot()
            .ok()
            .flatten()
            .and_then(|snapshot| {
                snapshot
                    .entries_for_query()
                    .ok()
                    .map(<[crate::manifest::PartEntry]>::len)
            })
            .unwrap_or(0);
        Ok(MemoryBreakdown {
            summary_app_org_entries: summaries.app_org.entries.len(),
            summary_destination_entries: summaries.dest_meta.entries.len(),
            summary_destination_client_entries: summaries
                .dest_meta
                .entries
                .values()
                .map(|entry| entry.clients.len())
                .sum(),
            summary_org_group_entries: summaries.org_stats.entries.len(),
            summary_proto_group_entries: summaries.proto_stats.entries.len(),
            summary_group_client_entries: summaries
                .org_stats
                .entries
                .values()
                .map(|entry| entry.clients.len())
                .sum::<usize>()
                + summaries
                    .proto_stats
                    .entries
                    .values()
                    .map(|entry| entry.clients.len())
                    .sum::<usize>(),
            summary_device_traffic_devices: summaries.device_last_traffic.entries.len(),
            summary_device_traffic_timestamps: summaries.device_last_traffic.order.len(),
            summary_app_classification_entries: summaries.app_classification.entries.len(),
            summary_app_clients_hot_entries: summaries.app_clients.hot.len(),
            session_manifest_entries,
            session_manifest_rows,
            session_manifest_dict_ref_ids,
            contrib_manifest_entries,
            contrib_manifest_dict_ref_ids,
            traffic_manifest_entries,
        })
    }

    /// Override the projection checkpoint interval for an isolated simulator
    /// run. Production builds use `NETQMON_PROJECTION_CHECKPOINT_INTERVAL_MS`
    /// (default 0 = every maintenance tick).
    pub fn set_projection_checkpoint_interval_ms(&mut self, interval_ms: u64) {
        self.projection_checkpoint_interval_ms = interval_ms;
    }

    /// Override how often maintenance prunes unreferenced `PolicyFlow` IDs.
    /// `0` (the production default) checks on every maintenance tick. The
    /// simulator can raise this to avoid an O(retained) scan per virtual minute.
    pub fn set_policy_flow_prune_interval_ms(&mut self, interval_ms: u64) {
        self.policy_flow_prune_interval_ms = interval_ms;
    }

    fn policy_flow_prune_due(&self, now_ms: u64) -> bool {
        self.policy_flow_prune_interval_ms == 0
            || self.last_policy_flow_prune_ms.is_none_or(|last| {
                now_ms.saturating_sub(last) >= self.policy_flow_prune_interval_ms
            })
    }

    /// Ingest dictionary and cold app-client cache composition for the
    /// periodic memory log: `((entries, value_bytes, policy_flows, tombstones),
    /// (cache_entries, cache_bytes))`.
    pub fn memory_composition(&self) -> ((usize, u64, usize, usize), (usize, u64)) {
        let dictionary = self.ingest.dictionary_stats();
        let cache = self
            .app_client_cold
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map_or((0, 0), |cache| {
                let entries = cache.entries.len();
                (
                    entries,
                    (entries.saturating_mul(std::mem::size_of::<CachedAppClient>())) as u64,
                )
            });
        (dictionary, cache)
    }

    /// In-memory minute aggregate composition: `(fact_count,
    /// dirty_bucket_count, oldest_dirty_bucket_ms, newest_dirty_bucket_ms)`.
    /// The aggregate holds every fact in the hot minute window, so this is the
    /// dominant data-driven resident structure for a busy controller.
    #[must_use]
    pub fn aggregate_composition(&self) -> (usize, usize, Option<i64>, Option<i64>) {
        let Ok(projection) = self.projection() else {
            return (0, 0, None, None);
        };
        let aggregate = &projection.traffic.aggregate;
        let dirty = aggregate.dirty_buckets();
        (
            aggregate.fact_count(),
            dirty.len(),
            dirty.first().copied(),
            dirty.last().copied(),
        )
    }

    /// Return the earliest recorded event for a protocol dictionary ID.
    pub fn insight_protocol_first_seen(&self, protocol: u32) -> Option<u64> {
        self.projection()
            .ok()?
            .insights
            .protocol_first_seen(protocol)
    }

    /// Approximate resident memory composition, for operational diagnostics.
    ///
    /// # Errors
    ///
    /// Returns an error if the projection or archive manifests cannot be read.
    pub fn memory_stats(&self) -> io::Result<(usize, usize, u64, u64, u64, usize, usize, usize)> {
        let projection = self.projection()?;
        let insights = projection.insights.stats();
        let hot_sessions = projection.hot_sessions_bytes();
        let hot_contributions =
            projection.projected_hot_contribution_bytes(&self.ingest, &HashSet::new());
        let (cold_session_rows, session_parts) = self
            .session_archive
            .as_ref()
            .and_then(|archive| {
                archive
                    .pin_for_query()
                    .ok()
                    .flatten()
                    .map(|pin| (pin.manifest.total_rows, pin.manifest.entries.len()))
            })
            .unwrap_or((0, 0));
        let contrib_parts = self
            .contrib_archive
            .pin_for_query()
            .ok()
            .flatten()
            .map_or(0, |pin| pin.manifest.entries.len());
        let traffic_parts = self
            .archive
            .snapshot()
            .ok()
            .flatten()
            .and_then(|snapshot| {
                snapshot
                    .entries_for_query()
                    .ok()
                    .map(<[crate::manifest::PartEntry]>::len)
            })
            .unwrap_or(0);
        Ok((
            insights.rows,
            insights.estimated_bytes,
            hot_sessions,
            hot_contributions,
            cold_session_rows,
            session_parts,
            contrib_parts,
            traffic_parts,
        ))
    }

    /// Whether archive part counts recommend running compaction before the
    /// regular interval elapses. Keeps the default query scan-parts budget
    /// from being exceeded if the timer lags or a compaction attempt fails.
    pub fn compaction_recommended(&self) -> io::Result<bool> {
        self.compaction_recommended_with_limit(COMPACTION_PART_TRIGGER_PARTS)
    }

    /// Returns the current manifest part counts for the traffic, session, and
    /// contribution archives as `(traffic_parts, session_parts, contrib_parts)`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if a manifest snapshot cannot be read.
    pub fn archive_part_counts(&self) -> io::Result<(usize, usize, usize)> {
        let session_parts = self.session_archive.as_ref().map_or(Ok(0), |archive| {
            archive
                .pin_for_query()
                .map(|pin| pin.map_or(0, |snapshot| snapshot.manifest.entries.len()))
        })?;
        let contrib_parts = self
            .contrib_archive
            .pin_for_query()?
            .map_or(0, |snapshot| snapshot.manifest.entries.len());
        let traffic_parts = self
            .archive
            .snapshot()?
            .and_then(|snapshot| {
                snapshot
                    .entries_for_query()
                    .ok()
                    .map(<[crate::manifest::PartEntry]>::len)
            })
            .unwrap_or(0);
        Ok((traffic_parts, session_parts, contrib_parts))
    }

    /// Same as [`Self::compaction_recommended`] with an explicit part threshold.
    /// A zero threshold disables the count trigger.
    pub fn compaction_recommended_with_limit(&self, max_parts: usize) -> io::Result<bool> {
        Ok(self.compaction_needs_with_limit(max_parts)?.any())
    }

    /// Per-archive view of [`Self::compaction_recommended`] so callers can run
    /// early compaction only for the archives that crossed the threshold.
    pub fn compaction_needs(&self) -> io::Result<ArchiveCompactionNeeds> {
        self.compaction_needs_with_limit(COMPACTION_PART_TRIGGER_PARTS)
    }

    /// Same as [`Self::compaction_needs`] with an explicit part threshold.
    /// A zero threshold disables the count trigger.
    pub fn compaction_needs_with_limit(
        &self,
        max_parts: usize,
    ) -> io::Result<ArchiveCompactionNeeds> {
        let (traffic_parts, session_parts, contrib_parts) = self.archive_part_counts()?;
        Ok(compaction_needs_for_counts(
            traffic_parts,
            session_parts,
            contrib_parts,
            max_parts,
        ))
    }

    /// Estimated contribution bytes that trigger a cooling probe.
    #[must_use]
    pub fn hot_contribution_target(&self) -> u64 {
        self.contribution_target
    }

    /// Hot session composition: count, evidence JSON bytes, attribution string
    /// bytes, and contribution bucket count.
    ///
    /// # Errors
    ///
    /// Returns an error if the projection cannot be read.
    pub fn session_memory_stats(&self) -> io::Result<(usize, u64, u64, u64)> {
        let projection = self.projection()?;
        let sessions = projection.sessions.len();
        let evidence: u64 = projection
            .sessions
            .values()
            .map(|session| session.attribution.evidence_json.len() as u64)
            .sum();
        let attribution: u64 = projection
            .sessions
            .values()
            .map(|session| attribution_string_bytes(&session.attribution))
            .sum();
        let contributions: u64 = projection
            .sessions
            .values()
            .map(|session| session.contributions.0.len() as u64)
            .sum();
        Ok((sessions, evidence, attribution, contributions))
    }

    /// Read retained minute insights in the half-open [from_ms, to_ms) range.
    pub fn insight_window(&self, from_ms: i64, to_ms: i64) -> io::Result<InsightWindow> {
        let insights = &self.projection()?.insights;
        let rows = insights
            .query(from_ms, to_ms)
            .map_err(|_| invalid("invalid insight window"))?
            .map(|(minute, key, counts)| InsightRow {
                key: *key,
                counts: *counts,
                minute_start_ms: minute * 60_000,
            })
            .collect();
        let truncated = insights.truncated(from_ms, to_ms);
        Ok(InsightWindow {
            rows,
            evicted_buckets: insights.evicted_buckets(),
            evicted_rows: insights.evicted_rows(),
            skipped_corrections: insights.skipped_corrections(),
            truncated,
        })
    }

    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn pause_sync_for_test(
        &mut self,
        reached: std::sync::mpsc::Sender<(u64, u64)>,
        proceed: std::sync::mpsc::Receiver<()>,
    ) {
        self.ingest.pause_sync_for_test(reached, proceed);
    }

    /// Open a dedicated, existing directory with exclusive writer access.
    ///
    /// # Errors
    ///
    /// Returns an error if the committed journal cannot be opened or projected.
    pub fn open(dir: &Path) -> io::Result<Self> {
        #[cfg(feature = "memory-sim")]
        tracing::warn!(
            target: "netqmon::storage",
            "memory-sim feature enabled: OS fsync barriers are disabled; this build must not serve production data"
        );
        Self::open_with_contribution_limit(dir, std::env::var(CONTRIBUTION_LIMIT_ENV))
    }

    fn open_with_contribution_limit(
        dir: &Path,
        configured: Result<String, std::env::VarError>,
    ) -> io::Result<Self> {
        let contribution_target = configured_budget(
            HOT_CONTRIB_BUDGET_ENV,
            contribution_target(
                configured_budget(HOT_SESSION_BUDGET_ENV, DEFAULT_HOT_SESSION_BUDGET)?,
                memory_ceiling(),
            ),
        )?;
        let writer = crate::manifest::lock_writer(dir)?;
        let mut ingest = DurabilityPipeline::open(dir, FIRST_SEQ)?;
        let (archive, snapshot) = Archive::open(dir)?;
        let (session_archive, session_manifest) = if std::env::var("NETQMON_COLD_SESSIONS")
            .as_deref()
            == Ok("false")
        {
            if dir.join(ArchiveKind::Sessions.dir_name()).try_exists()? {
                let (_, manifest) = SessionArchive::open(dir)?;
                if manifest
                    .as_ref()
                    .is_some_and(|manifest| !manifest.entries.is_empty())
                {
                    return Err(invalid(
                        "cold sessions exist while NETQMON_COLD_SESSIONS=false; re-enable cold sessions to open this directory",
                    ));
                }
                (None, manifest)
            } else {
                (None, None)
            }
        } else {
            let (archive, manifest) = SessionArchive::open(dir)?;
            (Some(Arc::new(archive)), manifest)
        };
        let sessions_retained_from_ms =
            session_manifest.map_or(0, |manifest| manifest.state.sessions_retained_from_ms);
        let checkpoint = snapshot.as_ref().and_then(Snapshot::checkpoint);
        let (contrib_archive, contrib_manifest) =
            Self::recover_contribution_archive(dir, checkpoint)?;
        let contrib_archive = Arc::new(contrib_archive);
        if !cold_contrib_enabled()
            && contrib_manifest
                .as_ref()
                .is_some_and(|manifest| !manifest.entries.is_empty())
        {
            return Err(invalid(
                "cold contributions exist while NETQMON_COLD_CONTRIB=false",
            ));
        }
        let state = if let Some(snapshot) = &snapshot {
            snapshot.entries_for_query()?;
            snapshot
                .archive()
                .ok_or_else(|| invalid("archive state is missing"))?
        } else {
            ArchiveState {
                layout: TierLayout::default(),
                through: None,
                contribution_limit: None,
            }
        };
        if state.through > ingest.acknowledged_through() {
            return Err(invalid("archive checkpoint is ahead of the journal"));
        }
        let limit = contribution_limit(dir, configured, state.contribution_limit)?;
        let mut projection = Self::recover_projection(
            &ingest,
            &archive,
            session_archive.as_deref(),
            &contrib_archive,
            checkpoint,
            state,
            limit,
        )?;
        let pruned = projection.prune_zero_traffic_ghosts();
        if pruned > 0 {
            tracing::info!(pruned, "pruned zero-traffic ghost sessions");
        }
        projection.restore_cold_app_clients(&ingest, session_archive.as_deref())?;
        projection.refresh_app_classification(&ingest, session_archive.as_deref())?;
        drop(snapshot);
        let rehydrated = !TierLayout::cold_minute_enabled()
            && state.layout.hot_minute_from() > state.layout.minute_from();
        if rehydrated {
            if let Some(snapshot) = archive.snapshot()? {
                let traffic = &mut projection.traffic;
                archive.rehydrate_minutes(
                    &snapshot,
                    &mut traffic.aggregate,
                    &traffic.dirty_archive,
                )?;
            }
            let layout = state.layout.without_cold_minute();
            Self::publish_checkpoint(
                &archive,
                &contrib_archive,
                &ingest,
                &mut projection,
                layout,
                None,
            )?;
            projection.traffic.layout = layout;
            projection.traffic.unload_archive();
        }
        if ingest.needs_rotation() {
            if !rehydrated
                && (checkpoint.is_none() || state.through != ingest.acknowledged_through())
            {
                let cool_before = projection.cool_cutoff_from_latest();
                Self::publish_checkpoint(
                    &archive,
                    &contrib_archive,
                    &ingest,
                    &mut projection,
                    state.layout,
                    cool_before,
                )?;
            }
            projection.traffic.unload_archive();
            Self::rotate(
                &archive,
                &contrib_archive,
                session_archive.as_deref(),
                &mut ingest,
                &projection,
            )?;
        }
        Self::reclaim(
            &archive,
            &contrib_archive,
            session_archive.as_deref(),
            &ingest,
        )?;
        let session_detail_loss = match read_session_detail_loss(ingest.directory()) {
            Ok(loss) => loss,
            Err(error) => {
                tracing::warn!(%error, "session detail loss marker is unreadable");
                None
            }
        };
        if session_archive.is_some() {
            for session in projection.sessions.values_mut() {
                session.archive_status_known = false;
                session.archived_revision = None;
            }
        }
        let detail_loss_persisted = session_detail_loss
            .as_ref()
            .is_some_and(|loss| loss.state == SessionDetailLossState::Clean);
        let engine = Self {
            ingest,
            archive,
            contrib_archive,
            session_archive,
            sessions_retained_from_ms: Some(sessions_retained_from_ms),
            projection: Some(projection),
            pending_admission_checkpoint: None,
            contribution_target,
            explicit_contribution_target: std::env::var_os(HOT_CONTRIB_BUDGET_ENV).is_some(),
            next_cooling_probe_ms: 0,
            pending_retention_checkpoint: false,
            pending_retention_rotate: false,
            pending_retention_manifest_sync: false,
            pending_retention_session_recovery: false,
            retention_continuation_policy: None,
            last_retention_post_commit_failure: false,
            app_client_cold: std::sync::Mutex::new(None),
            app_client_build: std::sync::Mutex::new(()),
            pending_app_client_observations: Vec::new(),
            last_projection_checkpoint_ms: None,
            projection_checkpoint_interval_ms: projection_checkpoint_interval_ms(),
            last_policy_flow_prune_ms: None,
            policy_flow_prune_interval_ms: 0,
            policy_flow_prune_full_pending: true,
            pending_policy_flow_prune_candidates: HashSet::new(),
            traffic_part_json_sizes: std::sync::Mutex::new(HashMap::new()),
            session_health: SessionStorageHealth::default(),
            published_session_health: Arc::new(std::sync::RwLock::new(
                SessionStorageHealth::default(),
            )),
            reopen_required: Arc::new(AtomicBool::new(false)),
            detail_loss_persisted,
            session_detail_loss,
            detail_loss_sealable: false,
            detail_loss_checkpointed: false,
            detail_loss_retry_attempts: 0,
            detail_loss_retry_at_ms: None,
            disk_usage_cache: std::sync::Mutex::new(None),
            #[cfg(test)]
            app_client_rebuilds: std::sync::atomic::AtomicU64::new(0),
            _writer: writer,
            #[cfg(any(test, feature = "test-support"))]
            test_budgets: None,
            #[cfg(test)]
            test_cold_contrib_enabled: None,
            #[cfg(any(test, feature = "test-support"))]
            test_force_rotate_once: false,
            #[cfg(test)]
            test_hot_session_evict_enabled: None,
            #[cfg(any(test, feature = "test-support"))]
            test_hot_session_max_bytes: None,
        };
        engine.publish_session_health();
        Ok(engine)
    }

    fn recover_projection(
        ingest: &DurabilityPipeline,
        archive: &Archive,
        session_archive: Option<&SessionArchive>,
        contrib_archive: &ContribArchive,
        checkpoint: Option<u64>,
        state: ArchiveState,
        limit: DurableContributionLimit,
    ) -> io::Result<Projection> {
        let projection = if let Some(generation) = checkpoint {
            if state.through < ingest.base_through() {
                return Err(invalid(
                    "projection checkpoint does not cover the journal base",
                ));
            }
            let mut projection = Projection::restore(ingest, generation, state, limit.0)?;
            projection.traffic.unload_archive();
            let archive_read = ArchiveRead {
                archive,
                snapshot: OnceCell::new(),
            };
            let mut reader = ingest.committed_records()?;
            let tail_contrib = cold_contrib_enabled().then_some(contrib_archive);
            let cold_sessions = SessionArchiveRead::new(session_archive);
            let session_archive_through = cold_sessions
                .snapshot()?
                .and_then(|snapshot| snapshot.manifest.state.through);
            let mut no_cold_sessions = SessionBaselines::Prepared(HashMap::new());
            let mut cold_baselines = SessionBaselines::Archive(cold_sessions);
            while let Some(record) = reader.read_next()? {
                if Some(record.seq) > state.through {
                    projection.apply(
                        ingest,
                        serde_json::from_slice(&record.payload)?,
                        record.ts_ms,
                        Some(&archive_read),
                        tail_contrib,
                        if session_archive_through < Some(record.seq) {
                            &mut cold_baselines
                        } else {
                            &mut no_cold_sessions
                        },
                    )?;
                }
            }
            projection
        } else {
            if ingest.base_through().is_some() {
                return Err(invalid("missing projection checkpoint for journal base"));
            }
            let mut projection = Self::replay(ingest, state.layout, state.through, limit.0)?;
            if !projection.traffic.dirty_archive.is_empty() {
                Self::publish_replay(archive, ingest, &mut projection)?;
            }
            projection.traffic.unload_archive();
            projection
        };
        Ok(projection)
    }

    fn recover_contribution_archive(
        dir: &Path,
        checkpoint: Option<u64>,
    ) -> io::Result<(
        ContribArchive,
        Option<crate::cold::manifest::ColdManifest<ContribArchiveState>>,
    )> {
        let (mut archive, mut manifest) = ContribArchive::open(dir)?;
        let needs_recovery = manifest
            .as_ref()
            .is_some_and(|value| value.state.checkpoint > checkpoint);
        if needs_recovery {
            archive.rollback_uncommitted_checkpoints(checkpoint)?;
            (archive, manifest) = ContribArchive::open(dir)?;
        }
        Ok((archive, manifest))
    }

    fn replay(
        ingest: &DurabilityPipeline,
        layout: TierLayout,
        archive_through: Option<u64>,
        contribution_limit: NonZeroUsize,
    ) -> io::Result<Projection> {
        let mut projection = Projection {
            traffic: TrafficProjection {
                layout,
                contribution_limit,
                ..TrafficProjection::default()
            },
            ..Projection::default()
        };
        let mut reader = ingest.committed_records()?;
        let mut baselines = SessionBaselines::Prepared(HashMap::new());
        while let Some(record) = reader.read_next()? {
            let event = serde_json::from_slice(&record.payload)?;
            projection.apply(ingest, event, record.ts_ms, None, None, &mut baselines)?;
            if archive_through == Some(record.seq) {
                projection.traffic.dirty_archive.clear();
            }
        }
        Ok(projection)
    }

    fn publish_replay(
        archive: &Archive,
        ingest: &DurabilityPipeline,
        projection: &mut Projection,
    ) -> io::Result<()> {
        let traffic = &mut projection.traffic;
        archive.publish(
            ArchiveState {
                layout: traffic.layout,
                through: ingest.acknowledged_through(),
                contribution_limit: Some(traffic.contribution_limit),
            },
            traffic
                .aggregate
                .facts(traffic.layout.archived())
                .map(|fact| fact.map_err(aggregate_error)),
            &traffic.dirty_archive,
        )?;
        traffic.dirty_archive.clear();
        Ok(())
    }

    fn publish_checkpoint(
        archive: &Archive,
        contrib_archive: &ContribArchive,
        ingest: &DurabilityPipeline,
        projection: &mut Projection,
        layout: TierLayout,
        cool_before_ms: Option<i64>,
    ) -> io::Result<()> {
        let excluded_sessions = HashSet::new();
        Self::publish_checkpoint_with_excluded_sessions(
            archive,
            contrib_archive,
            ingest,
            projection,
            layout,
            cool_before_ms,
            &excluded_sessions,
        )
    }

    fn publish_checkpoint_with_excluded_sessions(
        archive: &Archive,
        contrib_archive: &ContribArchive,
        ingest: &DurabilityPipeline,
        projection: &mut Projection,
        layout: TierLayout,
        cool_before_ms: Option<i64>,
        excluded_sessions: &HashSet<FlowSessionKey>,
    ) -> io::Result<()> {
        let day_from = layout.day_from();
        let effective_cool_before = cool_before_ms.filter(|_| cold_contrib_enabled());
        let cooled_rows = match effective_cool_before {
            Some(cutoff) => projection.collect_coolable_contributions(ingest, day_from, cutoff)?,
            None => Vec::new(),
        };
        let current_contrib = contrib_archive.pin_for_query()?;
        let expected_contrib_gen = current_contrib.as_ref().map(|s| s.generation());
        let prev_retained = current_contrib
            .as_ref()
            .map_or(0, |s| s.manifest.state.retained_from_ms);
        let new_retained = prev_retained.max(day_from);
        let need_contrib_commit = !cooled_rows.is_empty()
            || (expected_contrib_gen.is_some() && new_retained > prev_retained);
        drop(current_contrib);

        let traffic = &projection.traffic;
        let through = ingest.acknowledged_through();
        let state = traffic.archive_state(layout, through);
        archive.publish_incremental(
            state,
            &traffic.aggregate,
            &traffic.dirty_archive,
            |generation| {
                if need_contrib_commit {
                    contrib_archive.append_contributions(
                        expected_contrib_gen,
                        &cooled_rows,
                        ContribArchiveState {
                            retained_from_ms: new_retained,
                            through,
                            checkpoint: Some(generation),
                        },
                    )?;
                }
                projection.save_filtered_excluding(
                    ingest,
                    generation,
                    state,
                    day_from,
                    effective_cool_before,
                    excluded_sessions,
                )
            },
        )?;

        projection.prune_contributions(day_from, effective_cool_before);
        projection.uncheckpointed_session_recalls = false;
        Ok(())
    }

    fn checkpoint_through(archive: &Archive) -> io::Result<Option<u64>> {
        Ok(archive.snapshot()?.and_then(|snapshot| {
            snapshot.checkpoint()?;
            snapshot.archive()?.through
        }))
    }

    fn with_unpinned_archives(
        archive: &Archive,
        contrib_archive: &ContribArchive,
        session_archive: Option<&SessionArchive>,
        action: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        crate::manifest::with_unpinned_generations(archive.directory(), |_| {
            contrib_archive.store().with_unpinned_generations(|_| {
                if let Some(sessions) = session_archive {
                    sessions.store().with_unpinned_generations(|_| action())
                } else {
                    action()
                }
            })
        })
    }

    fn rotate(
        archive: &Archive,
        contrib_archive: &ContribArchive,
        session_archive: Option<&SessionArchive>,
        ingest: &mut DurabilityPipeline,
        projection: &Projection,
    ) -> io::Result<()> {
        let checkpoint_through = Self::checkpoint_through(archive)?;
        let mut domains = HashSet::new();
        let mut remote_ips = HashSet::new();
        let mut policy_flows = ReferencedFlows::default();
        for fact in projection.traffic.aggregate.facts(TimeWindow {
            from_ms: projection.traffic.layout.minute_from(),
            to_ms: i64::MAX,
        }) {
            let fact = fact.map_err(aggregate_error)?;
            domains.insert(fact.domain_id.0);
            remote_ips.insert(fact.remote_ip_id.0);
        }
        archive.visit_dict_refs(
            |id| {
                domains.insert(id);
            },
            |id| {
                remote_ips.insert(id);
            },
        )?;
        let mut mark_cold_refs = |refs: &ColdDictRefs| {
            domains.extend(refs.domain_ids.iter().copied());
            remote_ips.extend(refs.remote_ip_ids.iter().copied());
            policy_flows.mark(&refs.policy_flow_ids);
        };
        contrib_archive.visit_dict_refs(&mut mark_cold_refs)?;
        if let Some(archive) = session_archive {
            archive.visit_dict_refs(&mut mark_cold_refs)?;
        }
        for session in projection.sessions.values() {
            if let Some(policy) = session.fact.policy_flow {
                policy_flows.insert(policy.flow_id.0);
            }
            domains.insert(session.fact.domain_id.0);
            if let Some(id) =
                ingest.dictionary_id(RemoteIp, &session.fact.key.remote_ip.to_string())
            {
                remote_ips.insert(id);
            }
            for key in session.contributions.0.keys() {
                domains.insert(key.domain_id.0);
                remote_ips.insert(key.remote_ip_id.0);
            }
        }
        let mut rotated = false;
        Self::with_unpinned_archives(archive, contrib_archive, session_archive, || {
            ingest.rotate(checkpoint_through, |kind, id| match kind {
                PolicyFlow => policy_flows.contains(id),
                Domain => domains.contains(&id),
                RemoteIp => remote_ips.contains(&id),
                _ => true,
            })?;
            rotated = true;
            Ok(())
        })?;
        if !rotated {
            ingest.rotate(checkpoint_through, |_, _| true)?;
        }
        Ok(())
    }

    fn reclaim(
        archive: &Archive,
        contrib_archive: &ContribArchive,
        session_archive: Option<&SessionArchive>,
        ingest: &DurabilityPipeline,
    ) -> io::Result<()> {
        let committed_checkpoint = archive
            .snapshot()?
            .and_then(|snapshot| snapshot.checkpoint());
        reclaim_dirs(
            archive.directory(),
            contrib_archive,
            session_archive,
            ingest.directory(),
            ingest.segment_start(),
            committed_checkpoint,
            true,
        )
    }

    pub(super) fn prepare_deferred_reclaim(&self, tick_id: u64) -> io::Result<DeferredReclaim> {
        let committed_checkpoint = self
            .archive
            .snapshot()?
            .and_then(|snapshot| snapshot.checkpoint());
        Ok(DeferredReclaim {
            archive_dir: self.archive.directory().to_path_buf(),
            contrib_archive: Arc::clone(&self.contrib_archive),
            session_archive: self.session_archive.as_ref().map(Arc::clone),
            ingest_dir: self.ingest.directory().to_path_buf(),
            segment_start: self.ingest.segment_start(),
            committed_checkpoint,
            tick_id,
        })
    }

    /// Append and synchronize a batch before projecting it into hot storage.
    ///
    /// # Errors
    ///
    /// Returns an error on invalid telemetry, admission, durability, or projection failure.
    pub fn append_batch(
        &mut self,
        batch: &TelemetryBatch,
        attributions: &[FlowAttribution],
        received_at_ms: u64,
    ) -> io::Result<PersistDisposition> {
        self.append_batch_with_sequence_base(batch, attributions, received_at_ms, false)
    }

    /// Append a Collector batch whose wire sequence starts at one.
    ///
    /// # Errors
    ///
    /// Returns an error on invalid telemetry, admission, durability, or projection failure.
    pub fn append_agent_batch(
        &mut self,
        batch: &TelemetryBatch,
        attributions: &[FlowAttribution],
        received_at_ms: u64,
    ) -> io::Result<PersistDisposition> {
        if batch.sequence == 0 {
            return Err(invalid("Agent sequence must start at one"));
        }
        self.append_batch_with_sequence_base(batch, attributions, received_at_ms, true)
    }

    fn append_batch_with_sequence_base(
        &mut self,
        batch: &TelemetryBatch,
        attributions: &[FlowAttribution],
        received_at_ms: u64,
        one_based: bool,
    ) -> io::Result<PersistDisposition> {
        self.projection()?;
        if batch.gateway_id.is_empty() || batch.boot_id.is_empty() {
            return Err(invalid("gateway and boot IDs must be nonempty"));
        }
        let identity = BatchIdentity {
            gateway_id: batch.gateway_id.clone(),
            boot_id: batch.boot_id.clone(),
            sequence: batch.sequence,
            one_based,
        };
        if self
            .ingest
            .check_batch(&identity)
            .map_err(io::Error::other)?
            == AcceptOutcome::Duplicate
        {
            return Ok(PersistDisposition::Duplicate);
        }

        let default = FlowAttribution::default();
        let flows: Vec<_> = batch
            .flows
            .iter()
            .enumerate()
            .map(|(index, flow)| Flow::new(flow, attributions.get(index).unwrap_or(&default)))
            .collect::<io::Result<_>>()?;
        let devices = batch
            .device_observations
            .iter()
            .filter_map(|device| device_value(&batch.gateway_id, &device.mac))
            .collect();
        let event = Event::Batch {
            gateway: batch.gateway_id.clone(),
            boot: batch.boot_id.clone(),
            sent_at_ms: batch.sent_at,
            devices,
            flows,
        };
        let payload = serde_json::to_vec(&event)?;
        let Event::Batch { flows, .. } = &event else {
            unreachable!()
        };
        let recalled = self.validate_batch(
            &batch.gateway_id,
            flows,
            batch.sent_at,
            received_at_ms,
            journal_write_bytes(payload.len()),
        )?;
        self.commit(&identity, event, received_at_ms, recalled, payload)?;
        Ok(PersistDisposition::Accepted)
    }

    /// Journal newly observed evidence for an exact session lifetime.
    ///
    /// # Errors
    ///
    /// Returns an error on invalid input, admission budget exhaustion, durability,
    /// or projection failure.
    pub fn reclassify_flow(
        &mut self,
        gateway: &str,
        flow: &FlowDelta,
        attribution: &FlowAttribution,
        observed_at_ms: u64,
    ) -> io::Result<()> {
        let original_flow = flow;
        let flow = Flow::new(flow, attribution)?;
        self.recover_admission_checkpoint()?;

        let projection = self.projection()?;
        let Some((key, recalled)) = projection.evidence_target(
            &self.ingest,
            &mut SessionBaselines::Archive(SessionArchiveRead::new(
                self.session_archive.as_deref(),
            )),
            gateway,
            &flow,
        )?
        else {
            return Ok(());
        };
        let existing = recalled
            .as_ref()
            .unwrap_or_else(|| &projection.sessions[&key]);
        let mut merged = existing.attribution.clone();
        if existing.dropped_contributions != 0 || !merged.merge(attribution) {
            return Ok(());
        }
        let (hot_limit, cold_limit, temp_limit) = self.budget_limits()?;
        let mut disk_reservation = self.disk_write_reservation(cold_limit, temp_limit)?;
        let hot_session_limit = self.hot_session_max_bytes()?;
        let evidence_count = projection.evidence_count;
        let layout = projection.traffic.layout;
        let old_attr_bytes = attribution_string_bytes(&existing.attribution);
        let new_attr_bytes = attribution_string_bytes(&merged);
        let recalled_bytes = recalled.as_ref().map_or(0, session_estimated_bytes);
        let observed_at_i64 = i64::try_from(observed_at_ms).map_err(invalid)?;
        let batch_output = if existing.cold_contrib_possible(observed_at_i64) {
            let session_window = Some((
                existing.cold_contrib_from_ms(layout.day_from()),
                existing
                    .fact
                    .last_seen_at_ms
                    .saturating_add(3_600_000)
                    .cast_signed(),
            ));
            self.contrib_cow_output(
                std::iter::once(existing.session_id(&self.ingest)?),
                layout.day_from(),
                session_window,
            )?
        } else {
            0
        };
        disk_reservation.reserve(batch_output)?;

        let event = Event::Evidence {
            gateway: gateway.to_owned(),
            flow: Box::new(flow),
        };
        let payload = serde_json::to_vec(&event)?;
        disk_reservation.reserve_journal(journal_write_bytes(payload.len()))?;

        let projected_session_bytes = |projection: &Projection| {
            projection
                .hot_sessions_bytes()
                .saturating_add(recalled_bytes)
                .saturating_sub(old_attr_bytes)
                .saturating_add(new_attr_bytes)
        };
        let contrib_exceeded =
            projection.projected_hot_contribution_bytes(&self.ingest, &HashSet::new()) > hot_limit;
        let session_exceeded = self.hot_session_budget_active()
            && projected_session_bytes(projection) > hot_session_limit;
        if session_exceeded || (contrib_exceeded && self.inline_cooling_due(observed_at_ms)) {
            #[cfg(test)]
            let cold_enabled = self
                .test_cold_contrib_enabled
                .unwrap_or_else(cold_contrib_enabled);
            #[cfg(not(test))]
            let cold_enabled = cold_contrib_enabled();
            let cutoff = i64::try_from(observed_at_ms)
                .map_err(invalid)?
                .saturating_sub(CONTRIBUTION_COOLING_WINDOW_MS);
            let has_coolable = cold_enabled
                && self
                    .projection()?
                    .has_coolable_contributions(layout.day_from(), cutoff);
            let session_evict = self.hot_session_evict_enabled() && self.session_archive.is_some();

            // Never discard a contribution. If both limits bind and
            // the request can fit, persist the resident rows before rechecking
            // admission (including COW reservations against the new archive).
            if cold_enabled
                && contrib_exceeded
                && session_exceeded
                && self.spill_recent(
                    projected_session_bytes(projection),
                    hot_session_limit,
                    &mut disk_reservation,
                )?
            {
                return self.reclassify_flow(gateway, original_flow, attribution, observed_at_ms);
            }
            if !session_exceeded && !has_coolable {
                self.next_cooling_probe_ms =
                    observed_at_ms.saturating_add(COOLING_PROBE_INTERVAL_MS);
            }
            if session_exceeded || has_coolable {
                let checkpoint_output =
                    self.checkpoint_disk_output(layout, has_coolable.then_some(cutoff))?;
                disk_reservation.reserve(checkpoint_output)?;
                let hot_evict_keys: HashSet<FlowSessionKey> = if session_exceeded && session_evict {
                    let archived_candidates =
                        self.maintain_session_archive(observed_at_ms, cutoff, 0, disk_reservation)?;
                    let projection = self.projection()?;
                    let stale_cutoff = i64::try_from(
                        observed_at_ms.saturating_sub(projection.stale_open_grace_ms),
                    )
                    .map_err(invalid)?;
                    archived_candidates
                        .into_iter()
                        .filter(|candidate| {
                            *candidate != key
                                && projection.is_hot_evict_eligible(
                                    *candidate,
                                    cutoff,
                                    stale_cutoff,
                                )
                        })
                        .collect()
                } else {
                    HashSet::new()
                };

                if session_exceeded && hot_evict_keys.is_empty() && !has_coolable {
                    return Err(capacity_exhausted("hot session"));
                }

                self.checkpoint_for_admission(
                    layout,
                    has_coolable.then_some(cutoff),
                    &hot_evict_keys,
                )?;
                self.next_cooling_probe_ms =
                    observed_at_ms.saturating_add(COOLING_PROBE_INTERVAL_MS);
                let projection = self.projection()?;
                if session_exceeded && projected_session_bytes(projection) > hot_session_limit {
                    return Err(capacity_exhausted("hot session"));
                }
            }
        }

        let identity = BatchIdentity {
            gateway_id: String::new(),
            boot_id: "evidence".to_owned(),
            sequence: evidence_count,
            one_based: false,
        };
        self.commit(
            &identity,
            event,
            observed_at_ms,
            recalled.into_iter().map(|session| (key, session)).collect(),
            payload,
        )
    }

    /// Read the half-open window, preserving each fact's actual bucket width.
    /// Use [`Self::query_routed`] to inspect tier boundaries or require finer data.
    ///
    /// # Errors
    ///
    /// Returns an error if recovery is required or an archive bucket would be
    /// partially included.
    pub fn query_window(&self, window: TimeWindow) -> io::Result<Vec<TrafficFact>> {
        Ok(self
            .query_routed(window, Tier::Day)?
            .into_iter()
            .flat_map(|slice| slice.facts)
            .collect())
    }

    /// Identify the hot projection and sealed archive used by traffic queries.
    ///
    /// # Errors
    /// Returns an error if the projection or archive is unavailable.
    pub fn query_generation(&self) -> io::Result<(Option<u64>, Option<u64>)> {
        self.projection()?;
        Ok((
            self.ingest.acknowledged_through(),
            crate::manifest::current_generation(self.archive.directory())?,
        ))
    }

    pub(crate) fn query_state(&self) -> io::Result<(&Path, ArchiveState, &HotAggregator)> {
        let traffic = &self.projection()?.traffic;
        Ok((
            self.archive.directory(),
            ArchiveState {
                layout: traffic.layout,
                through: self.ingest.acknowledged_through(),
                contribution_limit: Some(traffic.contribution_limit),
            },
            &traffic.aggregate,
        ))
    }

    pub(crate) fn dirty_archive(&self) -> io::Result<&BTreeSet<i64>> {
        Ok(&self.projection()?.traffic.dirty_archive)
    }

    /// Read exclusive, chronological tier slices up to the requested bucket width.
    /// Day and hour slices require whole buckets. Minute slices select by bucket
    /// start, preserving the hot query contract. Expired time is omitted.
    ///
    /// # Errors
    ///
    /// Returns an error if the available tier is too coarse, an archive bucket
    /// would be partially included, or the archive or journal cannot be read.
    pub fn query_routed(
        &self,
        window: TimeWindow,
        max_bucket: Tier,
    ) -> io::Result<Vec<RoutedTraffic>> {
        let traffic = &self.projection()?.traffic;
        let mut slices = Vec::new();
        let mut snapshot = None;
        for tier in [Tier::Day, Tier::Hour, Tier::Minute] {
            let Some(window) = traffic.layout.clip(tier, window) else {
                continue;
            };
            let width = i64::from(tier.bucket_ms());
            if tier > max_bucket {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "window {window:?} has {tier:?} data, requested at most {max_bucket:?}"
                    ),
                ));
            }
            if tier != Tier::Minute && (window.from_ms % width != 0 || window.to_ms % width != 0) {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("window {window:?} must align to whole {tier:?} buckets"),
                ));
            }
            let facts = if tier == Tier::Minute {
                let mut facts = Vec::new();
                let cold_to = window.to_ms.min(traffic.layout.hot_minute_from());
                if window.from_ms < cold_to {
                    let snapshot = match &snapshot {
                        Some(snapshot) => snapshot,
                        None => snapshot.insert(
                            self.archive
                                .snapshot()?
                                .ok_or_else(|| invalid("archive manifest is missing"))?,
                        ),
                    };
                    let mut archived = self.archive.query(
                        snapshot,
                        tier,
                        TimeWindow {
                            from_ms: window.from_ms,
                            to_ms: cold_to,
                        },
                    )?;
                    archived.retain(|fact| !traffic.dirty_archive.contains(&fact.bucket_start_ms));
                    facts.extend(archived);
                }
                for fact in traffic.aggregate.facts(window) {
                    facts.push(fact.map_err(aggregate_error)?);
                }
                facts.sort_by_key(|fact| fact.bucket_start_ms);
                facts
            } else {
                let snapshot = match &snapshot {
                    Some(snapshot) => snapshot,
                    None => snapshot.insert(
                        self.archive
                            .snapshot()?
                            .ok_or_else(|| invalid("archive manifest is missing"))?,
                    ),
                };
                let mut facts = self.archive.query(snapshot, tier, window)?;
                if traffic
                    .dirty_archive
                    .range(window.from_ms..window.to_ms)
                    .next()
                    .is_some()
                {
                    facts.retain(|fact| !traffic.dirty_archive.contains(&fact.bucket_start_ms));
                    for fact in traffic.aggregate.facts(window) {
                        facts.push(fact.map_err(aggregate_error)?);
                    }
                    facts.sort_by_key(|fact| fact.bucket_start_ms);
                }
                facts
            };
            slices.push(RoutedTraffic {
                tier,
                window,
                facts,
            });
        }
        Ok(slices)
    }

    /// Check that previous appends reached the durability boundary.
    /// Each append synchronizes before returning, so there is no pending data.
    ///
    /// # Errors
    ///
    /// Returns an error if recovery is required.
    pub fn flush(&self) -> io::Result<()> {
        self.projection().map(|_| ())
    }

    #[cfg(test)]
    pub(super) fn app_client_rebuild_count(&self) -> u64 {
        self.app_client_rebuilds
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Return a lock-free readable handle indicating whether the engine entered
    /// an unrecoverable state (missing projection or failed journal I/O) and
    /// must be reopened before it can accept further writes.
    #[must_use]
    pub fn reopen_required_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.reopen_required)
    }

    /// Returns true when the engine must be reopened before accepting writes.
    #[must_use]
    pub fn requires_reopen(&self) -> bool {
        if self.projection.is_none() || self.ingest.requires_reopen() {
            self.reopen_required.store(true, Ordering::Release);
            true
        } else {
            self.reopen_required.load(Ordering::Acquire)
        }
    }

    /// Return a lock-free readable handle to the latest published session
    /// storage health snapshot (e.g. for `/internal/overview/status`).
    #[must_use]
    pub fn session_storage_health_handle(&self) -> Arc<std::sync::RwLock<SessionStorageHealth>> {
        Arc::clone(&self.published_session_health)
    }

    pub(super) fn publish_session_health(&self) {
        let snapshot = self.session_storage_health();
        *self
            .published_session_health
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = snapshot;
    }

    /// Session storage health for status/diagnostics endpoints.
    #[must_use]
    pub fn session_storage_health(&self) -> SessionStorageHealth {
        let mut health = self.session_health.clone();
        health.detail_loss = self.session_detail_loss.as_ref().map_or_else(
            || SessionDetailLossView {
                known: false,
                ..SessionDetailLossView::default()
            },
            |loss| SessionDetailLossView {
                // Only a durable clean marker proves complete coverage. A
                // dirty marker records intent, not a committed drop.
                known: self.detail_loss_persisted && loss.state == SessionDetailLossState::Clean,
                rows: loss.rows,
                bytes: loss.bytes,
                first_ms: loss.first_ms,
                last_ms: loss.last_ms,
                since_ms: Some(loss.since_ms),
            },
        );
        health
    }

    /// Fold one eviction outcome into the process health. Marker writes are
    /// handled separately, before (dirty) and after (clean) the drop.
    fn record_session_storage_health(&mut self, outcome: &EvictionOutcome) {
        // Sessions that were kept equal the unarchived backlog minus the rows
        // the degraded ceiling actually dropped.
        self.session_health.retained_unarchived = outcome
            .retained_unarchived
            .saturating_sub(outcome.detail_dropped);
        self.session_health.detail_dropped = self
            .session_health
            .detail_dropped
            .saturating_add(outcome.detail_dropped);
        self.publish_session_health();
    }

    fn detail_loss_retry_ready(&self, now_ms: u64) -> bool {
        self.detail_loss_retry_at_ms
            .is_none_or(|retry_at| now_ms >= retry_at)
    }

    fn reset_detail_loss_retry(&mut self) {
        self.detail_loss_retry_attempts = 0;
        self.detail_loss_retry_at_ms = None;
    }

    fn record_detail_loss_failure(&mut self, now_ms: u64, error: &io::Error) {
        self.detail_loss_retry_attempts = self.detail_loss_retry_attempts.saturating_add(1);
        let shift = self.detail_loss_retry_attempts.min(8);
        let backoff = DETAIL_LOSS_RETRY_BASE_MS
            .saturating_mul(1u64 << shift)
            .min(DETAIL_LOSS_RETRY_MAX_MS);
        self.detail_loss_retry_at_ms = Some(now_ms.saturating_add(backoff));
        // The on-disk marker no longer provably matches the in-memory summary.
        self.detail_loss_persisted = false;
        self.session_health.last_error = Some(format!("session detail loss marker: {error}"));
        self.publish_session_health();
    }

    fn store_detail_loss(&mut self, loss: SessionDetailLossFile) {
        self.session_detail_loss = Some(loss);
    }

    /// Durably write the intended loss range and delta *before* removing any
    /// detail. If this fails, the caller must keep the sessions resident.
    fn stage_detail_loss(
        &mut self,
        delta: DetailLossDelta,
        clear_before: i64,
        now_ms: u64,
    ) -> io::Result<()> {
        let now = i64::try_from(now_ms).unwrap_or(i64::MAX);
        let (mut next, sealable) = match &self.session_detail_loss {
            Some(loss) if loss.last_ms.is_some_and(|last| last < clear_before) => {
                // The previous range left retention, so the summary restarts.
                (
                    SessionDetailLossFile::empty(SessionDetailLossState::Dirty, now),
                    true,
                )
            }
            Some(loss)
                if loss.state == SessionDetailLossState::Dirty && !self.detail_loss_sealable =>
            {
                // A dirty marker loaded from disk (or dirtied by an earlier
                // process) stays unconfirmed. Fold the new delta in but never
                // seal it as complete.
                (loss.clone(), false)
            }
            Some(loss) => (loss.clone(), true),
            None => (
                SessionDetailLossFile::empty(SessionDetailLossState::Dirty, now),
                true,
            ),
        };
        next.version = SESSION_DETAIL_LOSS_VERSION;
        next.state = SessionDetailLossState::Dirty;
        next.rows = next.rows.saturating_add(delta.rows);
        next.bytes = next.bytes.saturating_add(delta.bytes);
        next.first_ms = Some(
            next.first_ms
                .map_or(delta.first_ms, |first| first.min(delta.first_ms)),
        );
        next.last_ms = Some(
            next.last_ms
                .map_or(delta.last_ms, |last| last.max(delta.last_ms)),
        );
        next.updated_ms = now;
        persist_session_detail_loss(self.ingest.directory(), &next)?;
        self.detail_loss_sealable = sealable;
        // The new delta is not covered by a checkpoint yet.
        self.detail_loss_checkpointed = false;
        self.store_detail_loss(next);
        // The durable marker is now dirty: coverage is unconfirmed until a
        // successful checkpoint lets us seal it.
        self.detail_loss_persisted = false;
        self.publish_session_health();
        Ok(())
    }

    /// Rewrite the marker as a clean summary after the drop is covered by a
    /// published checkpoint. Failure leaves the dirty marker in place.
    fn seal_detail_loss(&mut self, now_ms: u64) {
        if !self.detail_loss_sealable
            || !self.detail_loss_checkpointed
            || !self.detail_loss_retry_ready(now_ms)
        {
            return;
        }
        let Some(loss) = self.session_detail_loss.clone() else {
            return;
        };
        let now = i64::try_from(now_ms).unwrap_or(i64::MAX);
        let mut clean = loss;
        clean.version = SESSION_DETAIL_LOSS_VERSION;
        clean.state = SessionDetailLossState::Clean;
        clean.updated_ms = now;
        match persist_session_detail_loss(self.ingest.directory(), &clean) {
            Ok(()) => {
                self.store_detail_loss(clean);
                self.detail_loss_persisted = true;
                self.detail_loss_sealable = false;
                self.detail_loss_checkpointed = false;
                self.reset_detail_loss_retry();
                self.publish_session_health();
            }
            Err(error) => {
                self.detail_loss_persisted = false;
                self.record_detail_loss_failure(now_ms, &error);
            }
        }
    }

    /// Write a clean zero summary. Used to establish the confirmation window
    /// and to clear a loss range that has left session retention. Unlike a
    /// drop marker this is not an intent, so it can be written directly.
    fn write_clean_detail_loss(&mut self, loss: SessionDetailLossFile, now_ms: u64) {
        if !self.detail_loss_retry_ready(now_ms) {
            return;
        }
        let now = i64::try_from(now_ms).unwrap_or(i64::MAX);
        let mut clean = loss;
        clean.version = SESSION_DETAIL_LOSS_VERSION;
        clean.state = SessionDetailLossState::Clean;
        clean.updated_ms = now;
        match persist_session_detail_loss(self.ingest.directory(), &clean) {
            Ok(()) => {
                self.store_detail_loss(clean);
                self.detail_loss_persisted = true;
                self.detail_loss_sealable = false;
                self.detail_loss_checkpointed = false;
                self.reset_detail_loss_retry();
                self.publish_session_health();
            }
            Err(error) => {
                self.detail_loss_persisted = false;
                self.record_detail_loss_failure(now_ms, &error);
            }
        }
    }

    fn ensure_detail_loss_marker(&mut self, now_ms: u64) {
        if self.session_detail_loss.is_none() {
            let now = i64::try_from(now_ms).unwrap_or(i64::MAX);
            self.write_clean_detail_loss(
                SessionDetailLossFile::empty(SessionDetailLossState::Clean, now),
                now_ms,
            );
        }
    }

    fn clear_expired_detail_loss(&mut self, clear_before: i64, now_ms: u64) {
        let expired = self
            .session_detail_loss
            .as_ref()
            .is_some_and(|loss| loss.last_ms.is_some_and(|last| last < clear_before));
        if expired {
            let now = i64::try_from(now_ms).unwrap_or(i64::MAX);
            self.write_clean_detail_loss(
                SessionDetailLossFile::empty(SessionDetailLossState::Clean, now),
                now_ms,
            );
        } else if self.session_detail_loss.is_some() && !self.detail_loss_persisted {
            // A previous dirty or failed marker can become clean once its
            // range has left retention; otherwise retry only when due.
            self.seal_detail_loss(now_ms);
        }
    }

    fn projection(&self) -> io::Result<&Projection> {
        self.projection.as_ref().ok_or_else(|| {
            self.reopen_required.store(true, Ordering::Release);
            io::Error::other("traffic engine requires reopening")
        })
    }

    fn validate_batch(
        &mut self,
        gateway: &str,
        flows: &[Flow],
        sent_at_ms: u64,
        received_at_ms: u64,
        journal_bytes: u64,
    ) -> io::Result<HashMap<FlowSessionKey, Session>> {
        self.recover_admission_checkpoint()?;
        let (hot_limit, cold_limit, temp_limit) = self.budget_limits()?;
        let mut disk_reservation = self.disk_write_reservation(cold_limit, temp_limit)?;
        disk_reservation.reserve_journal(journal_bytes)?;
        let hot_session_limit = self.hot_session_max_bytes()?;
        let session_budget_active = self.hot_session_budget_active();
        let session_evict = self.hot_session_evict_enabled() && self.session_archive.is_some();
        let projection = self.projection()?;
        let gateway_id = GatewayId(self.ingest.dictionary_id(Gateway, gateway).unwrap_or(0));
        let mut totals = HashMap::new();
        let mut batch_entries = HashSet::new();
        let mut recalled_sessions = HashMap::new();
        let mut possible_corrections = Vec::new();
        let mut changed_keys = HashSet::new();
        let archive = SessionArchiveRead::new(self.session_archive.as_deref());
        for flow in flows {
            let event_at_ms = flow.event_at_ms(sent_at_ms)?;
            let bucket = projection.traffic.layout.bucket(event_at_ms)?;
            let key = flow.key(gateway_id, received_at_ms)?;
            let delta = flow.traffic();
            let delta_has_traffic = has_traffic(delta[0], delta[1], delta[2]);
            if !delta_has_traffic && !flow.is_zero_traffic_end() {
                continue;
            }
            let counts = match totals.entry(key) {
                std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::hash_map::Entry::Vacant(entry) => {
                    let baseline = if let Some(session) = projection.sessions.get(&key) {
                        session.traffic()
                    } else if gateway_id.0 != 0
                        && let Some(session) = archive.load(&self.ingest, gateway, key)?
                    {
                        let traffic = session.traffic();
                        recalled_sessions.insert(key, session);
                        traffic
                    } else {
                        [0; 3]
                    };
                    entry.insert(baseline)
                }
            };
            add_traffic(counts, delta)?;
            let existing = projection
                .sessions
                .get(&key)
                .or_else(|| recalled_sessions.get(&key));
            if let Some(session) = existing {
                let mut attribution = session.attribution.clone();
                let attribution_changed = if recalled_sessions.contains_key(&key) {
                    attribution.merge_prefer_incoming(&flow.attribution)
                } else {
                    attribution.merge(&flow.attribution)
                };
                let scope_changed = flow.scope != FlowScope::Unspecified as i32
                    && flow.scope != session.fact.scope as i32;
                let device_changed = delta_has_traffic
                    && device_value(gateway, &flow.mac).is_some_and(|value| {
                        self.ingest
                            .dictionary_id(Device, &value)
                            .is_none_or(|id| id != session.fact.device_id.0)
                    });
                if attribution_changed
                    || scope_changed
                    || device_changed
                    || changed_keys.contains(&key)
                {
                    changed_keys.insert(key);
                    let received_at_i64 = i64::try_from(received_at_ms).map_err(invalid)?;
                    if session.cold_contrib_possible(received_at_i64) {
                        possible_corrections.push(session.session_id(&self.ingest)?);
                    }
                }
            } else if !delta_has_traffic {
                let mut attribution = FlowAttribution::default();
                if attribution.merge(&flow.attribution)
                    || flow.scope != FlowScope::Unspecified as i32
                {
                    let candidates = if flow.policy_flow_id.is_empty() {
                        projection
                            .sessions_by_remote_ip
                            .get(&key.remote_ip)
                            .into_iter()
                            .flatten()
                            .filter(|candidate| same_lifetime_tuple(candidate, &key))
                            .copied()
                            .collect::<Vec<_>>()
                    } else if let Some(policy_id) =
                        self.ingest.dictionary_id(PolicyFlow, &flow.policy_flow_id)
                    {
                        projection
                            .sessions_by_policy_flow
                            .iter()
                            .filter(|(policy, _)| {
                                policy.gateway_id == gateway_id
                                    && policy.flow_id.0 == policy_id
                                    && policy.direction == key.direction
                            })
                            .map(|(_, candidate)| *candidate)
                            .collect()
                    } else {
                        Vec::new()
                    };
                    let received_at_i64 = i64::try_from(received_at_ms).map_err(invalid)?;
                    for candidate in candidates {
                        let candidate_session = &projection.sessions[&candidate];
                        if candidate_session.cold_contrib_possible(received_at_i64) {
                            possible_corrections.push(candidate_session.session_id(&self.ingest)?);
                        }
                    }
                }
            }
            if bucket.is_some() && delta_has_traffic {
                batch_entries.insert((key, Tier::Minute.floor(event_at_ms)));
            }
        }
        drop(archive);
        let batch_output = self.contrib_cow_output(
            possible_corrections.into_iter(),
            projection.traffic.layout.day_from(),
            None,
        )?;
        disk_reservation.reserve(batch_output)?;

        let projected_sessions = if session_budget_active {
            let bytes = projection.projected_hot_session_bytes(
                &self.ingest,
                gateway_id,
                flows,
                sent_at_ms,
                received_at_ms,
                &recalled_sessions,
            )?;
            if bytes <= hot_session_limit && !self.inline_cooling_due(received_at_ms) {
                return Ok(recalled_sessions);
            }
            Some(bytes)
        } else {
            None
        };
        let projected_contributions =
            projection.projected_hot_contribution_bytes(&self.ingest, &batch_entries);
        let contrib_exceeded = projected_contributions > hot_limit;
        // Without a session budget, enforce the standalone contribution limit.
        let (projected, hot_session_limit) = projected_sessions
            .map_or((projected_contributions, hot_limit), |bytes| {
                (bytes, hot_session_limit)
            });
        let session_exceeded = projected > hot_session_limit;
        if !session_exceeded && !contrib_exceeded {
            return Ok(recalled_sessions);
        }

        #[cfg(test)]
        let cold_enabled = self
            .test_cold_contrib_enabled
            .unwrap_or_else(cold_contrib_enabled);
        #[cfg(not(test))]
        let cold_enabled = cold_contrib_enabled();
        let cutoff = i64::try_from(received_at_ms)
            .map_err(invalid)?
            .saturating_sub(CONTRIBUTION_COOLING_WINDOW_MS);
        let layout = projection.traffic.layout;
        let has_coolable =
            cold_enabled && projection.has_coolable_contributions(layout.day_from(), cutoff);
        // Never discard a contribution. If both limits bind and
        // the request can fit, persist the resident rows before rechecking
        // admission (including COW reservations against the new archive).
        if cold_enabled
            && contrib_exceeded
            && session_exceeded
            && projected
                .saturating_sub(projected_contributions)
                .saturating_add(
                    (batch_entries.len() as u64).saturating_mul(HOT_CONTRIB_BYTES_PER_ENTRY),
                )
                <= hot_session_limit
            && self.spill_recent(projected, hot_session_limit, &mut disk_reservation)?
        {
            return self.validate_batch(gateway, flows, sent_at_ms, received_at_ms, journal_bytes);
        }
        if !session_exceeded && !has_coolable {
            self.next_cooling_probe_ms = received_at_ms.saturating_add(COOLING_PROBE_INTERVAL_MS);
        }
        if session_exceeded || has_coolable {
            let checkpoint_output =
                self.checkpoint_disk_output(layout, has_coolable.then_some(cutoff))?;
            disk_reservation.reserve(checkpoint_output)?;
            let hot_evict_keys: HashSet<FlowSessionKey> = if session_exceeded && session_evict {
                let archived_candidates =
                    self.maintain_session_archive(received_at_ms, cutoff, 0, disk_reservation)?;
                let projection = self.projection()?;
                let stale_cutoff =
                    i64::try_from(received_at_ms.saturating_sub(projection.stale_open_grace_ms))
                        .unwrap_or(i64::MAX);
                archived_candidates
                    .into_iter()
                    .filter(|key| {
                        !totals.contains_key(key)
                            && projection.is_hot_evict_eligible(*key, cutoff, stale_cutoff)
                    })
                    .collect()
            } else {
                HashSet::new()
            };

            if session_exceeded && hot_evict_keys.is_empty() && !has_coolable {
                return Err(capacity_exhausted(if session_budget_active {
                    "hot session"
                } else {
                    "hot contribution"
                }));
            }

            self.checkpoint_for_admission(layout, has_coolable.then_some(cutoff), &hot_evict_keys)?;
            self.next_cooling_probe_ms = received_at_ms.saturating_add(COOLING_PROBE_INTERVAL_MS);
            let projection = self.projection()?;
            if !session_budget_active {
                if projection.projected_hot_contribution_bytes(&self.ingest, &batch_entries)
                    > hot_limit
                {
                    return Err(capacity_exhausted("hot contribution"));
                }
            } else if session_exceeded
                && projection.projected_hot_session_bytes(
                    &self.ingest,
                    gateway_id,
                    flows,
                    sent_at_ms,
                    received_at_ms,
                    &recalled_sessions,
                )? > hot_session_limit
            {
                return Err(capacity_exhausted("hot session"));
            }
        }
        Ok(recalled_sessions)
    }

    // A successful spill empties the resident contribution set, so a second
    // admission pass cannot spill again. Session eviction keeps its usual age.
    fn spill_recent(
        &mut self,
        projected: u64,
        limit: u64,
        reservation: &mut DiskWriteReservation,
    ) -> io::Result<bool> {
        let projection = self.projection()?;
        let resident = projection
            .hot_contributions_total
            .saturating_mul(HOT_CONTRIB_BYTES_PER_ENTRY);
        let layout = projection.traffic.layout;
        if !cold_contrib_enabled()
            || resident == 0
            || projected.saturating_sub(resident) > limit
            || !projection.has_coolable_contributions(layout.day_from(), i64::MAX)
        {
            return Ok(false);
        }
        reservation.reserve(self.checkpoint_disk_output(layout, Some(i64::MAX))?)?;
        self.checkpoint_for_admission(layout, Some(i64::MAX), &HashSet::new())?;
        Ok(true)
    }

    fn checkpoint_for_admission(
        &mut self,
        layout: TierLayout,
        cutoff: Option<i64>,
        hot_evict_keys: &HashSet<FlowSessionKey>,
    ) -> io::Result<()> {
        self.pending_admission_checkpoint = Some(AdmissionCheckpoint {
            previous: self
                .archive
                .snapshot()?
                .and_then(|snapshot| snapshot.checkpoint()),
            cutoff: cutoff.unwrap_or(i64::MIN),
            evicted_sessions: hot_evict_keys.iter().copied().collect(),
        });
        let projection = self.projection.as_mut().expect("validated projection");
        if !hot_evict_keys.is_empty() {
            projection.has_archived_sessions = true;
        }
        if let Err(error) = Self::publish_checkpoint_with_excluded_sessions(
            &self.archive,
            &self.contrib_archive,
            &self.ingest,
            projection,
            layout,
            cutoff,
            hot_evict_keys,
        ) {
            if let Err(recovery_error) = self.recover_admission_checkpoint() {
                tracing::warn!(%recovery_error, "admission checkpoint recovery will be retried");
            }
            return Err(if error.kind() == ErrorKind::StorageFull {
                capacity_exhausted("cold disk")
            } else {
                error
            });
        }
        projection.traffic.unload_archive();
        for key in hot_evict_keys {
            projection.evict_hot_session_to_cold(*key);
        }
        self.pending_admission_checkpoint = None;
        Ok(())
    }

    fn reset_session_archive_status(&mut self) {
        if let Some(projection) = self.projection.as_mut() {
            for session in projection.sessions.values_mut() {
                session.archive_status_known = false;
                session.archived_revision = None;
            }
        }
    }

    fn recover_admission_checkpoint(&mut self) -> io::Result<()> {
        if self.pending_retention_manifest_sync {
            crate::sync_all(&File::open(self.archive.directory())?)?;
            self.pending_retention_manifest_sync = false;
        }
        if self.pending_retention_session_recovery {
            let (archive, manifest) = SessionArchive::open(self.ingest.directory())?;
            self.sessions_retained_from_ms =
                Some(manifest.map_or(0, |manifest| manifest.state.sessions_retained_from_ms));
            self.session_archive = Some(Arc::new(archive));
            self.reset_session_archive_status();
            self.pending_retention_session_recovery = false;
        }
        let Some(pending) = self.pending_admission_checkpoint.as_ref() else {
            return Ok(());
        };
        let previous = pending.previous;
        let cutoff = pending.cutoff;
        let current = self
            .archive
            .snapshot()?
            .and_then(|snapshot| snapshot.checkpoint());
        if current == previous {
            self.contrib_archive
                .rollback_uncommitted_checkpoints(current)?;
            let (contrib_archive, _) = ContribArchive::open(self.ingest.directory())?;
            self.contrib_archive = Arc::new(contrib_archive);
        } else {
            crate::sync_all(&File::open(self.archive.directory())?)?;
            let evicted = self
                .pending_admission_checkpoint
                .as_mut()
                .map(|pending| std::mem::take(&mut pending.evicted_sessions))
                .unwrap_or_default();
            let projection = self.projection.as_mut().expect("validated projection");
            projection.prune_contributions(projection.traffic.layout.day_from(), Some(cutoff));
            projection.traffic.unload_archive();
            for key in evicted {
                projection.evict_hot_session_to_cold(key);
            }
        }
        self.pending_admission_checkpoint = None;
        Ok(())
    }

    fn hot_session_evict_enabled(&self) -> bool {
        #[cfg(test)]
        if let Some(enabled) = self.test_hot_session_evict_enabled {
            return enabled;
        }
        hot_session_evict_enabled()
    }

    // Automatic cooling runs on the existing maintenance tick. Only an
    // operator-specified target requests extra inline cooling during ingest.
    // A hard session limit always bypasses this gate.
    fn inline_cooling_due(&self, now_ms: u64) -> bool {
        #[cfg(any(test, feature = "test-support"))]
        let explicit = self.test_budgets.is_some() || self.explicit_contribution_target;
        #[cfg(not(any(test, feature = "test-support")))]
        let explicit = self.explicit_contribution_target;
        explicit && now_ms >= self.next_cooling_probe_ms
    }

    fn hot_session_budget_active(&self) -> bool {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(limit) = self.test_hot_session_max_bytes {
            return limit != u64::MAX;
        }
        self.hot_session_evict_enabled() || std::env::var_os(HOT_SESSION_BUDGET_ENV).is_some()
    }

    fn hot_session_max_bytes(&self) -> io::Result<u64> {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(limit) = self.test_hot_session_max_bytes {
            return Ok(limit);
        }
        configured_budget(HOT_SESSION_BUDGET_ENV, DEFAULT_HOT_SESSION_BUDGET)
    }

    #[cfg(test)]
    pub(crate) fn set_test_hot_session_evict_enabled(&mut self, enabled: bool) {
        self.test_hot_session_evict_enabled = Some(enabled);
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn set_test_hot_session_max_bytes(&mut self, max_bytes: u64) {
        self.test_hot_session_max_bytes = Some(max_bytes);
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn set_test_session_cow_threshold(&mut self, threshold: usize) {
        if let Some(archive) = &self.session_archive {
            archive.set_cow_threshold(threshold);
        }
    }

    #[cfg(test)]
    fn hot_sessions_bytes(&self) -> io::Result<u64> {
        Ok(self.projection()?.hot_sessions_bytes())
    }

    /// Measures on-disk bytes across the traffic, session, and contribution
    /// Parquet archives plus top-level journal and checkpoint files.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if a storage directory cannot be read.
    pub fn disk_usage(&self) -> io::Result<TrafficDiskUsage> {
        let traffic_archive_bytes = directory_file_bytes(self.archive.directory())?;
        let session_archive_bytes = match self.session_archive.as_deref() {
            Some(archive) => directory_file_bytes(archive.directory())?,
            None => 0,
        };
        let contrib_archive_bytes = directory_file_bytes(self.contrib_archive.directory())?;
        let journal_bytes = directory_file_bytes(self.ingest.directory())?;
        Ok(TrafficDiskUsage {
            traffic_archive_bytes,
            session_archive_bytes,
            contrib_archive_bytes,
            journal_bytes,
        })
    }

    fn total_cold_and_temp_disk_usage(&self) -> io::Result<(u64, u64)> {
        let mut cold_bytes = 0u64;
        let mut temp_bytes = 0u64;
        let dirs = [
            Some(self.contrib_archive.directory()),
            self.session_archive
                .as_deref()
                .map(SessionArchive::directory),
            Some(self.archive.directory()),
        ];
        for dir in dirs.into_iter().flatten() {
            let (cold, temp) = contribution_disk_usage(dir)?;
            cold_bytes = cold_bytes.saturating_add(cold);
            temp_bytes = temp_bytes.saturating_add(temp);
        }
        Ok((cold_bytes, temp_bytes))
    }

    fn disk_write_reservation(
        &self,
        cold_limit: u64,
        temp_limit: u64,
    ) -> io::Result<DiskWriteReservation> {
        #[cfg(any(test, feature = "test-support"))]
        let bypass_cache = self.test_budgets.is_some() || self.test_hot_session_max_bytes.is_some();
        #[cfg(not(any(test, feature = "test-support")))]
        let bypass_cache = false;

        let dir_mtimes = [
            fs::metadata(self.contrib_archive.directory())
                .ok()
                .and_then(|m| m.modified().ok()),
            self.session_archive
                .as_ref()
                .and_then(|a| fs::metadata(a.directory()).ok())
                .and_then(|m| m.modified().ok()),
            fs::metadata(self.archive.directory())
                .ok()
                .and_then(|m| m.modified().ok()),
        ];

        let (cold, temp, available) = if !bypass_cache
            && let Some((at, cached_mtimes, cold, temp, available)) = *self
                .disk_usage_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
            && at.elapsed() < std::time::Duration::from_secs(2)
            && cached_mtimes == dir_mtimes
            && available >= 64 * 1024 * 1024
            && cold <= cold_limit / 2
            && temp <= temp_limit / 2
        {
            (cold, temp, available)
        } else {
            let (cold, temp) = self.total_cold_and_temp_disk_usage()?;
            let available = [
                self.ingest.directory(),
                self.archive.directory(),
                self.contrib_archive.directory(),
                self.session_archive
                    .as_deref()
                    .map_or(self.ingest.directory(), SessionArchive::directory),
            ]
            .into_iter()
            .map(fs2::available_space)
            .try_fold(u64::MAX, |available, free| {
                Ok::<_, io::Error>(available.min(free?))
            })?;
            if !bypass_cache {
                *self
                    .disk_usage_cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                    Some((std::time::Instant::now(), dir_mtimes, cold, temp, available));
            }
            (cold, temp, available)
        };
        let mut reservation = DiskWriteReservation {
            cold,
            temp,
            cold_limit,
            temp_limit,
            available,
            output: 0,
            journal: 0,
        };
        reservation.reserve(0)?;
        Ok(reservation)
    }

    fn contrib_cow_output(
        &self,
        mut session_ids: impl Iterator<Item = String>,
        retained_from: i64,
        session_window: Option<(i64, i64)>,
    ) -> io::Result<u64> {
        let Some(first_id) = session_ids.next().filter(|_| cold_contrib_enabled()) else {
            return Ok(0);
        };
        let Some(snapshot) = self.contrib_archive.pin_for_query()? else {
            return Ok(0);
        };
        let mut candidates = BTreeMap::<u64, BTreeSet<String>>::new();
        for id in std::iter::once(first_id).chain(session_ids) {
            candidates
                .entry(xxh3_64(id.as_bytes()))
                .or_default()
                .insert(id);
        }
        let mut partitions = BTreeSet::new();
        let mut rows = 0u64;
        let retained_from = retained_from.max(snapshot.manifest.state.retained_from_ms);
        for entry in &snapshot.manifest.entries {
            let ColdPartStats::Contrib {
                min_session_hash,
                max_session_hash,
                min_minute_ms,
                max_minute_ms,
            } = entry.stats
            else {
                return Err(invalid("expected contrib stats"));
            };
            if max_minute_ms < retained_from
                || session_window
                    .is_some_and(|(from, to)| max_minute_ms < from || min_minute_ms > to)
            {
                continue;
            }
            let mut matches = candidates
                .range(min_session_hash..=max_session_hash)
                .peekable();
            if matches.peek().is_none() {
                continue;
            }
            let store = self.contrib_archive.store();
            store.verify_index_cached(entry)?;
            let path = store.directory().join(&entry.index_filename);
            let mut index = CidxLookup::open(&path)?;
            for (&hash, ids) in matches {
                let slices = index.matches(hash)?;
                if slices.is_empty()
                    || ids.iter().all(|id| {
                        crate::cold::contrib::is_superseded(
                            &snapshot.manifest.superseded_sessions,
                            entry.gateway_id,
                            entry.hour_bucket_ms,
                            id,
                            entry.seq,
                        )
                    })
                {
                    continue;
                }
                for (_, _, count) in slices {
                    rows = rows.saturating_add(count as u64);
                    partitions.insert((entry.gateway_id, entry.hour_bucket_ms));
                }
            }
        }
        if partitions.is_empty() {
            return Ok(0);
        }
        // One manifest and at most one part per affected gateway/hour.
        // Sparse updates use deltas. A dense rewrite can additionally retain
        // at most as many old rows as there are replacements (see cow_replace).
        Ok(snapshot.manifest_bytes.saturating_add(cold_output_estimate(
            rows.saturating_mul(2),
            partitions.len(),
        )))
    }

    fn checkpoint_disk_output(
        &self,
        layout: TierLayout,
        cool_before: Option<i64>,
    ) -> io::Result<u64> {
        let projection = self.projection()?;
        let mut output = 1024u64;
        let mut target_parts = BTreeSet::new();
        let mut hot_traffic_rows = 0u64;
        let mut archived_traffic_bytes = 0u64;
        for fact in projection.traffic.aggregate.facts(layout.archived()) {
            let fact = fact.map_err(aggregate_error)?;
            if let Some((tier, start)) = layout.bucket(fact.bucket_start_ms)? {
                target_parts.insert((start, tier));
                hot_traffic_rows = hot_traffic_rows.saturating_add(1);
            }
        }
        if let Some(snapshot) = self.archive.snapshot()? {
            for part in snapshot.entries_for_query()? {
                let previous = rollup_part_tier(projection.traffic.layout, part);
                let unchanged = previous.is_some()
                    && previous == rollup_part_tier(layout, part)
                    && projection
                        .traffic
                        .dirty_archive
                        .range(part.min_bucket_ms..=part.max_bucket_ms)
                        .next()
                        .is_none();
                if unchanged {
                    let cached = self
                        .traffic_part_json_sizes
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .get(&part.filename)
                        .copied();
                    let part_bytes = match cached {
                        Some(bytes) => bytes,
                        None => {
                            let bytes = serialized_size(part)?;
                            let mut cache = self
                                .traffic_part_json_sizes
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if cache.len() >= 16_384 {
                                cache.clear();
                            }
                            cache.insert(part.filename.clone(), bytes);
                            bytes
                        }
                    };
                    output = output.saturating_add(part_bytes);
                } else {
                    let mut time = part.min_bucket_ms.max(layout.day_from());
                    let end = part
                        .max_bucket_ms
                        .min(layout.hot_minute_from().saturating_sub(1));
                    if time <= end {
                        // Existing Parquet parts are already compressed on disk;
                        // sizing rewritten/rolled-up archive input from on-disk
                        // `size_bytes` avoids inflating rollup estimates by 10x-30x
                        // when `part.row_count` is multiplied by `COLD_FIXED_ROW_BYTES`.
                        archived_traffic_bytes =
                            archived_traffic_bytes.saturating_add(part.size_bytes);
                    }
                    while time <= end {
                        let Some((tier, start)) = layout.bucket(time)? else {
                            break;
                        };
                        target_parts.insert((start, tier));
                        time = start + i64::from(tier.bucket_ms());
                    }
                }
            }
        }
        output = output
            .saturating_add(archived_traffic_bytes)
            .saturating_add(cold_output_estimate(hot_traffic_rows, target_parts.len()));

        let existing_contrib = self.contrib_archive.pin_for_query()?;
        // Estimate without building (and then discarding) a second archive
        // payload. A partially tracked tally becomes two physical rows.
        let mut contrib_rows = 0u64;
        let mut strings = 0u64;
        let mut partitions = BTreeSet::new();
        if let Some(cutoff) = cool_before.filter(|_| cold_contrib_enabled()) {
            for session in projection.sessions.values() {
                for (key, value) in session.coolable(layout.day_from(), cutoff) {
                    let count = 1 + u64::from(matches!(value.insight, TrackedInsight::Partial(_)));
                    let len = match session.cursor_id.as_deref() {
                        Some(id) => id.len(),
                        None => session.session_id(&self.ingest)?.len(),
                    };
                    contrib_rows = contrib_rows.saturating_add(count);
                    strings = strings.saturating_add((len as u64).saturating_mul(count));
                    partitions.insert((
                        key.gateway_id.0,
                        crate::cold::manifest::hour_floor(key.minute_start_ms),
                    ));
                }
            }
        }
        if contrib_rows != 0
            || existing_contrib.as_ref().is_some_and(|snapshot| {
                snapshot.manifest.state.retained_from_ms < layout.day_from()
            })
        {
            let manifest_bytes = existing_contrib
                .as_ref()
                .map_or(1024, |snapshot| snapshot.manifest_bytes);
            output = output
                .saturating_add(manifest_bytes)
                .saturating_add(cold_output_estimate(contrib_rows, partitions.len()))
                .saturating_add(strings.saturating_mul(4));
        }
        if output > 268_435_456 {
            tracing::warn!(
                output,
                hot_traffic_rows,
                archived_traffic_bytes,
                target_parts = target_parts.len(),
                contrib_rows,
                "traffic checkpoint disk estimate is large"
            );
        }
        Ok(output)
    }

    fn budget_limits(&self) -> io::Result<(u64, u64, u64)> {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(budgets) = self.test_budgets {
            return Ok(budgets);
        }
        Ok((
            self.contribution_target,
            configured_budget_pair(
                COLD_DISK_BUDGET_ENV,
                COLD_CONTRIB_BUDGET_ENV,
                DEFAULT_COLD_CONTRIB_BUDGET,
            )?,
            configured_budget_pair(
                COMPACT_TEMP_BUDGET_ENV,
                CONTRIB_TEMP_BUDGET_ENV,
                DEFAULT_CONTRIB_TEMP_BUDGET,
            )?,
        ))
    }

    #[cfg(test)]
    fn set_test_summary_limits(
        &mut self,
        app_org: usize,
        dest_meta: usize,
        group: usize,
        devices_per_key: usize,
    ) -> io::Result<()> {
        let projection = self
            .projection
            .as_mut()
            .ok_or_else(|| io::Error::other("traffic engine requires reopening"))?;
        projection.summaries.app_org.max_entries = app_org;
        projection.summaries.app_org.evict_excess();
        projection.summaries.dest_meta.max_entries = dest_meta;
        projection.summaries.dest_meta.max_devices_per_key = devices_per_key;
        projection.summaries.dest_meta.evict_excess();
        projection.summaries.org_stats.max_entries = group;
        projection.summaries.org_stats.max_devices_per_key = devices_per_key;
        projection.summaries.org_stats.evict_excess();
        projection.summaries.proto_stats.max_entries = group;
        projection.summaries.proto_stats.max_devices_per_key = devices_per_key;
        projection.summaries.proto_stats.evict_excess();
        Ok(())
    }

    #[cfg(test)]
    fn set_test_budgets(&mut self, hot: u64, cold: u64, temp: u64) {
        self.test_budgets = Some((hot, cold, temp));
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn set_test_disk_budgets(&mut self, budgets: Option<(u64, u64, u64)>) {
        self.test_budgets = budgets;
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn test_sessions_retained_from_ms(&self) -> io::Result<i64> {
        self.sessions_retained_from_ms()
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    #[must_use]
    pub fn test_has_projection(&self) -> bool {
        self.projection.is_some()
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    #[must_use]
    pub fn test_archive_dir(&self) -> &Path {
        self.archive.directory()
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    #[must_use]
    pub fn test_ingest_dir(&self) -> &Path {
        self.ingest.directory()
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    #[must_use]
    pub fn test_session_archive_dir(&self) -> Option<&Path> {
        self.session_archive
            .as_deref()
            .map(SessionArchive::directory)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn test_next_archive_generation(&self) -> io::Result<u64> {
        Ok(self.archive.snapshot()?.map_or(0, |s| s.generation()) + 1)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn test_next_session_generation(&self) -> io::Result<Option<u64>> {
        self.session_archive
            .as_ref()
            .map(|archive| Ok(archive.pin_for_query()?.map_or(0, |s| s.generation()) + 1))
            .transpose()
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    #[must_use]
    pub fn test_next_ingest_seq(&self) -> u64 {
        self.ingest.acknowledged_through().map_or(1, |s| s + 1)
    }

    #[cfg(test)]
    fn set_test_cold_contrib_enabled(&mut self, enabled: bool) {
        self.test_cold_contrib_enabled = Some(enabled);
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn test_force_rotate_once(&mut self) {
        self.test_force_rotate_once = true;
    }

    fn commit(
        &mut self,
        identity: &BatchIdentity,
        event: Event,
        ts: u64,
        recalled: HashMap<FlowSessionKey, Session>,
        payload: Vec<u8>,
    ) -> io::Result<()> {
        self.recover_admission_checkpoint()?;
        let ts_ms = i64::try_from(ts).map_err(invalid)?;
        let seq = self
            .ingest
            .acknowledged_through()
            .map_or(Some(FIRST_SEQ), |seq| seq.checked_add(1))
            .ok_or_else(|| io::Error::other("journal sequence exhausted"))?;
        let refs = self.ingest.prepare_refs(event.dictionary_values())?;
        let record = JournalRecord {
            seq,
            ts_ms,
            payload,
        };
        let (_, cold_limit, temp_limit) = self.budget_limits()?;
        check_filesystem_available(
            fs2::available_space(self.ingest.directory())?,
            journal_write_bytes(record.payload.len()),
        )?;
        let mut projection = self.projection.take().ok_or_else(|| {
            self.reopen_required.store(true, Ordering::Release);
            io::Error::other("traffic engine requires reopening")
        })?;
        let mut commit_guard = ReopenRequiredGuard::new(&self.reopen_required);
        let outcome = self
            .ingest
            .accept_batch(identity, &[record], &refs)
            .map_err(io::Error::other)?;
        if outcome != AcceptOutcome::Accepted {
            return Err(io::Error::other(
                "unexpected duplicate after traffic admission",
            ));
        }
        let archive_read = ArchiveRead {
            archive: &self.archive,
            snapshot: OnceCell::new(),
        };
        let commit_contrib = cold_contrib_enabled().then_some(self.contrib_archive.as_ref());
        projection.apply(
            &self.ingest,
            event,
            ts_ms,
            Some(&archive_read),
            commit_contrib,
            &mut SessionBaselines::Prepared(recalled),
        )?;
        projection.refresh_app_classification(&self.ingest, self.session_archive.as_deref())?;
        drop(archive_read);
        self.projection = Some(projection);
        commit_guard.disarm();
        let layout = self.projection()?.traffic.layout;
        let cool_before = Some(ts_ms.saturating_sub(CONTRIBUTION_COOLING_WINDOW_MS));
        let rotate = if self.ingest.needs_rotation() {
            let reservation = self
                .checkpoint_disk_output(layout, cool_before)
                .and_then(|bytes| {
                    self.disk_write_reservation(cold_limit, temp_limit)?
                        .reserve(bytes)
                });
            match reservation {
                Ok(()) => true,
                Err(error) if error.kind() == ErrorKind::StorageFull => false,
                Err(error) => return Err(error),
            }
        } else {
            false
        };
        let mut projection = self.projection.take().expect("validated projection");
        let mut rotate_guard = ReopenRequiredGuard::new(&self.reopen_required);
        if rotate {
            Self::publish_checkpoint(
                &self.archive,
                &self.contrib_archive,
                &self.ingest,
                &mut projection,
                layout,
                cool_before,
            )?;
            projection.traffic.unload_archive();
            Self::rotate(
                &self.archive,
                &self.contrib_archive,
                self.session_archive.as_deref(),
                &mut self.ingest,
                &projection,
            )?;
        }
        self.projection = Some(projection);
        rotate_guard.disarm();
        if rotate {
            Self::reclaim(
                &self.archive,
                &self.contrib_archive,
                self.session_archive.as_deref(),
                &self.ingest,
            )?;
        }
        Ok(())
    }
}

struct ReopenRequiredGuard {
    flag: Arc<AtomicBool>,
    armed: bool,
}

impl ReopenRequiredGuard {
    fn new(flag: &Arc<AtomicBool>) -> Self {
        Self {
            flag: Arc::clone(flag),
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ReopenRequiredGuard {
    fn drop(&mut self) {
        if self.armed {
            self.flag.store(true, Ordering::Release);
        }
    }
}

struct DiskWriteReservation {
    cold: u64,
    temp: u64,
    cold_limit: u64,
    temp_limit: u64,
    available: u64,
    output: u64,
    journal: u64,
}

impl DiskWriteReservation {
    fn available_output_budget(&self) -> u64 {
        let by_cold = self.cold_limit.saturating_sub(
            self.cold
                .saturating_add(self.temp)
                .saturating_add(self.output),
        );
        let by_temp = self
            .temp_limit
            .saturating_sub(self.temp.saturating_add(self.output));
        let by_fs = self.available.saturating_sub(
            FILESYSTEM_HEADROOM_BYTES
                .saturating_add(self.output)
                .saturating_add(self.journal),
        );
        by_cold.min(by_temp).min(by_fs)
    }

    fn reserve_journal(&mut self, bytes: u64) -> io::Result<()> {
        check_filesystem_available(self.available, self.output.saturating_add(bytes))?;
        self.journal = bytes;
        Ok(())
    }

    fn reserve(&mut self, bytes: u64) -> io::Result<()> {
        let output = self
            .output
            .checked_add(bytes)
            .ok_or_else(|| capacity_exhausted("cold disk"))?;
        let temp = self.temp.saturating_add(output);
        if self.cold.saturating_add(temp) > self.cold_limit {
            tracing::warn!(
                cold = self.cold,
                temp,
                output,
                bytes,
                cold_limit = self.cold_limit,
                "cold disk reservation rejected"
            );
            return Err(capacity_exhausted("cold disk"));
        }
        if temp > self.temp_limit {
            tracing::warn!(
                cold = self.cold,
                temp,
                output,
                bytes,
                temp_limit = self.temp_limit,
                "temporary space reservation rejected"
            );
            return Err(capacity_exhausted("merge temporary space"));
        }
        check_filesystem_available(self.available, output.saturating_add(self.journal))?;
        self.output = output;
        Ok(())
    }
}

fn journal_write_bytes(payload_len: usize) -> u64 {
    (payload_len as u64).saturating_mul(2).saturating_add(1024)
}

fn check_filesystem_available(available: u64, bytes: u64) -> io::Result<()> {
    if available < FILESYSTEM_HEADROOM_BYTES.saturating_add(bytes) {
        return Err(capacity_exhausted("filesystem free space"));
    }
    Ok(())
}

fn rollup_part_tier(layout: TierLayout, entry: &crate::manifest::PartEntry) -> Option<Tier> {
    layout.owner(entry.min_bucket_ms).filter(|&tier| {
        layout.owner(entry.max_bucket_ms) == Some(tier)
            && tier.floor(entry.min_bucket_ms) == entry.min_bucket_ms
            && tier.floor(entry.max_bucket_ms) == entry.max_bucket_ms
            && (tier != Tier::Minute || entry.max_bucket_ms < layout.hot_minute_from())
    })
}

fn cold_output_estimate(rows: u64, parts: usize) -> u64 {
    rows.saturating_mul(COLD_FIXED_ROW_BYTES)
        .saturating_add((parts as u64).saturating_mul(COLD_PART_OVERHEAD_BYTES))
}

fn directory_file_bytes(path: &Path) -> io::Result<u64> {
    let entries = match fs::read_dir(path) {
        Ok(entries) => entries,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error),
    };
    let mut total = 0u64;
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        let file_type = match entry.file_type() {
            Ok(file_type) => file_type,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        if !file_type.is_file() {
            continue;
        }
        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        total = total.saturating_add(metadata.len());
    }
    Ok(total)
}

/// Entry inspections tolerate `NotFound` because deferred reclamation can unlink
/// retired archive files after `read_dir` yields them.
fn contribution_entry_usage(entry: &fs::DirEntry) -> io::Result<Option<(bool, u64)>> {
    let file_type = match entry.file_type() {
        Ok(file_type) => file_type,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !file_type.is_file() {
        return Ok(None);
    }
    let metadata = match entry.metadata() {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let temporary = entry.path().extension().is_some_and(|ext| ext == "tmp");
    Ok(Some((temporary, metadata.len())))
}

fn contribution_disk_usage(path: &Path) -> io::Result<(u64, u64)> {
    let entries = match fs::read_dir(path) {
        Ok(entries) => entries,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok((0, 0)),
        Err(error) => return Err(error),
    };
    let (mut cold_bytes, mut temp_bytes) = (0u64, 0u64);
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        let Some((temporary, len)) = contribution_entry_usage(&entry)? else {
            continue;
        };
        if temporary {
            temp_bytes = temp_bytes.saturating_add(len);
        } else {
            cold_bytes = cold_bytes.saturating_add(len);
        }
    }
    Ok((cold_bytes, temp_bytes))
}

fn traffic_role_code(role: &str) -> u8 {
    match role {
        "tracker_service" => 1,
        "" | "unknown" => 0,
        _ => 2,
    }
}

fn attribution_string_lengths(attr: &FlowAttribution) -> [usize; 8] {
    [
        attr.domain.as_deref().map_or(0, str::len),
        attr.organization_id.len(),
        attr.application_id.len(),
        attr.category_id.len(),
        attr.traffic_role.len(),
        attr.protocol_id.len(),
        attr.reason.len(),
        attr.evidence_json.len(),
    ]
}

fn attribution_string_bytes(attr: &FlowAttribution) -> u64 {
    attribution_string_lengths(attr)
        .into_iter()
        .map(|len| len as u64)
        .sum()
}

fn session_estimated_bytes(session: &Session) -> u64 {
    let base = std::mem::size_of::<Session>() as u64 + HOT_SESSION_INDEX_BYTES_PER_ENTRY;
    let strings = session.cursor_id.as_deref().map_or(0, str::len) as u64
        + session.source_segment.len() as u64
        + session.destination_segment.len() as u64
        + attribution_string_bytes(&session.attribution);
    let contrib =
        (session.contributions.0.len() as u64).saturating_mul(HOT_CONTRIB_BYTES_PER_ENTRY);
    base.saturating_add(strings).saturating_add(contrib)
}

fn projected_flow_session_base_bytes(ingest: &DurabilityPipeline, key: &FlowSessionKey) -> u64 {
    let base = std::mem::size_of::<Session>() as u64 + HOT_SESSION_INDEX_BYTES_PER_ENTRY;
    let cursor_len = ingest
        .resolve(Gateway, key.gateway_id.0)
        .map_or(64, |gw| session_id_string(key, gw).len() as u64);
    base.saturating_add(cursor_len)
}

fn insight_key(
    session: &FlowSessionKey,
    fact: &TrafficFact,
    meta: ContributionMeta,
) -> io::Result<InsightKey> {
    Ok(InsightKey {
        client_ip: session.client_ip,
        remote_ip: session.remote_ip,
        remote_port: session.remote_port,
        transport: meta.transport,
        device: fact.device_id,
        application: u32::try_from(fact.application_id.0).map_err(invalid)?,
        category: u32::try_from(fact.category_id.0).map_err(invalid)?,
        protocol: u32::try_from(fact.protocol_id.0).map_err(invalid)?,
        domain: u32::try_from(fact.domain_id.0).map_err(invalid)?,
        organization: u32::try_from(fact.organization_id.0).map_err(invalid)?,
        traffic_role: meta.traffic_role,
    })
}

fn id(ingest: &DurabilityPipeline, kind: DictionaryKind, value: &str) -> io::Result<u64> {
    ingest
        .dictionary_id(kind, value)
        .ok_or_else(|| invalid(format!("missing {kind:?} dictionary reference")))
}

fn parse_ip(bytes: &[u8]) -> io::Result<IpAddr> {
    if let Ok(octets) = <[u8; 4]>::try_from(bytes) {
        Ok(Ipv4Addr::from(octets).into())
    } else {
        let octets = <[u8; 16]>::try_from(bytes).map_err(invalid)?;
        Ok(Ipv6Addr::from(octets).into())
    }
}

fn device_value(gateway: &str, mac: &[u8]) -> Option<String> {
    (mac.len() == 6).then(|| format!("{gateway}:{mac:02x?}"))
}

fn nonzero_or(value: u64, fallback: u64) -> u64 {
    if value == 0 { fallback } else { value }
}

fn same_lifetime_tuple(a: &FlowSessionKey, b: &FlowSessionKey) -> bool {
    a.gateway_id == b.gateway_id
        && a.ip_version == b.ip_version
        && a.protocol == b.protocol
        && a.client_ip == b.client_ip
        && a.client_port == b.client_port
        && a.remote_ip == b.remote_ip
        && a.remote_port == b.remote_port
        && a.direction == b.direction
}

fn add_traffic(totals: &mut [u64; 3], counts: [u64; 3]) -> io::Result<()> {
    for (total, delta) in totals.iter_mut().zip(counts) {
        *total = total
            .checked_add(delta)
            .ok_or_else(|| invalid("session counter overflow"))?;
    }
    Ok(())
}

fn aggregate_error(error: AggregateError) -> io::Error {
    invalid(format!("hot aggregate: {error:?}"))
}

fn session_query_io_error(error: QueryError) -> io::Error {
    match error {
        QueryError::Io(error) => error,
        QueryError::TimedOut => io::Error::new(ErrorKind::TimedOut, error),
        error => io::Error::other(error),
    }
}

fn invalid(error: impl ToString) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, error.to_string())
}

pub(crate) use types::parse_session_id;

/// Read the serialized counter directly. Session recovery intentionally skips it.
#[derive(Deserialize)]
pub(crate) struct FrozenSession {
    pub fact: FlowSessionFact,
    contributions: HotContributionMap,
    pub dropped_contributions: u64,
}

impl FrozenSession {
    pub(crate) fn minutes(&self) -> impl Iterator<Item = TrafficFact> + '_ {
        self.contributions
            .0
            .iter()
            .map(|(key, value)| key.fact(value.total, Tier::Minute, key.minute_start_ms))
    }
}

pub(crate) fn frozen_minute(row: &ColdContribRow) -> io::Result<TrafficFact> {
    let (key, total, _) = cold_row_to_contribution(row)?;
    Ok(key.fact(total, Tier::Minute, key.minute_start_ms))
}

pub(crate) fn frozen_detail_loss(dir: &Path) -> SessionDetailLossView {
    read_session_detail_loss(dir).ok().flatten().map_or_else(
        SessionDetailLossView::default,
        |loss| SessionDetailLossView {
            known: loss.state == SessionDetailLossState::Clean,
            rows: loss.rows,
            bytes: loss.bytes,
            first_ms: loss.first_ms,
            last_ms: loss.last_ms,
            since_ms: Some(loss.since_ms),
        },
    )
}

pub(crate) fn verify_event(payload: &[u8], batch: &BatchIdentity) -> io::Result<()> {
    let matches = match serde_json::from_slice::<Event>(payload)? {
        Event::Batch { gateway, boot, .. } => {
            !gateway.is_empty()
                && !boot.is_empty()
                && gateway == batch.gateway_id
                && boot == batch.boot_id
        }
        Event::Evidence { .. } => {
            batch.gateway_id.is_empty() && batch.boot_id == "evidence" && !batch.one_based
        }
    };
    if !matches {
        return Err(invalid("journal event identity mismatch"));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
