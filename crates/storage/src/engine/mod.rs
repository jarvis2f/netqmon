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
use std::sync::atomic::{AtomicU64, Ordering};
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
use crate::cold::contrib::{CidxLookup, ColdContribRow, ContribArchive};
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

mod maintenance;
mod projection;
mod session;
mod session_query;
mod summaries;
mod types;

use projection::*;
use session::*;
use session_query::*;
use summaries::*;
use types::*;
pub use types::{
    AppClassificationSummary, DestinationMetadata, FlowGroupSessionStats, FlowSessionRecord,
    InsightRow, InsightWindow, MaintainRetentionError, OwnedSessionRecord, RecognitionSessionGroup,
    RecognitionSessionSummary, RetentionCommitStage, SessionCountsSummary, SessionDictMatch,
    SessionPageFilter, SessionPageFilteredStats, session_id_string,
};

const FIRST_SEQ: u64 = 0;
const PROJECTION_VERSION: u32 = 5;

/// Minimum interval between projection checkpoints. Zero keeps the historical
/// every-maintenance checkpoint. Long intervals reduce serialization churn;
/// the ingest journal still covers the uncheckpointed tail for recovery.
fn projection_checkpoint_interval_ms() -> u64 {
    std::env::var("NETQMON_PROJECTION_CHECKPOINT_INTERVAL_MS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(0)
}

const DEFAULT_CONTRIBUTION_LIMIT: usize = 4096;
const CONTRIBUTION_COOLING_WINDOW_MS: i64 = crate::aggregate::ATTRIBUTION_WINDOW_MS;

const DEFAULT_MAX_APP_ORG_ENTRIES: usize = 4_096;
const DEFAULT_MAX_DEST_META_ENTRIES: usize = 16_384;
const DEFAULT_MAX_GROUP_SESSION_ENTRIES: usize = 4_096;
const DEFAULT_MAX_SUMMARY_DEVICES_PER_KEY: usize = 4_096;
const DEFAULT_MAX_DEVICE_TRAFFIC_TIMESTAMPS: usize = 65_536;
const MAX_COLD_APP_CLIENT_LAST_SEEN: usize = 262_144;
#[allow(dead_code)] // Legacy checkpoint summary decoding only.
// A full day at 5.6 new flows/s is 483,840 sessions.
const MAX_COLD_RECOGNITION_SESSIONS: usize = 524_288;
const DEFAULT_MAX_TIMESTAMPS_PER_DEVICE: usize = 4_096;

// Admission limits are intentionally conservative and independently tunable.
// Hot entries are charged at 256 bytes each to include tree-node overhead.
const HOT_CONTRIB_BUDGET_ENV: &str = "NETQMON_HOT_CONTRIB_MAX_BYTES";
const COLD_CONTRIB_BUDGET_ENV: &str = "NETQMON_COLD_CONTRIB_MAX_BYTES";
const COLD_DISK_BUDGET_ENV: &str = "NETQMON_COLD_DISK_MAX_BYTES";
const CONTRIB_TEMP_BUDGET_ENV: &str = "NETQMON_CONTRIB_TEMP_MAX_BYTES";
const COMPACT_TEMP_BUDGET_ENV: &str = "NETQMON_COMPACT_TEMP_MAX_BYTES";
const DEFAULT_HOT_CONTRIB_BUDGET: u64 = 4 * 1024 * 1024;
const HOT_CONTRIB_BYTES_PER_ENTRY: u64 = 256;
const DEFAULT_COLD_CONTRIB_BUDGET: u64 = 4 * 1024 * 1024 * 1024;
const DEFAULT_CONTRIB_TEMP_BUDGET: u64 = 256 * 1024 * 1024;
const FILESYSTEM_HEADROOM_BYTES: u64 = 1024 * 1024;
// Fixed Parquet metadata and index overhead per output partition, plus
// row payload and dictionary/manifest entries accounted for separately.
const COLD_PART_OVERHEAD_BYTES: u64 = 16 * 1024;
const COLD_FIXED_ROW_BYTES: u64 = 512;

const HOT_SESSION_EVICT_ENV: &str = "NETQMON_HOT_SESSION_EVICT";
const HOT_SESSION_BUDGET_ENV: &str = "NETQMON_HOT_SESSION_MAX_BYTES";
const DEFAULT_HOT_SESSION_BUDGET: u64 = 4 * 1024 * 1024;
const HOT_SESSION_INDEX_BYTES_PER_ENTRY: u64 = 128;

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
/// Open sessions that go unseen for this long are considered stale and are
/// removed by maintenance. Thirty minutes is deliberately conservative: agents
/// emit lifecycle heartbeats far more often, while a shorter grace period could
/// drop genuinely idle long-lived flows.
const STALE_OPEN_GRACE_MS: u64 = 30 * 60 * 1_000;
/// Safety-valve upper bound on retained hot session rows when budget-driven
/// cold offloading cannot shrink the active window (for example burst un-ended flows).
const MAX_SESSIONS: usize = 32_768;
const CONTRIBUTION_LIMIT_FILE: &str = "session-contribution-limit.json";
const CONTRIBUTION_LIMIT_ENV: &str = "NETQMON_MAX_SESSION_CONTRIBUTIONS";

fn contribution_limit(
    dir: &Path,
    configured: Result<String, std::env::VarError>,
    archived: Option<NonZeroUsize>,
) -> io::Result<NonZeroUsize> {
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

    // An existing archive or limit file fixes the policy for this store.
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
    Ok(limit)
}

/// Bounded cold app-client cache derived from one session-archive generation.
/// `entries` holds at most `MAX_COLD_APP_CLIENT_LAST_SEEN` fixed-size
/// observations (~13 MiB), not a per-session heap index.
#[derive(Clone, Copy, Debug)]
struct CachedAppClient {
    observation: AppClientLastSeen,
    /// 64-bit hash of the session ID. Used only to shadow sessions that are
    /// currently hot; collisions are astronomically unlikely and cannot affect
    /// the observation fields.
    id_hash: u64,
}

struct AppClientColdCache {
    generation: u64,
    day_from: i64,
    retained_from: i64,
    entries: std::sync::Arc<Vec<CachedAppClient>>,
}

pub struct TrafficEngine {
    ingest: DurabilityPipeline,
    archive: Archive,
    contrib_archive: ContribArchive,
    session_archive: Option<SessionArchive>,
    // Reload from disk if archive publication failed at an uncertain point.
    sessions_retained_from_ms: Option<i64>,
    // A failed commit or projection requires reopening from the durable prefix.
    projection: Option<Projection>,
    pending_admission_checkpoint: Option<AdmissionCheckpoint>,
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

impl TrafficEngine {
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
        Self::open_with_contribution_limit(dir, std::env::var(CONTRIBUTION_LIMIT_ENV))
    }

    fn open_with_contribution_limit(
        dir: &Path,
        configured: Result<String, std::env::VarError>,
    ) -> io::Result<Self> {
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
            (Some(archive), manifest)
        };
        let sessions_retained_from_ms =
            session_manifest.map_or(0, |manifest| manifest.state.sessions_retained_from_ms);
        let checkpoint = snapshot.as_ref().and_then(Snapshot::checkpoint);
        let (mut contrib_archive, mut contrib_manifest) = ContribArchive::open(dir)?;
        if contrib_manifest
            .as_ref()
            .is_some_and(|manifest| manifest.state.checkpoint > checkpoint)
        {
            contrib_archive.rollback_uncommitted_checkpoints(checkpoint)?;
            let (reopened_contrib, reopened_manifest) = ContribArchive::open(dir)?;
            contrib_archive = reopened_contrib;
            contrib_manifest = reopened_manifest;
        }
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
        let mut projection = if let Some(generation) = checkpoint {
            if state.through < ingest.base_through() {
                return Err(invalid(
                    "projection checkpoint does not cover the journal base",
                ));
            }
            let mut projection = Projection::restore(&ingest, generation, state, limit)?;
            // Earlier cold-minute checkpoints also stored copies of sealed
            // minute buckets. Tail replay loads the authoritative archive rows.
            projection.traffic.unload_archive();
            let archive_read = ArchiveRead {
                archive: &archive,
                snapshot: OnceCell::new(),
            };
            let mut reader = ingest.committed_records()?;
            let mut tail_contrib = cold_contrib_enabled().then_some(&mut contrib_archive);
            let cold_sessions = SessionArchiveRead::new(session_archive.as_ref());
            let session_archive_through = cold_sessions
                .snapshot()?
                .and_then(|snapshot| snapshot.manifest.state.through);
            let mut no_cold_sessions = SessionBaselines::Prepared(HashMap::new());
            let mut cold_baselines = SessionBaselines::Archive(cold_sessions);
            while let Some(record) = reader.read_next()? {
                if Some(record.seq) > state.through {
                    // Session maintenance may have published rows from the
                    // tail before a traffic checkpoint failed. Never use
                    // those rows as a baseline for events they already cover.
                    // Maintenance checkpoints recalls before advancing the
                    // session archive, so replayed recalls follow its waterline.
                    projection.apply(
                        &ingest,
                        serde_json::from_slice(&record.payload)?,
                        record.ts_ms,
                        Some(&archive_read),
                        tail_contrib.as_mut().map(|archive| &mut **archive),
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
            let mut projection = Self::replay(&ingest, state.layout, state.through, limit)?;
            if !projection.traffic.dirty_archive.is_empty() {
                Self::publish_replay(&archive, &ingest, &mut projection)?;
            }
            projection.traffic.unload_archive();
            projection
        };
        // Prune legacy zero-traffic ghosts only after the whole journal tail has
        // been replayed, so Evidence events can still resolve their session.
        let pruned = projection.prune_zero_traffic_ghosts();
        if pruned > 0 {
            tracing::info!(pruned, "pruned zero-traffic ghost sessions");
        }
        projection.restore_cold_app_clients(&ingest, session_archive.as_ref())?;
        projection.refresh_app_classification(&ingest, session_archive.as_ref())?;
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
            // A crash can leave the checkpoint published before the segment seal.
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
                session_archive.as_ref(),
                &mut ingest,
                &projection,
            )?;
        }
        Self::reclaim(
            &archive,
            &contrib_archive,
            session_archive.as_ref(),
            &ingest,
        )?;
        Ok(Self {
            ingest,
            archive,
            contrib_archive,
            session_archive,
            sessions_retained_from_ms: Some(sessions_retained_from_ms),
            projection: Some(projection),
            pending_admission_checkpoint: None,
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
        })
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
        let mut policy_flows = HashSet::new();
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
            policy_flows.extend(refs.policy_flow_ids.iter().copied());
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
        crate::manifest::with_unpinned_generations(archive.directory(), |_| {
            contrib_archive.store().with_unpinned_generations(|_| {
                let mut rotate_referenced = || {
                    ingest.rotate(checkpoint_through, |kind, id| match kind {
                        PolicyFlow => policy_flows.contains(&id),
                        Domain => domains.contains(&id),
                        RemoteIp => remote_ips.contains(&id),
                        _ => true,
                    })?;
                    rotated = true;
                    Ok(())
                };
                if let Some(archive) = session_archive {
                    archive
                        .store()
                        .with_unpinned_generations(|_| rotate_referenced())
                } else {
                    rotate_referenced()
                }
            })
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
        archive.reclaim()?;
        let committed_checkpoint = archive
            .snapshot()?
            .and_then(|snapshot| snapshot.checkpoint());
        let committed_contrib =
            contrib_archive.latest_committed_generation(committed_checkpoint)?;
        let active_readers: Vec<u64> = committed_contrib.into_iter().collect();
        contrib_archive.store().reclaim(1, &active_readers)?;
        if let Some(archive) = session_archive {
            archive.store().reclaim(1, &[])?;
        }
        crate::manifest::with_unpinned_generations(archive.directory(), |manifest| {
            let generation = manifest.as_ref().and_then(|manifest| manifest.checkpoint);
            let through = manifest.and_then(|manifest| {
                manifest.checkpoint?;
                manifest.archive?.through
            });
            ingest.reclaim_segments(through)?;
            for entry in fs::read_dir(ingest.directory())? {
                let entry = entry?;
                let name = entry.file_name();
                let Some(name) = name
                    .to_str()
                    .and_then(|name| name.strip_prefix("projection-"))
                else {
                    continue;
                };
                let temporary = name.ends_with(".tmp");
                let name = name.strip_suffix(".tmp").unwrap_or(name);
                let candidate = name
                    .strip_suffix(".json.zst")
                    .or_else(|| name.strip_suffix(".json"))
                    .and_then(|name| name.parse::<u64>().ok());
                if candidate.is_some() && (temporary || candidate != generation) {
                    fs::remove_file(entry.path())?;
                }
            }
            File::open(ingest.directory())?.sync_all()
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
        let flow = Flow::new(flow, attribution)?;
        self.recover_admission_checkpoint()?;

        let projection = self.projection()?;
        let Some((key, recalled)) = projection.evidence_target(
            &self.ingest,
            &mut SessionBaselines::Archive(SessionArchiveRead::new(self.session_archive.as_ref())),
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
        if !merged.merge(attribution) {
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
        let session_window = Some((
            layout.day_from(),
            existing
                .fact
                .last_seen_at_ms
                .saturating_add(3_600_000)
                .cast_signed(),
        ));
        let batch_output = self.contrib_cow_output(
            std::iter::once(existing.session_id(&self.ingest)?),
            layout.day_from(),
            session_window,
        )?;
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
        if contrib_exceeded || session_exceeded {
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

            if contrib_exceeded && !has_coolable {
                return Err(capacity_exhausted("hot contribution"));
            }

            let checkpoint_output =
                self.checkpoint_disk_output(layout, has_coolable.then_some(cutoff))?;
            disk_reservation.reserve(checkpoint_output)?;
            let hot_evict_keys: HashSet<FlowSessionKey> = if session_exceeded && session_evict {
                let archived_candidates =
                    self.maintain_session_archive(observed_at_ms, cutoff, 0, disk_reservation)?;
                let projection = self.projection()?;
                archived_candidates
                    .into_iter()
                    .filter(|candidate| {
                        *candidate != key && projection.is_hot_evict_eligible(*candidate, cutoff)
                    })
                    .collect()
            } else {
                HashSet::new()
            };

            if has_coolable || !hot_evict_keys.is_empty() {
                self.pending_admission_checkpoint = Some(AdmissionCheckpoint {
                    previous: self
                        .archive
                        .snapshot()?
                        .and_then(|snapshot| snapshot.checkpoint()),
                    cutoff,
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
                    has_coolable.then_some(cutoff),
                    &hot_evict_keys,
                ) {
                    if let Err(recovery_error) = self.recover_admission_checkpoint() {
                        tracing::warn!(
                            %recovery_error,
                            "admission checkpoint recovery will be retried"
                        );
                    }
                    return Err(if error.kind() == ErrorKind::StorageFull {
                        capacity_exhausted("cold disk")
                    } else {
                        error
                    });
                }
                projection.traffic.unload_archive();
                for evict_key in &hot_evict_keys {
                    projection.evict_hot_session_to_cold(*evict_key);
                }
                self.pending_admission_checkpoint = None;
            }

            let projection = self.projection()?;
            if contrib_exceeded
                && projection.projected_hot_contribution_bytes(&self.ingest, &HashSet::new())
                    > hot_limit
            {
                return Err(capacity_exhausted("hot contribution"));
            }
            if session_exceeded && projected_session_bytes(projection) > hot_session_limit {
                return Err(capacity_exhausted("hot session"));
            }
        }

        let identity = BatchIdentity {
            // External batches cannot use this namespace.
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

    // The immutable backend borrow spans both planning and execution. A writer
    // cannot publish or project a newer sequence during this read.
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

    fn projection(&self) -> io::Result<&Projection> {
        self.projection
            .as_ref()
            .ok_or_else(|| io::Error::other("traffic engine requires reopening"))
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
        let archive = SessionArchiveRead::new(self.session_archive.as_ref());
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
                    possible_corrections.push(session.session_id(&self.ingest)?);
                }
            } else if !delta_has_traffic {
                // Legacy lifecycle matching can select a different lifetime key.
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
                    for candidate in candidates {
                        possible_corrections
                            .push(projection.sessions[&candidate].session_id(&self.ingest)?);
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

        let contrib_exceeded =
            projection.projected_hot_contribution_bytes(&self.ingest, &batch_entries) > hot_limit;
        let session_exceeded = session_budget_active
            && projection.projected_hot_session_bytes(
                &self.ingest,
                gateway_id,
                flows,
                sent_at_ms,
                received_at_ms,
                &recalled_sessions,
            )? > hot_session_limit;
        if !contrib_exceeded && !session_exceeded {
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
        if contrib_exceeded && !has_coolable {
            return Err(capacity_exhausted("hot contribution"));
        }

        let checkpoint_output =
            self.checkpoint_disk_output(layout, has_coolable.then_some(cutoff))?;
        disk_reservation.reserve(checkpoint_output)?;
        let hot_evict_keys: HashSet<FlowSessionKey> = if session_exceeded && session_evict {
            let archived_candidates =
                self.maintain_session_archive(received_at_ms, cutoff, 0, disk_reservation)?;
            let projection = self.projection()?;
            archived_candidates
                .into_iter()
                .filter(|key| {
                    !totals.contains_key(key) && projection.is_hot_evict_eligible(*key, cutoff)
                })
                .collect()
        } else {
            HashSet::new()
        };

        if !contrib_exceeded && hot_evict_keys.is_empty() && !has_coolable {
            return Err(capacity_exhausted("hot session"));
        }

        self.pending_admission_checkpoint = Some(AdmissionCheckpoint {
            previous: self
                .archive
                .snapshot()?
                .and_then(|snapshot| snapshot.checkpoint()),
            cutoff,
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
            has_coolable.then_some(cutoff),
            &hot_evict_keys,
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
        for key in &hot_evict_keys {
            projection.evict_hot_session_to_cold(*key);
        }
        self.pending_admission_checkpoint = None;
        let projection = self.projection()?;
        if contrib_exceeded
            && projection.projected_hot_contribution_bytes(&self.ingest, &batch_entries) > hot_limit
        {
            return Err(capacity_exhausted("hot contribution"));
        }
        if session_exceeded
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
        Ok(recalled_sessions)
    }

    fn recover_admission_checkpoint(&mut self) -> io::Result<()> {
        if self.pending_retention_manifest_sync {
            File::open(self.archive.directory())?.sync_all()?;
            self.pending_retention_manifest_sync = false;
        }
        if self.pending_retention_session_recovery {
            let (archive, manifest) = SessionArchive::open(self.ingest.directory())?;
            self.sessions_retained_from_ms =
                Some(manifest.map_or(0, |manifest| manifest.state.sessions_retained_from_ms));
            self.session_archive = Some(archive);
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
            // The contribution manifest can be ahead of the traffic checkpoint.
            // Roll it back and discard unpublished parts before accepting more writes.
            self.contrib_archive
                .rollback_uncommitted_checkpoints(current)?;
            (self.contrib_archive, _) = ContribArchive::open(self.ingest.directory())?;
        } else {
            // The final manifest rename succeeded before its directory sync failed.
            File::open(self.archive.directory())?.sync_all()?;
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
        if let Some(archive) = &mut self.session_archive {
            archive.set_cow_threshold(threshold);
        }
    }

    #[cfg(test)]
    fn hot_sessions_bytes(&self) -> io::Result<u64> {
        Ok(self.projection()?.hot_sessions_bytes())
    }

    fn total_cold_and_temp_disk_usage(&self) -> io::Result<(u64, u64)> {
        let mut cold_bytes = 0u64;
        let mut temp_bytes = 0u64;
        let dirs = [
            Some(self.contrib_archive.directory()),
            self.session_archive.as_ref().map(SessionArchive::directory),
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
        let (cold, temp) = self.total_cold_and_temp_disk_usage()?;
        let available = [
            self.ingest.directory(),
            self.archive.directory(),
            self.contrib_archive.directory(),
            self.session_archive
                .as_ref()
                .map_or(self.ingest.directory(), SessionArchive::directory),
        ]
        .into_iter()
        .map(fs2::available_space)
        .try_fold(u64::MAX, |available, free| {
            Ok::<_, io::Error>(available.min(free?))
        })?;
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
        let mut candidates = BTreeMap::new();
        for id in std::iter::once(first_id).chain(session_ids) {
            let (writes, _, _, _) = candidates
                .entry(xxh3_64(id.as_bytes()))
                .or_insert_with(|| (0u64, 0u64, 0u64, BTreeSet::new()));
            // The apply path publishes COW per correction. Repeated hashes
            // share the index lookup, while each possible write is reserved.
            *writes = writes.saturating_add(1);
        }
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
                .range_mut(min_session_hash..=max_session_hash)
                .peekable();
            if matches.peek().is_none() {
                continue;
            }
            let store = self.contrib_archive.store();
            store.verify_entry_cached(entry)?;
            let path = store.directory().join(&entry.index_filename);
            let mut index = CidxLookup::open(&path)?;
            for (&hash, (_, rows, previous_bytes, partitions)) in matches {
                if index.contains(hash)? {
                    *rows = rows.saturating_add(entry.row_count);
                    *previous_bytes = previous_bytes
                        .saturating_add(entry.size_bytes)
                        .saturating_add(entry.index_size_bytes);
                    partitions.insert((entry.gateway_id, entry.hour_bucket_ms));
                }
            }
        }
        Ok(candidates.into_values().fold(
            0u64,
            |output, (writes, rows, previous_bytes, partitions)| {
                if partitions.is_empty() {
                    return output;
                }
                let bytes = snapshot
                    .manifest_bytes
                    .saturating_add(cold_output_estimate(rows, partitions.len()))
                    .saturating_add(previous_bytes.saturating_mul(2));
                output.saturating_add(writes.saturating_mul(bytes))
            },
        ))
    }

    fn checkpoint_disk_output(
        &self,
        layout: TierLayout,
        cool_before: Option<i64>,
    ) -> io::Result<u64> {
        let projection = self.projection()?;
        let mut output = 1024u64; // Traffic manifest envelope.
        let mut target_parts = BTreeSet::new();
        let mut traffic_rows = 0u64;
        for fact in projection.traffic.aggregate.facts(layout.archived()) {
            let fact = fact.map_err(aggregate_error)?;
            if let Some((tier, start)) = layout.bucket(fact.bucket_start_ms)? {
                target_parts.insert((start, tier));
                traffic_rows = traffic_rows.saturating_add(1);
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
                    output = output.saturating_add(serialized_size(part)?);
                } else {
                    let mut time = part.min_bucket_ms.max(layout.day_from());
                    let end = part
                        .max_bucket_ms
                        .min(layout.hot_minute_from().saturating_sub(1));
                    if time <= end {
                        traffic_rows = traffic_rows.saturating_add(part.row_count);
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
        output = output.saturating_add(cold_output_estimate(traffic_rows, target_parts.len()));

        let existing_contrib = self.contrib_archive.pin_for_query()?;
        let contrib_rows = cool_before.filter(|_| cold_contrib_enabled()).map_or_else(
            || Ok(Vec::new()),
            |cutoff| {
                projection.collect_coolable_contributions(&self.ingest, layout.day_from(), cutoff)
            },
        )?;
        if !contrib_rows.is_empty()
            || existing_contrib.as_ref().is_some_and(|snapshot| {
                snapshot.manifest.state.retained_from_ms < layout.day_from()
            })
        {
            let manifest_bytes = existing_contrib
                .as_ref()
                .map_or(1024, |snapshot| snapshot.manifest_bytes);
            let partitions: BTreeSet<_> = contrib_rows
                .iter()
                .map(|row| (row.gateway_id, row.hour_bucket_ms()))
                .collect();
            let strings = contrib_rows
                .iter()
                .map(|row| row.session_id.len() as u64)
                .fold(0, u64::saturating_add);
            output = output
                .saturating_add(manifest_bytes)
                .saturating_add(cold_output_estimate(
                    contrib_rows.len() as u64,
                    partitions.len(),
                ))
                .saturating_add(strings.saturating_mul(4));
        }
        if output > 268_435_456 {
            tracing::warn!(
                output,
                traffic_rows,
                target_parts = target_parts.len(),
                contrib_rows = contrib_rows.len(),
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
            configured_budget(HOT_CONTRIB_BUDGET_ENV, DEFAULT_HOT_CONTRIB_BUDGET)?,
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
        self.session_archive.as_ref().map(SessionArchive::directory)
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
        // The event supplies the source of truth. IDs are staged here and
        // published by ingest only after the journal and batch metadata sync.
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
        let mut projection = self
            .projection
            .take()
            .ok_or_else(|| io::Error::other("traffic engine requires reopening"))?;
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
        let mut commit_contrib = cold_contrib_enabled().then_some(&mut self.contrib_archive);
        projection.apply(
            &self.ingest,
            event,
            ts_ms,
            Some(&archive_read),
            commit_contrib.as_mut().map(|archive| &mut **archive),
            &mut SessionBaselines::Prepared(recalled),
        )?;
        projection.refresh_app_classification(&self.ingest, self.session_archive.as_ref())?;
        drop(archive_read);
        self.projection = Some(projection);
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
                self.session_archive.as_ref(),
                &mut self.ingest,
                &projection,
            )?;
        }
        self.projection = Some(projection);
        if rotate {
            Self::reclaim(
                &self.archive,
                &self.contrib_archive,
                self.session_archive.as_ref(),
                &self.ingest,
            )?;
        }
        Ok(())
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
    // The payload and newly interned dictionary values may both be persisted.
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

fn contribution_disk_usage(path: &Path) -> io::Result<(u64, u64)> {
    let (mut cold_bytes, mut temp_bytes) = (0u64, 0u64);
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let len = entry.metadata()?.len();
        if entry.path().extension().is_some_and(|ext| ext == "tmp") {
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

/// Compare every flow-key field except the lifetime start, which is exactly
/// what is untrustworthy for legacy zero-traffic lifecycle events.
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

#[cfg(test)]
mod tests;
