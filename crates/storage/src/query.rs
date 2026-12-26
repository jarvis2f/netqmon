//! Bounded traffic queries over the backend's hot projection and pinned Parquet archive.

use std::cell::Cell;
use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File};
use std::io;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::thread;
use std::time::{Duration, Instant};

use hashlink::LinkedHashMap;
use netqmon_protocol::v1::{Direction, FlowScope};
use parquet::file::{
    reader::{FileReader, SerializedFileReader},
    statistics::Statistics,
};

use crate::archive::{ArchiveState, TierLayout};
use crate::engine::{FlowSessionRecord, TrafficEngine};
use crate::fact::{
    ApplicationId, CategoryId, DeviceId, DomainId, GatewayId, IpVersion, OrganizationId,
    ProtocolId, RemoteIpId,
};
use crate::manifest::{self, PartEntry, QuerySnapshot};

mod rust_exec;
use rust_exec::{RustQueryInput, VerifiedPartTarget};

pub use crate::archive::Tier;
pub use crate::store::{FactDimension as Dimension, FactKey, FactRow, TimeWindow};

const MIB: u64 = 1024 * 1024;
const PART_CACHE_CAPACITY: usize = 4096;
const PART_SUMMARY_CACHE_CAPACITY: usize = 2048;
const MAX_PART_SUMMARY_GROUPS: usize = 4096;
pub const DEFAULT_MEMORY_LIMIT_BYTES: u64 = 128 * MIB;
pub const DEFAULT_QUERY_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_SCAN_BYTES: u64 = 1024 * MIB;
pub const DEFAULT_SCAN_ROWS: u64 = 20_000_000;
pub const DEFAULT_SCAN_PARTS: usize = 1024;
pub const DEFAULT_HOT_SCAN_ROWS: usize = 2_000_000;
pub const MAX_PAGE_ROWS: u32 = 1000;
pub const MAX_PAGE_END: u32 = 10_000;
/// How long a query waits for the shared engine lock before reporting `Busy`.
pub const QUERY_LOCK_WAIT: Duration = Duration::from_secs(30);

/// Complete grouping budget used by the non-paged rollup executor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct GroupBudget(usize);

impl GroupBudget {
    pub(crate) const COMPLETE_ROLLUP: Self = Self(262_144);

    #[cfg(test)]
    pub(crate) const fn new(max_groups: usize) -> Self {
        Self(max_groups)
    }

    pub(crate) const fn max_groups(self) -> usize {
        self.0
    }
}

#[derive(Clone, Copy, Debug)]
pub struct QueryLimits {
    /// Query aggregation memory budget, in bytes.
    pub memory_limit_bytes: u64,
    pub timeout: Duration,
    pub scan_bytes: u64,
    pub scan_rows: u64,
    pub scan_parts: usize,
    pub hot_scan_rows: usize,
}

impl Default for QueryLimits {
    /// Defaults for interactive queries.
    ///
    /// Session pages share their row, byte, and time allowances across hot
    /// records and cold Parquet reads, including prefetched batches.
    fn default() -> Self {
        Self {
            memory_limit_bytes: DEFAULT_MEMORY_LIMIT_BYTES,
            timeout: DEFAULT_QUERY_TIMEOUT,
            scan_bytes: DEFAULT_SCAN_BYTES,
            scan_rows: DEFAULT_SCAN_ROWS,
            scan_parts: DEFAULT_SCAN_PARTS,
            hot_scan_rows: DEFAULT_HOT_SCAN_ROWS,
        }
    }
}

impl QueryLimits {
    /// Reads operator overrides from the environment, keeping the compiled defaults
    /// for anything unset or unparsable.
    ///
    /// Supported variables: `NETQMON_QUERY_TIMEOUT_MS`, `NETQMON_QUERY_SCAN_ROWS`,
    /// `NETQMON_QUERY_HOT_SCAN_ROWS`, `NETQMON_QUERY_SCAN_BYTES`,
    /// `NETQMON_QUERY_SCAN_PARTS`.
    pub fn from_env() -> Self {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Self {
        let mut limits = Self::default();
        if let Some(parsed) = parse_env(&lookup, "NETQMON_QUERY_TIMEOUT_MS", |value| {
            u64::try_from(value)
                .ok()
                .filter(|ms| *ms > 0)
                .map(Duration::from_millis)
        }) {
            limits.timeout = parsed;
        }
        if let Some(parsed) = parse_env(&lookup, "NETQMON_QUERY_SCAN_ROWS", |value| {
            u64::try_from(value).ok().filter(|rows| *rows > 0)
        }) {
            limits.scan_rows = parsed;
        }
        if let Some(parsed) = parse_env(&lookup, "NETQMON_QUERY_HOT_SCAN_ROWS", |value| {
            usize::try_from(value).ok().filter(|rows| *rows > 0)
        }) {
            limits.hot_scan_rows = parsed;
        }
        if let Some(parsed) = parse_env(&lookup, "NETQMON_QUERY_SCAN_BYTES", |value| {
            u64::try_from(value).ok().filter(|bytes| *bytes > 0)
        }) {
            limits.scan_bytes = parsed;
        }
        if let Some(parsed) = parse_env(&lookup, "NETQMON_QUERY_SCAN_PARTS", |value| {
            usize::try_from(value).ok().filter(|parts| *parts > 0)
        }) {
            limits.scan_parts = parsed;
        }
        limits
    }
}

fn parse_env<T>(
    lookup: &impl Fn(&str) -> Option<String>,
    key: &str,
    parse: impl FnOnce(i64) -> Option<T>,
) -> Option<T> {
    let raw = lookup(key)?;
    let trimmed = raw.trim();
    let value: i64 = trimmed.parse().ok()?;
    let parsed = parse(value);
    if parsed.is_none() {
        tracing::warn!(
            key,
            value = trimmed,
            "ignoring invalid query limit override"
        );
    }
    parsed
}

/// Limits a session query and the work derived from it.
pub struct SessionScanBudget {
    deadline: Instant,
    limits: QueryLimits,
    rows_examined: Cell<usize>,
    bytes: Cell<u64>,
}

impl SessionScanBudget {
    /// Return an error once the scan's deadline is reached.
    pub fn check_deadline(&self) -> Result<(), QueryError> {
        check_deadline(self.deadline)
    }

    /// Number of examined rows charged by merged session pages in this request.
    #[must_use]
    pub fn rows_examined(&self) -> usize {
        self.rows_examined.get()
    }

    /// Remaining row allowance for merged session pages.
    #[must_use]
    pub fn remaining_rows(&self) -> usize {
        self.limits
            .hot_scan_rows
            .min(usize::try_from(self.limits.scan_rows).unwrap_or(usize::MAX))
            .saturating_sub(self.rows_examined())
    }

    pub(crate) fn charge_page_row(&self, record: FlowSessionRecord<'_>) -> Result<(), QueryError> {
        self.charge(record)?;
        self.charge_rows(1)
    }

    pub(crate) fn charge_rows(&self, count: usize) -> Result<(), QueryError> {
        let rows = self.rows_examined().saturating_add(count);
        self.check_rows(rows)?;
        self.rows_examined.set(rows);
        Ok(())
    }

    pub(crate) fn check_rows(&self, rows: usize) -> Result<(), QueryError> {
        self.check_deadline()?;
        if rows > self.limits.hot_scan_rows || rows as u64 > self.limits.scan_rows {
            return Err(QueryError::ScanBudget("session rows"));
        }
        Ok(())
    }

    pub(crate) fn charge(&self, record: FlowSessionRecord<'_>) -> Result<(), QueryError> {
        let attr = record.attribution;
        let bytes = [
            size_of_val(record.fact),
            size_of_val(attr),
            attr.domain.as_deref().unwrap_or_default().len(),
            attr.organization_id.len(),
            attr.application_id.len(),
            attr.category_id.len(),
            attr.traffic_role.len(),
            attr.protocol_id.len(),
            attr.reason.len(),
            attr.evidence_json.len(),
            record.source_segment.len(),
            record.destination_segment.len(),
        ]
        .into_iter()
        .map(|len| len as u64)
        .fold(0, u64::saturating_add);
        self.charge_bytes(bytes)
    }

    pub(crate) fn charge_bytes(&self, bytes: u64) -> Result<(), QueryError> {
        self.check_deadline()?;
        self.bytes.set(add_budget(
            self.bytes.get(),
            bytes,
            self.limits.scan_bytes,
            "session bytes",
        )?);
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
pub struct QueryPlan {
    pub window: TimeWindow,
    /// Coarsest acceptable tier. With no override, use the owning tier for each slice.
    pub tier: Option<Tier>,
    pub dimension: Dimension,
    pub limit: u32,
    pub offset: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TierSlice {
    pub tier: Tier,
    pub window: TimeWindow,
}

#[derive(Debug)]
pub struct QueryPruning {
    pub generation: Option<u64>,
    pub sealed_through: Option<u64>,
    pub hot_through: Option<u64>,
    pub tiers: Vec<TierSlice>,
    pub selected_parts: usize,
    pub pruned_parts: usize,
    /// Row groups in the selected parts whose time statistics exclude a match.
    pub pruned_row_groups: usize,
}

#[derive(Debug)]
pub struct QueryResult {
    /// One row per key, ordered by descending total bytes, then ascending key.
    pub rows: Vec<FactRow>,
    /// Compressed size of the selected parts charged to the scan budget.
    /// Actual I/O depends on validation cache hits and Parquet column reads.
    pub scanned_bytes: u64,
    pub elapsed: Duration,
    pub pruning: QueryPruning,
}

/// Additional grouping and predicates for API rollups. Compare and group
/// dictionary references before resolving them to their business identifiers.
#[derive(Clone, Copy, Debug, Default)]
pub struct RollupProjection {
    pub scope: Option<FlowScope>,
    pub direction: Option<Direction>,
    pub gateway_id: Option<GatewayId>,
    pub device_id: Option<DeviceId>,
    pub application_id: Option<ApplicationId>,
    pub protocol_id: Option<ProtocolId>,
    pub category_id: Option<CategoryId>,
    pub application_category: bool,
    pub chart_bucket_ms: Option<i64>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct RollupRow {
    pub traffic: FactRow,
    pub category: Option<CategoryId>,
    pub last_bucket_ms: i64,
    pub chart_start_ms: i64,
}

#[derive(Debug)]
pub struct RollupResult {
    pub rows: Vec<RollupRow>,
    pub pruning: QueryPruning,
}

#[derive(Debug)]
pub struct RollupPage {
    pub rows: Vec<RollupRow>,
    pub total: u64,
    pub pruning: QueryPruning,
}

#[derive(Debug)]
pub enum QueryError {
    InvalidPlan(String),
    ScanBudget(&'static str),
    Busy,
    TimedOut,
    ResourceLimit(String),
    Io(io::Error),
}

impl fmt::Display for QueryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPlan(reason) => write!(f, "invalid query plan: {reason}"),
            Self::ScanBudget(resource) => write!(f, "query exceeds {resource} scan budget"),
            Self::Busy => f.write_str("query executor is busy"),
            Self::TimedOut => f.write_str("query timed out"),
            Self::ResourceLimit(reason) => write!(f, "query resource limit: {reason}"),
            Self::Io(error) => write!(f, "query storage error: {error}"),
        }
    }
}

impl std::error::Error for QueryError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for QueryError {
    fn from(error: io::Error) -> Self {
        if error.kind() == io::ErrorKind::TimedOut {
            Self::TimedOut
        } else {
            Self::Io(error)
        }
    }
}

/// Acquire a shared query resource within the contention budget.
///
/// # Errors
/// Returns `Busy` on contention timeout or a storage error on poisoning.
pub fn lock_for_query<T>(lock: &Mutex<T>) -> Result<MutexGuard<'_, T>, QueryError> {
    let deadline = Instant::now() + QUERY_LOCK_WAIT;
    loop {
        match lock.try_lock() {
            Ok(guard) => return Ok(guard),
            Err(TryLockError::Poisoned(_)) => {
                return Err(io::Error::other("traffic query mutex poisoned").into());
            }
            Err(TryLockError::WouldBlock) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(QueryError::Busy);
                }
                thread::sleep(remaining.min(Duration::from_millis(5)));
            }
        }
    }
}

/// Executes one query at a time with bounded waiting for the shared part cache.
pub struct QueryEngine {
    limits: QueryLimits,
    parts: Mutex<PartCache>,
}

impl QueryEngine {
    /// Start a bounded session query with the engine's limits.
    #[must_use]
    pub fn session_scan_budget(&self) -> SessionScanBudget {
        SessionScanBudget {
            deadline: Instant::now() + self.limits.timeout,
            limits: self.limits,
            rows_examined: Cell::new(0),
            bytes: Cell::new(0),
        }
    }

    /// Create an executor with the given query limits.
    ///
    /// # Errors
    /// Returns an error if the limits are invalid.
    pub fn new(limits: QueryLimits) -> Result<Self, QueryError> {
        if limits.memory_limit_bytes == 0 || limits.timeout.is_zero() {
            return Err(QueryError::InvalidPlan(
                "memory and timeout must be positive".into(),
            ));
        }
        Ok(Self {
            limits,
            parts: Mutex::new(PartCache::default()),
        })
    }

    /// Query one consistent view of the durable journal prefix.
    ///
    /// # Errors
    /// Returns an error on invalid tier or page bounds, unavailable resources,
    /// timeout, invalid archive data, or query execution failure.
    pub fn execute(
        &self,
        backend: &TrafficEngine,
        plan: QueryPlan,
    ) -> Result<QueryResult, QueryError> {
        if plan.limit > MAX_PAGE_ROWS || plan.offset.saturating_add(plan.limit) > MAX_PAGE_END {
            return Err(QueryError::InvalidPlan("page exceeds query bounds".into()));
        }
        let (rows, scanned_bytes, elapsed, pruning) =
            self.prepare_and_run(backend, plan, false, |parts, _, input, deadline| {
                rust_exec::execute_query(parts, plan, input, deadline)
            })?;
        Ok(QueryResult {
            rows,
            scanned_bytes,
            elapsed,
            pruning,
        })
    }

    /// Run a bounded rollup before API-level business identifier mapping and pagination.
    /// Here the plan's limit is a complete group budget (up to MAX_PAGE_END)
    /// and offset must be zero. Read one extra group to detect overflow.
    /// Each tier includes whole buckets that overlap the requested half-open
    /// window. The actual coverage is returned in `pruning.tiers`.
    ///
    /// # Errors
    /// Returns an error if the plan fails or its complete group set exceeds the budget.
    pub fn execute_rollup(
        &self,
        backend: &TrafficEngine,
        plan: QueryPlan,
        projection: RollupProjection,
    ) -> Result<RollupResult, QueryError> {
        if !(1..=MAX_PAGE_END).contains(&plan.limit)
            || plan.offset != 0
            || projection.chart_bucket_ms.is_some_and(|width| width <= 0)
        {
            return Err(QueryError::InvalidPlan("invalid rollup plan".into()));
        }
        let (rows, _, _, pruning) =
            self.prepare_and_run(backend, plan, true, |parts, sources, input, deadline| {
                rust_exec::execute_rollup(
                    parts,
                    plan,
                    GroupBudget::COMPLETE_ROLLUP,
                    projection,
                    &sources.pruning.tiers,
                    input,
                    deadline,
                )
            })?;
        Ok(RollupResult { rows, pruning })
    }

    /// Page destinations or domains in traffic order, breaking ties by the
    /// API identifier and counting all groups in the same snapshot.
    ///
    /// # Errors
    /// Returns an error if the plan exceeds page or scan bounds or execution fails.
    pub fn execute_rollup_page(
        &self,
        backend: &TrafficEngine,
        plan: QueryPlan,
        projection: RollupProjection,
    ) -> Result<RollupPage, QueryError> {
        if !(1..=MAX_PAGE_ROWS).contains(&plan.limit)
            || !matches!(plan.dimension, Dimension::Domain | Dimension::Destination)
            || projection.chart_bucket_ms.is_some()
            || projection.application_category
        {
            return Err(QueryError::InvalidPlan("invalid paged rollup plan".into()));
        }
        let ((rows, total), _, _, pruning) =
            self.prepare_and_run(backend, plan, true, |parts, sources, input, deadline| {
                rust_exec::execute_rollup_page(
                    parts,
                    backend,
                    plan,
                    projection,
                    &sources.pruning.tiers,
                    input,
                    deadline,
                )
            })?;
        Ok(RollupPage {
            rows,
            total,
            pruning,
        })
    }

    /// Return distinct `(ApplicationId, ProtocolId, DeviceId)` triples observed in
    /// the overlapping tier buckets for `window`, excluding `DeviceId::UNIDENTIFIED`.
    ///
    /// # Errors
    /// Returns an error if the scan budget, timeout, or storage read fails.
    pub fn execute_distinct_application_clients(
        &self,
        backend: &TrafficEngine,
        window: TimeWindow,
    ) -> Result<Vec<(ApplicationId, ProtocolId, DeviceId)>, QueryError> {
        let plan = QueryPlan {
            window,
            tier: None,
            dimension: Dimension::ApplicationProtocol,
            limit: MAX_PAGE_END,
            offset: 0,
        };
        let (rows, _, _, _) =
            self.prepare_and_run(backend, plan, true, |parts, _, input, deadline| {
                rust_exec::execute_distinct_application_clients(parts, input, deadline)
            })?;
        Ok(rows)
    }

    fn prepare_and_run<R: Default>(
        &self,
        backend: &TrafficEngine,
        plan: QueryPlan,
        include_overlapping_buckets: bool,
        run: impl FnOnce(
            &Mutex<PartCache>,
            &Sources<'_>,
            RustQueryInput<'_>,
            Instant,
        ) -> Result<R, QueryError>,
    ) -> Result<(R, u64, Duration, QueryPruning), QueryError> {
        let start = Instant::now();
        let deadline = start.checked_add(self.limits.timeout).ok_or_else(|| {
            QueryError::InvalidPlan("query timeout exceeds monotonic clock range".into())
        })?;
        let (dir, state, hot) = backend.query_state()?;
        let snapshot = pin_query_snapshot(dir, deadline)?;
        let mut sources = Sources::plan(
            plan,
            state,
            snapshot.as_ref(),
            self.limits,
            include_overlapping_buckets,
        )?;
        sources.include_dirty_buckets(backend.dirty_archive()?);
        if sources.hot.is_some() && hot.fact_count() > self.limits.hot_scan_rows {
            return Err(QueryError::ScanBudget("hot projection rows"));
        }
        let targets = {
            let mut parts = lock_for_query(&self.parts)?;
            sources.verify(dir, &mut parts, deadline)?
        };
        check_deadline(deadline)?;

        let result = if plan.limit == 0 || (targets.is_empty() && sources.hot.is_none()) {
            R::default()
        } else {
            let input = RustQueryInput {
                dir,
                limits: self.limits,
                hot: sources.hot,
                hot_aggregator: hot,
                archive_window: sources.archive_window,
                dirty_buckets: &sources.dirty_buckets,
                parts: &targets,
            };
            run(&self.parts, &sources, input, deadline)?
        };
        Ok((
            result,
            sources.scanned_bytes,
            start.elapsed(),
            sources.pruning,
        ))
    }
}

struct Sources<'a> {
    pruning: QueryPruning,
    hot: Option<TimeWindow>,
    parts: &'a [PartEntry],
    archive_window: TimeWindow,
    dirty_buckets: BTreeSet<i64>,
    scanned_bytes: u64,
}

impl<'a> Sources<'a> {
    fn plan(
        plan: QueryPlan,
        hot_state: ArchiveState,
        snapshot: Option<&'a QuerySnapshot>,
        limits: QueryLimits,
        include_overlapping_buckets: bool,
    ) -> Result<Self, QueryError> {
        let (sealed, entries) = match snapshot {
            Some(snapshot) => (
                snapshot
                    .manifest
                    .archive
                    .ok_or_else(|| io::Error::other("archive state is missing"))?,
                snapshot.manifest.entries.as_slice(),
            ),
            None => (
                ArchiveState {
                    layout: TierLayout::default(),
                    through: None,
                    contribution_limit: None,
                },
                &[][..],
            ),
        };
        if sealed.layout != hot_state.layout || sealed.through > hot_state.through {
            return Err(io::Error::other(
                "archive and hot projection have inconsistent checkpoints",
            )
            .into());
        }

        let mut tiers = Vec::new();
        if plan.limit > 0 {
            for tier in [Tier::Day, Tier::Hour, Tier::Minute] {
                let Some(mut window) = sealed.layout.clip(tier, plan.window) else {
                    continue;
                };
                if plan.tier.is_some_and(|max| tier > max) {
                    return Err(QueryError::InvalidPlan(format!(
                        "window {window:?} requires {tier:?} data"
                    )));
                }
                let width = i64::from(tier.bucket_ms());
                if include_overlapping_buckets {
                    window.from_ms = tier.floor(window.from_ms);
                    window.to_ms = window
                        .to_ms
                        .saturating_add((-window.to_ms.rem_euclid(width)).rem_euclid(width));
                } else if tier != Tier::Minute
                    && (window.from_ms % width != 0 || window.to_ms % width != 0)
                {
                    return Err(QueryError::InvalidPlan(format!(
                        "window {window:?} must align to whole {tier:?} buckets"
                    )));
                }
                tiers.push(TierSlice { tier, window });
            }
        }

        let mut archive_slices = tiers.iter().filter(|slice| slice.tier != Tier::Minute);
        let cold_minute = tiers
            .iter()
            .find(|slice| slice.tier == Tier::Minute)
            .and_then(|slice| {
                let from_ms = slice.window.from_ms;
                let to_ms = slice.window.to_ms.min(sealed.layout.hot_minute_from());
                (from_ms < to_ms).then_some(TimeWindow { from_ms, to_ms })
            });
        let archive_window = TimeWindow {
            from_ms: archive_slices
                .clone()
                .next()
                .map(|slice| slice.window.from_ms)
                .into_iter()
                .chain(cold_minute.map(|window| window.from_ms))
                .min()
                .unwrap_or(0),
            to_ms: archive_slices
                .next_back()
                .map(|slice| slice.window.to_ms)
                .into_iter()
                .chain(cold_minute.map(|window| window.to_ms))
                .max()
                .unwrap_or(0),
        };
        let parts = if plan.limit == 0 || archive_window.from_ms >= archive_window.to_ms {
            &[][..]
        } else {
            let first = entries.partition_point(|part| part.max_bucket_ms < archive_window.from_ms);
            let end = entries.partition_point(|part| part.min_bucket_ms < archive_window.to_ms);
            &entries[first..end]
        };
        if parts.len() > limits.scan_parts {
            return Err(QueryError::ScanBudget("Parquet parts"));
        }
        let mut scanned_bytes = 0;
        let mut rows = 0;
        for part in parts {
            scanned_bytes = add_budget(
                scanned_bytes,
                part.size_bytes,
                limits.scan_bytes,
                "Parquet bytes",
            )?;
            rows = add_budget(rows, part.row_count, limits.scan_rows, "Parquet rows")?;
        }
        let hot = tiers
            .last()
            .filter(|slice| slice.tier == Tier::Minute)
            .and_then(|slice| {
                let from_ms = slice.window.from_ms.max(sealed.layout.hot_minute_from());
                (from_ms < slice.window.to_ms).then_some(TimeWindow {
                    from_ms,
                    to_ms: slice.window.to_ms,
                })
            });
        Ok(Self {
            pruning: QueryPruning {
                generation: snapshot.map(|snapshot| snapshot.manifest.generation),
                sealed_through: sealed.through,
                hot_through: hot_state.through,
                tiers,
                selected_parts: parts.len(),
                pruned_parts: entries.len() - parts.len(),
                pruned_row_groups: 0,
            },
            hot,
            parts,
            archive_window,
            dirty_buckets: BTreeSet::new(),
            scanned_bytes,
        })
    }

    fn include_dirty_buckets(&mut self, dirty: &std::collections::BTreeSet<i64>) {
        let window = self.archive_window;
        if window.from_ms >= window.to_ms {
            return;
        }
        let mut starts = dirty.range(window.from_ms..window.to_ms).copied();
        let Some(first) = starts.next() else {
            return;
        };
        self.hot = Some(TimeWindow {
            from_ms: first,
            to_ms: self.hot.map_or(window.to_ms, |hot| hot.to_ms),
        });
        self.dirty_buckets = std::iter::once(first).chain(starts).collect();
    }

    fn verify(
        &mut self,
        dir: &Path,
        cache: &mut PartCache,
        deadline: Instant,
    ) -> Result<Vec<VerifiedPartTarget>, QueryError> {
        if self.parts.is_empty() {
            return Ok(Vec::new());
        }
        let dir = fs::canonicalize(dir)?;
        self.parts
            .iter()
            .map(|part| {
                let path = dir.join(&part.filename);
                let pruned =
                    cache.verify_and_prune(&dir, part, &path, self.archive_window, deadline)?;
                self.pruning.pruned_row_groups += pruned.pruned_row_groups;
                Ok(VerifiedPartTarget {
                    part: part.clone(),
                    path,
                    selected_row_groups: pruned.selected_row_groups,
                    verified_key: pruned.verified_key,
                })
            })
            .collect()
    }
}

#[derive(Clone, Eq, Hash, PartialEq)]
struct PartIdentity {
    size: u64,
    modified: (i64, i64),
    changed: (i64, i64),
    inode: u64,
    device: u64,
}

impl PartIdentity {
    #[cfg(unix)]
    fn read(path: &Path) -> io::Result<Option<Self>> {
        let metadata = path.metadata()?;
        Ok(Some(Self {
            size: metadata.len(),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
            inode: metadata.ino(),
            device: metadata.dev(),
        }))
    }

    #[cfg(not(unix))]
    fn read(_: &Path) -> io::Result<Option<Self>> {
        Ok(None)
    }
}

#[derive(Clone, Eq, Hash, PartialEq)]
pub(super) struct VerifiedPart {
    path: PathBuf,
    identity: PartIdentity,
    expected_sha256: String,
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub(super) enum PartSummaryKind {
    Total,
    ApplicationProtocol,
}

#[derive(Clone, Copy)]
pub(super) struct PartRollupSummaryRow {
    pub key_id: u64,
    pub sub_id: u64,
    pub last_bucket_ms: i64,
    pub totals: [u128; 4],
}

#[derive(Clone)]
struct PrunedPart {
    pruned_row_groups: usize,
    selected_row_groups: Arc<[usize]>,
    verified_key: Option<VerifiedPart>,
}

#[derive(Clone, Copy)]
struct RowGroupBucketBounds {
    min_bucket_ms: Option<i64>,
    max_bucket_ms: Option<i64>,
}

#[derive(Default)]
struct PartCache {
    verified: LinkedHashMap<VerifiedPart, ()>,
    row_group_bounds: LinkedHashMap<VerifiedPart, Arc<[RowGroupBucketBounds]>>,
    rollup_summaries: LinkedHashMap<(VerifiedPart, PartSummaryKind), Arc<[PartRollupSummaryRow]>>,
}

impl PartCache {
    fn invalidate(&mut self, path: &Path) {
        self.verified.retain(|key, _| key.path != path);
        self.row_group_bounds.retain(|key, _| key.path != path);
        self.rollup_summaries.retain(|(key, _), _| key.path != path);
    }

    pub(super) fn get_rollup_summary(
        &mut self,
        key: &VerifiedPart,
        kind: PartSummaryKind,
    ) -> Option<Arc<[PartRollupSummaryRow]>> {
        self.rollup_summaries.to_back(&(key.clone(), kind)).cloned()
    }

    pub(super) fn insert_rollup_summary(
        &mut self,
        key: VerifiedPart,
        kind: PartSummaryKind,
        rows: Arc<[PartRollupSummaryRow]>,
    ) {
        if rows.len() > MAX_PART_SUMMARY_GROUPS {
            return;
        }
        self.rollup_summaries.insert((key, kind), rows);
        if self.rollup_summaries.len() > PART_SUMMARY_CACHE_CAPACITY {
            self.rollup_summaries.pop_front();
        }
    }

    fn verify_and_prune(
        &mut self,
        dir: &Path,
        part: &PartEntry,
        path: &Path,
        window: TimeWindow,
        deadline: Instant,
    ) -> Result<PrunedPart, QueryError> {
        check_deadline(deadline)?;
        let Some(identity) = PartIdentity::read(path)? else {
            part.verify_for_query(dir, || check_deadline_io(deadline))?;
            let bounds = read_row_group_bounds(path)?;
            return Ok(prune_bounds(&bounds, window, None));
        };
        if identity.size != part.size_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("size mismatch for {}", part.filename),
            )
            .into());
        }

        let key = VerifiedPart {
            path: path.to_path_buf(),
            identity,
            expected_sha256: part.sha256.clone(),
        };
        let verified = self.verified.to_back(&key).is_some();
        if !verified {
            part.verify_for_query(dir, || check_deadline_io(deadline))?;
        }

        let cached_bounds = self.row_group_bounds.to_back(&key).cloned();
        let bounds = match cached_bounds {
            Some(ref bounds) => Arc::clone(bounds),
            None => read_row_group_bounds(path)?,
        };
        if !verified || cached_bounds.is_none() {
            if PartIdentity::read(path)?.as_ref() != Some(&key.identity) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("part identity changed while reading {}", part.filename),
                )
                .into());
            }
            check_deadline(deadline)?;
        }
        if !verified {
            self.verified.insert(key.clone(), ());
            if self.verified.len() > PART_CACHE_CAPACITY {
                self.verified.pop_front();
            }
        }
        if cached_bounds.is_none() {
            self.row_group_bounds
                .insert(key.clone(), Arc::clone(&bounds));
            if self.row_group_bounds.len() > PART_CACHE_CAPACITY {
                self.row_group_bounds.pop_front();
            }
        }
        Ok(prune_bounds(&bounds, window, Some(key)))
    }
}

#[cfg(test)]
thread_local! {
    static PRUNING_READS: Cell<usize> = const { Cell::new(0) };
}

fn read_row_group_bounds(path: &Path) -> Result<Arc<[RowGroupBucketBounds]>, QueryError> {
    #[cfg(test)]
    PRUNING_READS.with(|reads| reads.set(reads.get() + 1));
    let reader = SerializedFileReader::new(File::open(path)?).map_err(io::Error::other)?;
    let row_groups = reader.metadata().row_groups();
    let mut bounds = Vec::with_capacity(row_groups.len());
    for group in row_groups {
        let mut min_bucket_ms = None;
        let mut max_bucket_ms = None;
        for column in group.columns() {
            if column.column_path().string() == "bucket_start_ms"
                && let Some(Statistics::Int64(stats)) = column.statistics()
            {
                min_bucket_ms = stats.min_opt().copied();
                max_bucket_ms = stats.max_opt().copied();
                break;
            }
        }
        bounds.push(RowGroupBucketBounds {
            min_bucket_ms,
            max_bucket_ms,
        });
    }
    Ok(Arc::from(bounds))
}

fn prune_bounds(
    bounds: &[RowGroupBucketBounds],
    window: TimeWindow,
    verified_key: Option<VerifiedPart>,
) -> PrunedPart {
    let mut pruned_row_groups = 0;
    let mut selected_row_groups = Vec::with_capacity(bounds.len());
    for (index, group) in bounds.iter().enumerate() {
        let excluded = group.max_bucket_ms.is_some_and(|max| max < window.from_ms)
            || group.min_bucket_ms.is_some_and(|min| min >= window.to_ms);
        if excluded {
            pruned_row_groups += 1;
        } else {
            selected_row_groups.push(index);
        }
    }
    PrunedPart {
        pruned_row_groups,
        selected_row_groups: Arc::from(selected_row_groups),
        verified_key,
    }
}

fn add_budget(
    total: u64,
    value: u64,
    limit: u64,
    resource: &'static str,
) -> Result<u64, QueryError> {
    total
        .checked_add(value)
        .filter(|&sum| sum <= limit)
        .ok_or(QueryError::ScanBudget(resource))
}

fn pin_query_snapshot(dir: &Path, deadline: Instant) -> Result<Option<QuerySnapshot>, QueryError> {
    let contention_deadline = Instant::now() + Duration::from_millis(50);
    loop {
        check_deadline(deadline)?;
        match manifest::pin_for_query(dir) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                let remaining = contention_deadline
                    .min(deadline)
                    .saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    check_deadline(deadline)?;
                    return Err(QueryError::Busy);
                }
                thread::sleep(remaining.min(Duration::from_millis(1)));
            }
            result => return Ok(result?),
        }
    }
}

fn check_deadline_io(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(())
}

fn check_deadline(deadline: Instant) -> Result<(), QueryError> {
    Ok(check_deadline_io(deadline)?)
}

/// Round a requested chart width up to an integer multiple of the coarsest source bucket.
#[must_use]
pub fn chart_bucket_ms(requested: i64, tiers: &[TierSlice]) -> i64 {
    let unit = tiers
        .iter()
        .map(|slice| i64::from(slice.tier.bucket_ms()))
        .max()
        .unwrap_or(60_000);
    let width = i128::from(requested.max(unit));
    let unit = i128::from(unit);
    i64::try_from(((width + unit - 1) / unit) * unit)
        .unwrap_or_else(|_| (i64::MAX / unit as i64) * unit as i64)
}

fn decode_key(dimension: Dimension, id: u64, sub: u64) -> io::Result<FactKey> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid Parquet dimension key");
    Ok(match dimension {
        Dimension::Total => FactKey::Total,
        Dimension::Gateway => FactKey::Gateway(GatewayId(id)),
        Dimension::Scope => FactKey::Scope(
            i32::try_from(id)
                .ok()
                .and_then(|id| id.try_into().ok())
                .ok_or_else(invalid)?,
        ),
        Dimension::Direction => FactKey::Direction(
            i32::try_from(id)
                .ok()
                .and_then(|id| id.try_into().ok())
                .ok_or_else(invalid)?,
        ),
        Dimension::TransportProtocol => {
            FactKey::TransportProtocol(u8::try_from(id).map_err(|_| invalid())?)
        }
        Dimension::IpVersion => FactKey::IpVersion(match id {
            4 => IpVersion::V4,
            6 => IpVersion::V6,
            _ => return Err(invalid()),
        }),
        Dimension::Device => FactKey::Device(DeviceId(id)),
        Dimension::Application => FactKey::Application(ApplicationId(id)),
        Dimension::Category => FactKey::Category(CategoryId(id)),
        Dimension::Organization => FactKey::Organization(OrganizationId(id)),
        Dimension::Protocol => FactKey::Protocol(ProtocolId(id)),
        Dimension::ApplicationProtocol => {
            FactKey::ApplicationProtocol(ApplicationId(id), ProtocolId(sub))
        }
        Dimension::Domain => FactKey::Domain(DomainId(id)),
        Dimension::Destination => FactKey::Destination(RemoteIpId(id)),
    })
}

#[cfg(test)]
mod tests;
