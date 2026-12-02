//! Bounded traffic queries over the backend's hot projection and pinned Parquet archive.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File};
use std::io;
use std::net::IpAddr;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, TryLockError, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use arrow_array::{
    ArrayRef, RecordBatch,
    builder::{BinaryBuilder, UInt64Builder},
};
use std::sync::Arc;

use duckdb::{Config, Connection, ToSql, params, types::Value};
use hashlink::LinkedHashMap;
use netqmon_protocol::v1::{Direction, FlowScope};
use parquet::file::{
    reader::{FileReader, SerializedFileReader},
    statistics::Statistics,
};
use tempfile::TempDir;

use crate::aggregate::HotAggregator;
use crate::archive::{ArchiveState, TierLayout};
use crate::dictionary::DictionaryKind;
use crate::engine::{FlowSessionRecord, TrafficEngine};
use crate::fact::{
    ApplicationId, CategoryId, DeviceId, DomainId, GatewayId, IpVersion, OrganizationId,
    ProtocolId, RemoteIpId,
};
use crate::manifest::{self, PartEntry, QuerySnapshot};
use crate::seal::fact_batch;

pub use crate::archive::Tier;
pub use crate::store::{FactDimension as Dimension, FactKey, FactRow, TimeWindow};

const MIB: u64 = 1024 * 1024;
const PART_CACHE_CAPACITY: usize = 4096;
pub const DEFAULT_THREADS: u32 = 1;
pub const DEFAULT_MEMORY_LIMIT_BYTES: u64 = 128 * MIB;
pub const DEFAULT_TEMP_LIMIT_BYTES: u64 = 256 * MIB;
pub const DEFAULT_QUERY_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_SCAN_BYTES: u64 = 1024 * MIB;
pub const DEFAULT_SCAN_ROWS: u64 = 4_000_000;
pub const DEFAULT_SCAN_PARTS: usize = 1024;
pub const DEFAULT_HOT_SCAN_ROWS: usize = 2_000_000;
pub const MAX_PAGE_ROWS: u32 = 1000;
pub const MAX_PAGE_END: u32 = 10_000;
pub const QUERY_LOCK_WAIT: Duration = Duration::from_millis(200);

const CREATE_HOT_TABLE: &str = "CREATE TEMP TABLE hot_traffic (
    gateway_id UBIGINT, scope UTINYINT, direction UTINYINT, protocol UTINYINT,
    ip_version UTINYINT, device_id UBIGINT, application_id UBIGINT, category_id UBIGINT,
    organization_id UBIGINT, protocol_id UBIGINT, domain_id UBIGINT, remote_ip_id UBIGINT,
    upload_bytes UBIGINT, download_bytes UBIGINT, packets UBIGINT, flow_count UBIGINT,
    bucket_start_ms BIGINT, bucket_ms INTEGER
)";
const HOT_BATCH_ROWS: usize = 2048;

#[derive(Clone, Copy, Debug)]
pub struct QueryLimits {
    pub threads: u32,
    /// `DuckDB` buffer manager limit, in bytes.
    pub memory_limit_bytes: u64,
    pub temp_limit_bytes: u64,
    pub timeout: Duration,
    pub scan_bytes: u64,
    pub scan_rows: u64,
    pub scan_parts: usize,
    pub hot_scan_rows: usize,
}

impl Default for QueryLimits {
    /// Defaults for interactive queries.
    ///
    /// `hot_scan_rows` and `scan_bytes` bound how much of the in-memory session
    /// index a single request may walk. They were sized for 10^5 sessions, which
    /// a busy gateway (one session per connection) exceeds within hours, so a
    /// full-index scan used to fail fast with `query_budget_exceeded`. The walk is
    /// still bounded by `timeout`, which is the real guard against runaway work.
    fn default() -> Self {
        Self {
            threads: DEFAULT_THREADS,
            memory_limit_bytes: DEFAULT_MEMORY_LIMIT_BYTES,
            temp_limit_bytes: DEFAULT_TEMP_LIMIT_BYTES,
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
    /// `NETQMON_QUERY_HOT_SCAN_ROWS`, `NETQMON_QUERY_SCAN_BYTES`.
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

/// Limits a scan of the in-memory session index and the work derived from it.
pub struct SessionScanBudget {
    deadline: Instant,
    limits: QueryLimits,
    bytes: Cell<u64>,
}

impl SessionScanBudget {
    /// Return an error once the scan's deadline is reached.
    pub fn check_deadline(&self) -> Result<(), QueryError> {
        check_deadline(self.deadline)
    }

    pub(crate) fn check_rows(&self, rows: usize) -> Result<(), QueryError> {
        self.check_deadline()?;
        if rows > self.limits.hot_scan_rows || rows as u64 > self.limits.scan_rows {
            return Err(QueryError::ScanBudget("session rows"));
        }
        Ok(())
    }

    pub(crate) fn charge(&self, record: FlowSessionRecord<'_>) -> Result<(), QueryError> {
        self.check_deadline()?;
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
    /// Actual I/O depends on validation cache hits and `DuckDB` column reads.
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
    DuckDb(duckdb::Error),
}

impl fmt::Display for QueryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPlan(reason) => write!(f, "invalid query plan: {reason}"),
            Self::ScanBudget(resource) => write!(f, "query exceeds {resource} scan budget"),
            Self::Busy => f.write_str("query executor is busy"),
            Self::TimedOut => f.write_str("query timed out"),
            Self::ResourceLimit(reason) => write!(f, "DuckDB query resource limit: {reason}"),
            Self::Io(error) => write!(f, "query storage error: {error}"),
            Self::DuckDb(error) => write!(f, "DuckDB query failed: {error}"),
        }
    }
}

impl std::error::Error for QueryError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::DuckDb(error) => Some(error),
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

impl From<duckdb::Error> for QueryError {
    fn from(error: duckdb::Error) -> Self {
        // duckdb-rs reports the engine's category as a prefix in the error text.
        if let duckdb::Error::DuckDBFailure(_, Some(message)) = &error
            && message.starts_with("Out of Memory Error:")
        {
            return Self::ResourceLimit(message.clone());
        }
        Self::DuckDb(error)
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
                return Err(io::Error::other("V2 query mutex poisoned").into());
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

/// Reuse one connection and one private spill directory. A shared engine
/// executes one query at a time with bounded waiting on contention.
pub struct QueryEngine {
    limits: QueryLimits,
    // Drop the connection before removing its spill directory.
    state: Mutex<QueryEngineState>,
    temp: TempDir,
}

#[derive(Default)]
struct QueryEngineState {
    connection: Option<QueryConnection>,
    #[cfg(test)]
    hot_append_batches: usize,
    parts: PartCache,
}

struct QueryConnection {
    db: Connection,
    hot: HotTable,
}

#[derive(Default)]
struct HotTable {
    initialized: bool,
    revision: Option<(u64, u64)>,
    overflow_buckets: Vec<i64>,
}

impl HotTable {
    fn prepare(
        &mut self,
        db: &mut Connection,
        hot: &HotAggregator,
        window: Option<TimeWindow>,
        deadline: Instant,
    ) -> Result<usize, QueryError> {
        let mut appended = 0;
        if let Some(window) = window {
            if self.revision != Some(hot.revision()) {
                let coverage = TimeWindow {
                    from_ms: i64::MIN,
                    to_ms: i64::MAX,
                };
                let tx = db.transaction()?;
                tx.execute_batch("DROP TABLE IF EXISTS hot_traffic")?;
                tx.execute_batch(CREATE_HOT_TABLE)?;
                let mut overflow_buckets = Vec::new();
                {
                    let mut writer = tx.appender_to_db("hot_traffic", "main")?;
                    let mut batch = Vec::with_capacity(HOT_BATCH_ROWS);
                    for (bucket, fact) in hot.facts_by_bucket(coverage) {
                        check_deadline(deadline)?;
                        match fact {
                            Ok(fact) => batch.push(fact),
                            Err(_) => overflow_buckets.push(bucket),
                        }
                        if batch.len() == HOT_BATCH_ROWS {
                            writer.append_record_batch(fact_batch(&batch)?)?;
                            appended += 1;
                            batch.clear();
                        }
                    }
                    if !batch.is_empty() {
                        writer.append_record_batch(fact_batch(&batch)?)?;
                        appended += 1;
                    }
                    writer.flush()?;
                }
                tx.commit()?;
                overflow_buckets.sort_unstable();
                self.overflow_buckets = overflow_buckets;
                self.revision = Some(hot.revision());
                self.initialized = true;
            }
            // Preserve window-local errors for counters outside the u64 range.
            let start = self
                .overflow_buckets
                .partition_point(|bucket| *bucket < window.from_ms);
            if self
                .overflow_buckets
                .get(start)
                .is_some_and(|bucket| *bucket < window.to_ms)
            {
                return Err(io::Error::other("hot aggregate: CounterOverflow").into());
            }
        }
        if !self.initialized {
            db.execute_batch(CREATE_HOT_TABLE)?;
            self.initialized = true;
        }
        Ok(appended)
    }
}

fn hot_filter(window: Option<TimeWindow>) -> String {
    window.map_or_else(
        || "FALSE".to_owned(),
        |window| {
            format!(
                "bucket_start_ms >= {} AND bucket_start_ms < {}",
                window.from_ms, window.to_ms
            )
        },
    )
}

impl QueryEngine {
    /// Start a bounded in-memory session query with the engine's limits.
    #[must_use]
    pub fn session_scan_budget(&self) -> SessionScanBudget {
        SessionScanBudget {
            deadline: Instant::now() + self.limits.timeout,
            limits: self.limits,
            bytes: Cell::new(0),
        }
    }

    /// Create an executor with an isolated spill directory in the OS temp location.
    ///
    /// # Errors
    /// Returns an error if the limits are invalid or the directory cannot be created.
    pub fn new(limits: QueryLimits) -> Result<Self, QueryError> {
        if limits.threads == 0 || limits.memory_limit_bytes == 0 || limits.timeout.is_zero() {
            return Err(QueryError::InvalidPlan(
                "threads, memory and timeout must be positive".into(),
            ));
        }
        Ok(Self {
            limits,
            state: Mutex::new(QueryEngineState::default()),
            temp: tempfile::Builder::new()
                .prefix("netqmon-query-")
                .tempdir()?,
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
        let (rows, sources, elapsed) = self.execute_with(
            backend,
            plan,
            false,
            (plan.dimension == Dimension::Application).then(RollupProjection::default),
            |db, sources, paths, deadline, grouped| {
                if let Some(mut rows) = grouped {
                    rows.sort_unstable_by_key(|row| {
                        let fact = row.traffic;
                        (
                            std::cmp::Reverse(
                                u128::from(fact.upload_bytes) + u128::from(fact.download_bytes),
                            ),
                            fact.key,
                        )
                    });
                    return Ok(rows
                        .into_iter()
                        .skip(plan.offset as usize)
                        .take(plan.limit as usize)
                        .map(|row| row.traffic)
                        .collect());
                }
                run_query(db, plan, sources, paths, deadline)
            },
        )?;
        Ok(QueryResult {
            rows,
            scanned_bytes: sources.scanned_bytes,
            elapsed,
            pruning: sources.pruning,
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
        let ((rows, _), sources, _) = self.execute_with(
            backend,
            plan,
            true,
            Some(projection),
            |db, sources, paths, deadline, grouped| {
                if let Some(rows) = grouped {
                    if rows.len() > plan.limit as usize {
                        return Err(QueryError::ScanBudget("API rollup groups"));
                    }
                    let total = rows.len() as u64;
                    return Ok((rows, total));
                }
                let query = RollupQuery {
                    plan,
                    projection,
                    page_backend: None,
                };
                run_rollup(db, query, sources, paths, deadline, sources.hot)
            },
        )?;
        Ok(RollupResult {
            rows,
            pruning: sources.pruning,
        })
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
        let ((rows, total), sources, _) = self.execute_with(
            backend,
            plan,
            true,
            None,
            |db, sources, paths, deadline, _| {
                let query = RollupQuery {
                    plan,
                    projection,
                    page_backend: Some(backend),
                };
                run_rollup(db, query, sources, paths, deadline, sources.hot)
            },
        )?;
        Ok(RollupPage {
            rows,
            total,
            pruning: sources.pruning,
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
        let (rows, _, _) = self.execute_with(
            backend,
            plan,
            true,
            None,
            |db, sources, paths, deadline, _| {
                run_distinct_application_clients(db, sources, paths, deadline)
            },
        )?;
        Ok(rows)
    }

    fn execute_with<R: Default>(
        &self,
        backend: &TrafficEngine,
        plan: QueryPlan,
        include_overlapping_buckets: bool,
        projection: Option<RollupProjection>,
        execute: impl FnOnce(
            &mut Connection,
            &Sources<'_>,
            Vec<Value>,
            Instant,
            Option<Vec<RollupRow>>,
        ) -> Result<R, QueryError>,
    ) -> Result<(R, QueryStats, Duration), QueryError> {
        let start = Instant::now();
        let mut engine = lock_for_query(&self.state)?;
        let deadline = start.checked_add(self.limits.timeout).ok_or_else(|| {
            QueryError::InvalidPlan("query timeout exceeds monotonic clock range".into())
        })?;
        let (dir, state, hot) = backend.query_state()?;
        let snapshot = manifest::pin_for_query(dir)?;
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
        let paths = sources.verify(dir, &mut engine.parts, deadline)?;
        check_deadline(deadline)?;

        let rows = if plan.limit == 0 || (paths.is_empty() && sources.hot.is_none()) {
            R::default()
        } else {
            let QueryConnection {
                mut db,
                hot: mut table,
            } = match engine.connection.take() {
                Some(connection) => connection,
                None => QueryConnection {
                    db: self.connect()?,
                    hot: HotTable::default(),
                },
            };
            // Keep connection and cache metadata together. Discard both on error.
            let (rows, _appended) = with_timeout(&mut db, deadline, |db| {
                let grouped = match projection {
                    Some(projection) => {
                        prepare_grouped(db, hot, plan, projection, &sources, &paths, deadline)?
                    }
                    None => None,
                };
                let appended = if grouped.is_none() {
                    table.prepare(db, hot, sources.hot, deadline)?
                } else {
                    0
                };
                let rows = execute(db, &sources, paths, deadline, grouped)?;
                Ok((rows, appended))
            })?;
            #[cfg(test)]
            {
                engine.hot_append_batches += _appended;
            }
            engine
                .connection
                .replace(QueryConnection { db, hot: table });
            rows
        };
        let stats = QueryStats {
            scanned_bytes: sources.scanned_bytes,
            pruning: sources.pruning,
        };
        Ok((rows, stats, start.elapsed()))
    }

    fn connect(&self) -> Result<Connection, QueryError> {
        let temp = fs::canonicalize(self.temp.path())?;
        let config = Config::default()
            .threads(i64::from(self.limits.threads))?
            .max_memory(&format!("{} B", self.limits.memory_limit_bytes))?
            .with("temp_directory", path_string(&temp)?)?
            .with(
                "max_temp_directory_size",
                format!("{} B", self.limits.temp_limit_bytes),
            )?
            .with("preserve_insertion_order", "false")?
            .with("enable_external_file_cache", "false")?
            .with("autoinstall_known_extensions", "false")?
            .enable_autoload_extension(false)?;
        let db = Connection::open_in_memory_with_flags(config)?;
        db.execute_batch("LOAD parquet")?;
        Ok(db)
    }
}

struct QueryStats {
    scanned_bytes: u64,
    pruning: QueryPruning,
}

struct Sources<'a> {
    pruning: QueryPruning,
    hot: Option<TimeWindow>,
    parts: &'a [PartEntry],
    archive_window: TimeWindow,
    archive_exclusion: String,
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
                    // Retention boundaries are aligned to the bucket widths on
                    // both sides, so expanding within each tier cannot overlap
                    // a neighboring tier. MAX is the open-ended upper bound.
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

        // Manifest validation guarantees sorted, non-overlapping archived bucket ranges.
        // Hour and Day own adjacent time slices, so one predicate covers both.
        let mut archive_slices = tiers.iter().filter(|slice| slice.tier != Tier::Minute);
        let archive_window = TimeWindow {
            from_ms: archive_slices
                .clone()
                .next()
                .map_or(0, |slice| slice.window.from_ms),
            to_ms: archive_slices
                .next_back()
                .map_or(0, |slice| slice.window.to_ms),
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
            .map(|slice| slice.window);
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
            archive_exclusion: String::new(),
            scanned_bytes,
        })
    }

    fn include_dirty_buckets(&mut self, dirty: &std::collections::BTreeSet<i64>) {
        let window = self.archive_window;
        if window.from_ms >= window.to_ms {
            return;
        }
        let mut starts = dirty.range(window.from_ms..window.to_ms);
        let Some(first) = starts.next() else {
            return;
        };
        // The projection holds only replacement buckets below the minute tier.
        self.hot = Some(TimeWindow {
            from_ms: *first,
            to_ms: self.hot.map_or(window.to_ms, |hot| hot.to_ms),
        });
        let values = std::iter::once(first)
            .chain(starts)
            .map(i64::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        self.archive_exclusion = format!(" AND bucket_start_ms NOT IN ({values})");
    }

    fn verify(
        &mut self,
        dir: &Path,
        cache: &mut PartCache,
        deadline: Instant,
    ) -> Result<Vec<Value>, QueryError> {
        if self.parts.is_empty() {
            return Ok(Vec::new());
        }
        let dir = fs::canonicalize(dir)?;
        self.parts
            .iter()
            .map(|part| {
                let path = dir.join(&part.filename);
                self.pruning.pruned_row_groups +=
                    cache.verify_and_prune(&dir, part, &path, self.archive_window, deadline)?;
                parquet_file(&path)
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
struct VerifiedPart {
    path: PathBuf,
    identity: PartIdentity,
    expected_sha256: String,
}

#[derive(Default)]
struct PartCache {
    verified: LinkedHashMap<VerifiedPart, ()>,
    pruning: LinkedHashMap<(VerifiedPart, i64, i64), usize>,
}

impl PartCache {
    fn verify_and_prune(
        &mut self,
        dir: &Path,
        part: &PartEntry,
        path: &Path,
        window: TimeWindow,
        deadline: Instant,
    ) -> Result<usize, QueryError> {
        check_deadline(deadline)?;
        let Some(identity) = PartIdentity::read(path)? else {
            part.verify_for_query(dir, || check_deadline_io(deadline))?;
            return pruned_row_groups(path, window);
        };
        if identity.size != part.size_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("size mismatch for {}", part.filename),
            )
            .into());
        }

        // The archive directory is trusted operational input. Reuse successful
        // checks for immutable parts while filesystem identity is unchanged.
        // Compare against the pinned manifest's digest on every lookup so a
        // later generation can reuse only an identical content expectation.
        let key = VerifiedPart {
            path: path.to_path_buf(),
            identity,
            expected_sha256: part.sha256.clone(),
        };
        let verified = self.verified.to_back(&key).is_some();
        if !verified {
            part.verify_for_query(dir, || check_deadline_io(deadline))?;
        }

        let pruning_key = (key.clone(), window.from_ms, window.to_ms);
        let cached = self.pruning.to_back(&pruning_key).copied();
        let pruned = match cached {
            Some(pruned) => pruned,
            None => pruned_row_groups(path, window)?,
        };
        if !verified || cached.is_none() {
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
            self.verified.insert(key, ());
            if self.verified.len() > PART_CACHE_CAPACITY {
                self.verified.pop_front();
            }
        }
        if cached.is_none() {
            self.pruning.insert(pruning_key, pruned);
            if self.pruning.len() > PART_CACHE_CAPACITY {
                self.pruning.pop_front();
            }
        }
        Ok(pruned)
    }
}

#[cfg(test)]
thread_local! {
    static PRUNING_READS: Cell<usize> = const { Cell::new(0) };
}

fn pruned_row_groups(path: &Path, window: TimeWindow) -> Result<usize, QueryError> {
    #[cfg(test)]
    PRUNING_READS.with(|reads| reads.set(reads.get() + 1));
    let reader = SerializedFileReader::new(File::open(path)?).map_err(io::Error::other)?;
    Ok(reader
        .metadata()
        .row_groups()
        .iter()
        .filter(|group| {
            group.columns().iter().any(|column| {
                if column.column_path().string() == "bucket_start_ms"
                    && let Some(Statistics::Int64(stats)) = column.statistics()
                {
                    return stats.max_opt().is_some_and(|&max| max < window.from_ms)
                        || stats.min_opt().is_some_and(|&min| min >= window.to_ms);
                }
                false
            })
        })
        .count())
}

fn path_string(path: &Path) -> io::Result<&str> {
    path.to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "DuckDB requires UTF-8 paths"))
}

fn parquet_file(path: &Path) -> Result<Value, QueryError> {
    // DuckDB treats string paths as globs. Per-file structs open the literal
    // path even when a component contains glob characters.
    Ok(Value::Struct(
        vec![("filename".into(), Value::Text(path_string(path)?.into()))].into(),
    ))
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

fn check_deadline_io(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(())
}

fn check_deadline(deadline: Instant) -> Result<(), QueryError> {
    Ok(check_deadline_io(deadline)?)
}

fn with_timeout<T>(
    db: &mut Connection,
    deadline: Instant,
    execute: impl FnOnce(&mut Connection) -> Result<T, QueryError>,
) -> Result<T, QueryError> {
    check_deadline(deadline)?;
    let interrupt = db.interrupt_handle();
    std::thread::scope(|scope| {
        let (finish, stopped) = mpsc::channel::<()>();
        std::thread::Builder::new()
            .name("netqmon-query-deadline".into())
            .spawn_scoped(scope, move || {
                if stopped.recv_timeout(deadline.saturating_duration_since(Instant::now()))
                    == Err(mpsc::RecvTimeoutError::Timeout)
                {
                    loop {
                        interrupt.interrupt();
                        // Interrupts between DuckDB statements can be reset when the
                        // next statement starts. Keep cancelling until execution exits.
                        if stopped.recv_timeout(Duration::from_millis(1))
                            != Err(mpsc::RecvTimeoutError::Timeout)
                        {
                            break;
                        }
                    }
                }
            })?;
        let result = execute(db);
        drop(finish);
        check_deadline(deadline)?;
        result
    })
}

fn run_query(
    db: &mut Connection,
    plan: QueryPlan,
    sources: &Sources<'_>,
    paths: Vec<Value>,
    deadline: Instant,
) -> Result<Vec<FactRow>, QueryError> {
    let tx = db.transaction()?;
    check_deadline(deadline)?;
    let rows = {
        let mut stmt = tx.prepare(&query_sql(
            plan.dimension,
            !paths.is_empty(),
            sources.hot,
            &sources.archive_exclusion,
        ))?;
        let mut rows = if paths.is_empty() {
            stmt.query(params![plan.limit, plan.offset])?
        } else {
            stmt.query(params![
                plan.limit,
                plan.offset,
                Value::List(paths),
                sources.archive_window.from_ms,
                sources.archive_window.to_ms
            ])?
        };
        let mut result = Vec::new();
        while let Some(row) = rows.next()? {
            check_deadline(deadline)?;
            result.push(FactRow {
                key: decode_key(plan.dimension, row.get(0)?, row.get(1)?)?,
                upload_bytes: row.get(2)?,
                download_bytes: row.get(3)?,
                packets: row.get(4)?,
                flow_count: row.get(5)?,
            });
        }
        result
    };
    tx.rollback()?;
    Ok(rows)
}

fn key_columns(dimension: Dimension) -> (&'static str, &'static str) {
    match dimension {
        Dimension::Total => ("0", "0"),
        Dimension::Gateway => ("gateway_id", "0"),
        Dimension::Scope => ("scope", "0"),
        Dimension::Direction => ("direction", "0"),
        Dimension::TransportProtocol => ("protocol", "0"),
        Dimension::IpVersion => ("ip_version", "0"),
        Dimension::Device => ("device_id", "0"),
        Dimension::Application => ("application_id", "0"),
        Dimension::Category => ("category_id", "0"),
        Dimension::Organization => ("organization_id", "0"),
        Dimension::Protocol => ("protocol_id", "0"),
        Dimension::ApplicationProtocol => ("application_id", "protocol_id"),
        Dimension::Domain => ("domain_id", "0"),
        Dimension::Destination => ("remote_ip_id", "0"),
    }
}

struct RollupQuery<'a> {
    plan: QueryPlan,
    projection: RollupProjection,
    page_backend: Option<&'a TrafficEngine>,
}

// Cap both the hot map and the merged map. High-cardinality requests use
// the existing detail table and DuckDB's spill limits.
const MAX_PREAGG_GROUPS: usize = 4096;

type GroupKey = (FactKey, Option<CategoryId>, i64);
type GroupCounts = (i64, [u64; 4]);

fn accumulate_group(
    groups: &mut BTreeMap<GroupKey, GroupCounts>,
    key: GroupKey,
    last_bucket: i64,
    counts: [u64; 4],
) -> bool {
    if groups.len() == MAX_PREAGG_GROUPS && !groups.contains_key(&key) {
        return false;
    }
    let (last, totals) = groups.entry(key).or_insert((last_bucket, [0; 4]));
    *last = (*last).max(last_bucket);
    for (total, count) in totals.iter_mut().zip(counts) {
        let Some(sum) = total.checked_add(count) else {
            return false;
        };
        *total = sum;
    }
    true
}

fn group_hot(
    hot: &HotAggregator,
    window: TimeWindow,
    dimension: Dimension,
    projection: RollupProjection,
    tiers: &[TierSlice],
    deadline: Instant,
) -> Result<Option<(BTreeMap<GroupKey, GroupCounts>, usize)>, QueryError> {
    let width = projection
        .chart_bucket_ms
        .map(|width| chart_bucket_ms(width, tiers));
    let transition = tiers
        .iter()
        .skip(1)
        .find(|slice| slice.tier == Tier::Minute);
    let mut groups = BTreeMap::new();
    let mut scanned = 0;
    for fact in hot.facts(window) {
        check_deadline(deadline)?;
        scanned += 1;
        // The detail path checks individual fact overflow before applying predicates.
        let fact = fact.map_err(|_| io::Error::other("hot aggregate: CounterOverflow"))?;
        if projection.scope.is_some_and(|value| value != fact.scope)
            || projection
                .direction
                .is_some_and(|value| value != fact.direction)
            || projection
                .gateway_id
                .is_some_and(|value| value != fact.gateway_id)
            || projection
                .device_id
                .is_some_and(|value| value != fact.device_id)
            || projection
                .application_id
                .is_some_and(|value| value != fact.application_id)
            || projection
                .protocol_id
                .is_some_and(|value| value != fact.protocol_id)
            || projection
                .category_id
                .is_some_and(|value| value != fact.category_id)
        {
            continue;
        }
        let chart = width.map_or(0, |width| {
            let grid = (fact.bucket_start_ms / width) * width;
            if tiers.len() > 1 {
                grid.max(transition.map_or(0, |slice| slice.window.from_ms))
            } else {
                grid
            }
        });
        let key = (
            dimension.key(&fact),
            projection.application_category.then_some(fact.category_id),
            chart,
        );
        if !accumulate_group(
            &mut groups,
            key,
            fact.bucket_start_ms,
            [
                fact.upload_bytes,
                fact.download_bytes,
                fact.packets,
                fact.flow_count,
            ],
        ) {
            return Ok(None);
        }
    }
    Ok(Some((groups, scanned)))
}

fn group_ids(key: FactKey) -> (u64, u64) {
    let id = match key {
        FactKey::Total => 0,
        FactKey::Gateway(id) => id.0,
        FactKey::Scope(value) => value as u64,
        FactKey::Direction(value) => value as u64,
        FactKey::TransportProtocol(value) => u64::from(value),
        FactKey::IpVersion(value) => value as u64,
        FactKey::Device(id) => id.0,
        FactKey::Application(id) => id.0,
        FactKey::Category(id) => id.0,
        FactKey::Organization(id) => id.0,
        FactKey::Protocol(id) => id.0,
        FactKey::ApplicationProtocol(app, protocol) => return (app.0, protocol.0),
        FactKey::Domain(id) => id.0,
        FactKey::Destination(id) => id.0,
    };
    (id, 0)
}

fn prepare_grouped(
    db: &mut Connection,
    hot: &HotAggregator,
    plan: QueryPlan,
    projection: RollupProjection,
    sources: &Sources<'_>,
    paths: &[Value],
    deadline: Instant,
) -> Result<Option<Vec<RollupRow>>, QueryError> {
    if !sources.archive_exclusion.is_empty() {
        return Ok(None);
    }
    let Some(window) = sources.hot else {
        return Ok(None);
    };
    if projection.chart_bucket_ms.is_none()
        && !matches!(
            plan.dimension,
            Dimension::Application | Dimension::ApplicationProtocol
        )
    {
        return Ok(None);
    }
    let Some((groups, _scanned)) = group_hot(
        hot,
        window,
        plan.dimension,
        projection,
        &sources.pruning.tiers,
        deadline,
    )?
    else {
        return Ok(None);
    };
    let group_plan = QueryPlan {
        limit: MAX_PREAGG_GROUPS as u32,
        offset: 0,
        ..plan
    };
    let tx = db.transaction()?;
    tx.execute_batch(
        "CREATE TEMP TABLE grouped_hot (
            key_id UBIGINT, sub_id UBIGINT, category_id UBIGINT,
            chart_start BIGINT, last_bucket_ms BIGINT,
            upload_bytes UBIGINT, download_bytes UBIGINT, packets UBIGINT, flow_count UBIGINT
        )",
    )?;
    {
        let mut writer = tx.appender_to_db("grouped_hot", "main")?;
        for ((key, category, chart), (last, [up, down, packets, flows])) in groups {
            check_deadline(deadline)?;
            let (id, sub) = group_ids(key);
            writer.append_row(params![
                id,
                sub,
                category.map_or(0, |id| id.0),
                chart,
                last,
                up,
                down,
                packets,
                flows
            ])?;
        }
        writer.flush()?;
    }
    let hot_rows = read_rollup_rows(
        &tx,
        group_plan,
        projection,
        "SELECT * FROM grouped_hot",
        &[],
        deadline,
    )?;
    tx.rollback()?;
    if paths.is_empty() {
        return Ok(Some(hot_rows));
    }

    let query = RollupQuery {
        plan: group_plan,
        projection,
        page_backend: None,
    };
    let archived = match run_rollup(db, query, sources, paths.to_vec(), deadline, None) {
        Ok((rows, _)) => rows,
        // The original query handles oversized results and counter conversion
        // after applying its own pagination or group limit.
        Err(QueryError::ScanBudget("API rollup groups") | QueryError::DuckDb(_)) => {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let mut merged = BTreeMap::new();
    for row in hot_rows.into_iter().chain(archived) {
        check_deadline(deadline)?;
        let fact = row.traffic;
        if !accumulate_group(
            &mut merged,
            (fact.key, row.category, row.chart_start_ms),
            row.last_bucket_ms,
            [
                fact.upload_bytes,
                fact.download_bytes,
                fact.packets,
                fact.flow_count,
            ],
        ) {
            return Ok(None);
        }
    }
    Ok(Some(
        merged
            .into_iter()
            .map(
                |(
                    (key, category, chart_start_ms),
                    (last_bucket_ms, [upload_bytes, download_bytes, packets, flow_count]),
                )| RollupRow {
                    traffic: FactRow {
                        key,
                        upload_bytes,
                        download_bytes,
                        packets,
                        flow_count,
                    },
                    category,
                    chart_start_ms,
                    last_bucket_ms,
                },
            )
            .collect(),
    ))
}

fn run_rollup(
    db: &mut Connection,
    query: RollupQuery<'_>,
    sources: &Sources<'_>,
    paths: Vec<Value>,
    deadline: Instant,
    hot_window: Option<TimeWindow>,
) -> Result<(Vec<RollupRow>, u64), QueryError> {
    let RollupQuery {
        plan,
        projection,
        page_backend,
    } = query;
    let dimension = plan.dimension;
    let tx = db.transaction()?;
    let (key_column, sub_column) = key_columns(dimension);
    let category = if projection.application_category {
        "category_id"
    } else {
        "0"
    };
    let columns = format!(
        "{key_column}::UBIGINT AS key_id, {sub_column}::UBIGINT AS sub_id,
         {category}::UBIGINT AS category_id, bucket_start_ms, bucket_ms,
         upload_bytes, download_bytes, packets, flow_count"
    );
    let filters = "AND ($1 IS NULL OR scope = $1) AND ($2 IS NULL OR direction = $2)
                   AND ($3 IS NULL OR gateway_id = $3) AND ($4 IS NULL OR device_id = $4)
                   AND ($5 IS NULL OR application_id = $5) AND ($6 IS NULL OR protocol_id = $6)
                   AND ($7 IS NULL OR category_id = $7)";
    let hot_filter = hot_filter(hot_window);
    let exclusion = &sources.archive_exclusion;
    let archive = if paths.is_empty() {
        String::new()
    } else {
        format!(
            " UNION ALL SELECT {columns} FROM read_parquet($8, hive_partitioning = false)
              WHERE bucket_start_ms >= $9 AND bucket_start_ms < $10 {exclusion} {filters}"
        )
    };
    let chart = projection.chart_bucket_ms.map_or_else(
        || "0::BIGINT".to_owned(),
        |width| {
            let width = chart_bucket_ms(width, &sources.pruning.tiers);
            let boundary =
                sources
                    .pruning
                    .tiers
                    .iter()
                    .skip(1)
                    .fold(String::new(), |sql, slice| {
                        format!(
                            "{sql} WHEN {} THEN {}",
                            slice.tier.bucket_ms(),
                            slice.window.from_ms
                        )
                    });
            // Clip at each exclusive tier transition so a chart point cannot
            // represent data from both sides of that transition.
            let grid = format!("(bucket_start_ms // {width}) * {width}");
            if boundary.is_empty() {
                grid
            } else {
                format!("GREATEST({grid}, CASE bucket_ms {boundary} ELSE 0 END)")
            }
        },
    );
    // Absent domains and an explicit "unknown" share the same API identifier.
    let key = if dimension == Dimension::Domain
        && let Some(unknown_id) = page_backend
            .and_then(|backend| backend.dictionary_id(DictionaryKind::Domain, "unknown"))
    {
        format!("CASE WHEN key_id = {unknown_id} THEN 0::UBIGINT ELSE key_id END")
    } else {
        "key_id".to_owned()
    };
    let input = if hot_window.is_none() && !paths.is_empty() {
        archive.trim_start_matches(" UNION ALL ").to_owned()
    } else {
        format!("SELECT {columns} FROM hot_traffic WHERE {hot_filter} {filters}{archive}")
    };
    let sql = format!(
        "SELECT {key} AS key_id, sub_id, category_id, {chart} AS chart_start,
                 MAX(bucket_start_ms) AS last_bucket_ms, SUM(upload_bytes) AS upload_bytes,
                 SUM(download_bytes) AS download_bytes, SUM(packets) AS packets,
                 SUM(flow_count) AS flow_count
         FROM ({input}) traffic
         GROUP BY 1, 2, 3, 4"
    );
    let read = |args: &[&dyn ToSql]| {
        if let Some(backend) = page_backend {
            return read_rollup_page(&tx, backend, plan, &sql, args, deadline);
        }
        let sql = format!("{sql} LIMIT {}", plan.limit + 1);
        let rows = read_rollup_rows(&tx, plan, projection, &sql, args, deadline)?;
        let total = rows.len() as u64;
        Ok((rows, total))
    };
    let scope = projection.scope.map(|value| value as i32);
    let direction = projection.direction.map(|value| value as i32);
    let gateway = projection.gateway_id.map(|id| id.0);
    let device = projection.device_id.map(|id| id.0);
    let application = projection.application_id.map(|id| id.0);
    let protocol = projection.protocol_id.map(|id| id.0);
    let category = projection.category_id.map(|id| id.0);
    let filters = params![
        scope,
        direction,
        gateway,
        device,
        application,
        protocol,
        category
    ];
    let result = if paths.is_empty() {
        read(filters)?
    } else {
        let paths = Value::List(paths);
        let mut args = filters.to_vec();
        args.extend(params![
            paths,
            sources.archive_window.from_ms,
            sources.archive_window.to_ms
        ]);
        read(&args)?
    };
    tx.rollback()?;
    Ok(result)
}

fn read_rollup_rows(
    db: &Connection,
    plan: QueryPlan,
    projection: RollupProjection,
    sql: &str,
    args: &[&dyn ToSql],
    deadline: Instant,
) -> Result<Vec<RollupRow>, QueryError> {
    let mut stmt = db.prepare(sql)?;
    let mut rows = stmt.query(args)?;
    let mut result = Vec::new();
    while let Some(row) = rows.next()? {
        check_deadline(deadline)?;
        if result.len() == plan.limit as usize {
            return Err(QueryError::ScanBudget("API rollup groups"));
        }
        result.push(RollupRow {
            traffic: FactRow {
                key: decode_key(plan.dimension, row.get(0)?, row.get(1)?)?,
                upload_bytes: row.get(5)?,
                download_bytes: row.get(6)?,
                packets: row.get(7)?,
                flow_count: row.get(8)?,
            },
            category: projection
                .application_category
                .then(|| row.get(2).map(CategoryId))
                .transpose()?,
            chart_start_ms: row.get(3)?,
            last_bucket_ms: row.get(4)?,
        });
    }
    Ok(result)
}

fn read_rollup_page(
    db: &Connection,
    backend: &TrafficEngine,
    plan: QueryPlan,
    sql: &str,
    args: &[&dyn ToSql],
    deadline: Instant,
) -> Result<(Vec<RollupRow>, u64), QueryError> {
    db.execute(&format!("CREATE TEMP TABLE api_groups AS {sql}"), args)?;
    let total: u64 = db.query_row("SELECT COUNT(*) FROM api_groups", [], |row| row.get(0))?;
    if u64::from(plan.offset) >= total {
        return Ok((Vec::new(), total));
    }

    // Only resolve IDs present in this snapshot. Keep the metrics and Top-N
    // operation in DuckDB, using binary keys for the existing API tie-break.
    db.execute_batch("CREATE TEMP TABLE api_sort_keys (key_id UBIGINT, sort_key BLOB)")?;
    {
        let kind = match plan.dimension {
            Dimension::Domain => DictionaryKind::Domain,
            Dimension::Destination => DictionaryKind::RemoteIp,
            _ => unreachable!("paged rollup dimension"),
        };
        let mut stmt = db.prepare("SELECT key_id FROM api_groups")?;
        let mut keys = stmt.query([])?;
        let mut writer = db.appender_to_db("api_sort_keys", "main")?;
        let mut ids = UInt64Builder::with_capacity(HOT_BATCH_ROWS);
        let mut sort_keys = BinaryBuilder::with_capacity(HOT_BATCH_ROWS, HOT_BATCH_ROWS * 16);
        let mut flush_batch =
            |ids: &mut UInt64Builder, sort_keys: &mut BinaryBuilder| -> Result<(), QueryError> {
                let batch = RecordBatch::try_from_iter([
                    ("key_id", Arc::new(ids.finish()) as ArrayRef),
                    ("sort_key", Arc::new(sort_keys.finish()) as ArrayRef),
                ])
                .map_err(io::Error::other)?;
                writer.append_record_batch(batch)?;
                Ok(())
            };
        let mut pending = 0;
        while let Some(row) = keys.next()? {
            check_deadline(deadline)?;
            let id: u64 = row.get(0)?;
            let value = if kind == DictionaryKind::Domain && id == 0 {
                "unknown"
            } else {
                backend.resolve(kind, id).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "missing V2 query dictionary reference",
                    )
                })?
            };
            ids.append_value(id);
            match kind {
                DictionaryKind::Domain => sort_keys.append_value(value.as_bytes()),
                DictionaryKind::RemoteIp => match value
                    .parse::<IpAddr>()
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?
                {
                    IpAddr::V4(ip) => sort_keys.append_value(ip.octets()),
                    IpAddr::V6(ip) => sort_keys.append_value(ip.octets()),
                },
                _ => unreachable!("paged rollup dictionary"),
            }
            pending += 1;
            if pending == HOT_BATCH_ROWS {
                flush_batch(&mut ids, &mut sort_keys)?;
                pending = 0;
            }
        }
        if pending != 0 {
            flush_batch(&mut ids, &mut sort_keys)?;
        }
        writer.flush()?;
    }
    let sql = format!(
        "SELECT g.* FROM api_groups g JOIN api_sort_keys k USING (key_id)
         ORDER BY g.upload_bytes + g.download_bytes DESC, k.sort_key
         LIMIT {} OFFSET {}",
        plan.limit, plan.offset
    );
    let rows = read_rollup_rows(db, plan, RollupProjection::default(), &sql, &[], deadline)?;
    Ok((rows, total))
}

fn run_distinct_application_clients(
    db: &mut Connection,
    sources: &Sources<'_>,
    paths: Vec<Value>,
    deadline: Instant,
) -> Result<Vec<(ApplicationId, ProtocolId, DeviceId)>, QueryError> {
    let tx = db.transaction()?;
    let filter = hot_filter(sources.hot);
    let sql = format!(
        "SELECT DISTINCT application_id::UBIGINT, protocol_id::UBIGINT, device_id::UBIGINT
         FROM (
             SELECT application_id, protocol_id, device_id FROM hot_traffic
             WHERE {filter} AND device_id != 0
             {}
         )",
        if paths.is_empty() {
            String::new()
        } else {
            format!(
                "UNION ALL SELECT application_id, protocol_id, device_id
             FROM read_parquet($1, hive_partitioning = false)
             WHERE bucket_start_ms >= $2 AND bucket_start_ms < $3 AND device_id != 0{}",
                sources.archive_exclusion
            )
        }
    );
    let mut result = Vec::new();
    {
        let mut stmt = tx.prepare(&sql)?;
        let mut rows = if paths.is_empty() {
            stmt.query([])?
        } else {
            stmt.query(params![
                Value::List(paths),
                sources.archive_window.from_ms,
                sources.archive_window.to_ms,
            ])?
        };
        while let Some(row) = rows.next()? {
            check_deadline(deadline)?;
            result.push((
                ApplicationId(row.get(0)?),
                ProtocolId(row.get(1)?),
                DeviceId(row.get(2)?),
            ));
        }
    }
    tx.rollback()?;
    Ok(result)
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

fn query_sql(
    dimension: Dimension,
    has_archive: bool,
    window: Option<TimeWindow>,
    exclusion: &str,
) -> String {
    let (key, sub) = key_columns(dimension);
    let archive = if has_archive {
        // Only the fixed projection identifiers above enter the SQL text.
        format!(
            " UNION ALL SELECT {key}::UBIGINT, {sub}::UBIGINT, upload_bytes,
                download_bytes, packets, flow_count
              FROM read_parquet($3, hive_partitioning = false)
              WHERE bucket_start_ms >= $4 AND bucket_start_ms < $5 {exclusion}",
        )
    } else {
        String::new()
    };
    let filter = hot_filter(window);
    format!(
        "SELECT key_id, sub_id, sum(upload_bytes) AS up, sum(download_bytes) AS down,
            sum(packets), sum(flow_count)
         FROM (SELECT {key}::UBIGINT AS key_id, {sub}::UBIGINT AS sub_id,
                      upload_bytes, download_bytes, packets, flow_count
               FROM hot_traffic WHERE {filter}{archive}) traffic
         GROUP BY key_id, sub_id
         ORDER BY up + down DESC, key_id, sub_id LIMIT $1 OFFSET $2",
    )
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
