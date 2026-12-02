//! SQLite control-plane, V2 journal/Parquet/DuckDB, and ClickHouse persistence for netqmon.

use std::borrow::Cow;
use std::collections::HashMap;
#[cfg(any(test, feature = "storage-v2"))]
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
#[cfg(any(test, feature = "storage-v2"))]
use std::time::Instant;

use serde::{Deserialize, Serialize};

use netqmon_protocol::v1::{FlowDelta, TelemetryBatch};
#[cfg(any(test, feature = "storage-v2"))]
use rusqlite::Transaction;
use rusqlite::types::{Type, Value};
use rusqlite::{Connection, OptionalExtension, params, params_from_iter};

pub mod control_plane_import;
mod legacy;
pub use legacy::{
    LEGACY_PROBE_DIR_ENV, LEGACY_PROBE_MAX_DB_PREFIX_BYTES, LEGACY_PROBE_MAX_TEMP_BYTES,
    LEGACY_PROBE_TEMP_HEADROOM_BYTES, LegacyV1Detection, LegacyV1Error, detect_legacy_v1,
    detect_legacy_v1_with_probe_dir, format_legacy_v1_error,
};

// The journal-backed traffic backend is feature-gated.
#[cfg(any(test, feature = "storage-v2"))]
#[allow(dead_code)]
mod aggregate;
#[cfg(any(test, feature = "storage-v2"))]
mod archive;
#[cfg(any(test, feature = "storage-v2"))]
#[allow(dead_code)]
mod dedup;
#[cfg(any(test, feature = "storage-v2"))]
#[allow(dead_code)]
mod dictionary;
#[cfg(any(test, feature = "storage-v2"))]
pub mod engine;
#[cfg(any(test, feature = "storage-v2"))]
#[allow(dead_code)]
mod fact;
#[cfg(any(test, feature = "storage-v2"))]
#[allow(dead_code)]
mod ingest;
#[cfg(any(test, feature = "storage-v2"))]
#[allow(dead_code)]
mod journal;
#[cfg(any(test, feature = "storage-v2"))]
mod manifest;
#[cfg(any(test, feature = "storage-v2"))]
pub mod query;
#[cfg(any(test, feature = "storage-v2"))]
mod seal;
#[cfg(any(test, feature = "storage-v2"))]
#[allow(dead_code)]
mod store;

const SAME_DEVICE_DNS_QUERY: &str =
    "SELECT dns.domain FROM device_addresses client
     JOIN devices d ON d.id=client.device_id
     JOIN device_addresses source ON source.device_id=d.id
     JOIN dns_observations dns ON dns.gateway_id=d.gateway_id AND dns.client_ip=source.ip
     WHERE d.gateway_id=?1 AND client.ip=?2 AND dns.answer_ip = ?3
       AND dns.observed_at <= ?4 AND dns.expires_at > ?4
       AND client.first_seen<=?4 AND client.last_seen>=?4-300000
           AND source.first_seen<=dns.observed_at AND source.last_seen>=dns.observed_at-300000
           AND NOT EXISTS (
             SELECT 1 FROM device_addresses other JOIN devices od ON od.id=other.device_id
             WHERE od.gateway_id=?1 AND other.device_id!=d.id AND (
               (other.ip=?2 AND other.first_seen<=?4 AND other.last_seen>=?4-300000) OR
               (other.ip=dns.client_ip AND other.first_seen<=dns.observed_at AND other.last_seen>=dns.observed_at-300000)
             )
           )
     ORDER BY dns.observed_at DESC, dns.id DESC LIMIT 1";
#[cfg(feature = "storage-v2")]
const MINUTE_MS: i64 = 60 * 1_000;
#[cfg(feature = "storage-v2")]
const HOUR_MS: i64 = 60 * MINUTE_MS;
#[cfg(feature = "storage-v2")]
const DAY_MS: i64 = 24 * HOUR_MS;
// One gateway plus four parameters per lookup stays below SQLite's legacy
// 999-variable default: 1 + 4 * 249 = 997.
const DNS_RECENT_LOOKUP_CHUNK_SIZE: usize = 249;

/// Default database location for the single-container deployment.
pub const DEFAULT_DATABASE_PATH: &str = "/data/netqmon.db";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayRecord {
    pub id: String,
    pub agent_token_hash: [u8; 32],
    pub last_seen_ms: u64,
}

/// One client-scoped DNS history lookup with a caller-bounded time window.
#[derive(Clone, Copy, Debug)]
pub struct RecentDomainLookup<'a> {
    pub client_ip: &'a [u8],
    pub answer_ip: &'a [u8],
    pub at_ms: u64,
    pub not_before_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserRecord {
    pub id: String,
    pub username: String,
    pub password_hash: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionRecord {
    pub user_id: String,
    pub username: String,
    pub expires_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrafficTotal {
    pub timestamp: i64,
    pub upload_bytes: i64,
    pub download_bytes: i64,
    pub packets: i64,
    pub flow_count: i64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FlowAttribution {
    pub domain: Option<String>,
    pub organization_id: String,
    pub application_id: String,
    pub category_id: String,
    pub traffic_role: String,
    pub protocol_id: String,
    pub organization_confidence: f64,
    pub application_confidence: f64,
    pub protocol_confidence: f64,
    pub confidence: f64,
    pub reason: String,
    pub evidence_json: String,
}

impl FlowAttribution {
    pub(crate) fn known_dimension(id: &str) -> bool {
        !id.is_empty() && id != "unknown"
    }

    fn improves_dimension(old: &str, old_score: f64, new: &str, new_score: f64) -> bool {
        Self::known_dimension(new) && (!Self::known_dimension(old) || new_score > old_score)
    }

    /// Merges incoming dimension-level classification evidence into `self`,
    /// returning `true` when any field changed.
    pub fn merge(&mut self, incoming: &Self) -> bool {
        let app = Self::improves_dimension(
            &self.application_id,
            self.application_confidence,
            &incoming.application_id,
            incoming.application_confidence,
        );
        let org = Self::improves_dimension(
            &self.organization_id,
            self.organization_confidence,
            &incoming.organization_id,
            incoming.organization_confidence,
        );
        let protocol = Self::improves_dimension(
            &self.protocol_id,
            self.protocol_confidence,
            &incoming.protocol_id,
            incoming.protocol_confidence,
        );
        if app {
            self.application_id.clone_from(&incoming.application_id);
            self.application_confidence = incoming.application_confidence;
        }
        if org {
            self.organization_id.clone_from(&incoming.organization_id);
            self.organization_confidence = incoming.organization_confidence;
        }
        if protocol {
            self.protocol_id.clone_from(&incoming.protocol_id);
            self.protocol_confidence = incoming.protocol_confidence;
        }
        // Category/role follow application identity when one is known. A generic
        // protocol result must never replace an application's category.
        let category = !Self::known_dimension(&self.application_id)
            && Self::known_dimension(&incoming.category_id)
            && (!Self::known_dimension(&self.category_id) || protocol || org);
        let role = !Self::known_dimension(&self.application_id)
            && Self::known_dimension(&incoming.traffic_role)
            && (!Self::known_dimension(&self.traffic_role) || protocol || org);
        if app {
            self.category_id.clone_from(&incoming.category_id);
            self.traffic_role.clone_from(&incoming.traffic_role);
        } else {
            if category {
                self.category_id.clone_from(&incoming.category_id);
            }
            if role {
                self.traffic_role.clone_from(&incoming.traffic_role);
            }
        }
        let domain = incoming.domain.is_some() && (self.domain.is_none() || app);
        if domain {
            self.domain.clone_from(&incoming.domain);
        }
        if app || org || protocol || category || role {
            // Preserve evidence from independent dimensions, including the domain
            // that established an application before late protocol metadata arrived.
            let mut evidence: Vec<serde_json::Value> =
                serde_json::from_str(&self.evidence_json).unwrap_or_default();
            for item in serde_json::from_str::<Vec<serde_json::Value>>(&incoming.evidence_json)
                .unwrap_or_default()
            {
                if !evidence.contains(&item) {
                    evidence.push(item);
                }
            }
            self.evidence_json =
                serde_json::to_string(&evidence).unwrap_or_else(|_| "[]".to_owned());
            if app || !Self::known_dimension(&self.application_id) {
                self.reason.clone_from(&incoming.reason);
            }
        }
        self.confidence = if Self::known_dimension(&self.application_id) {
            self.application_confidence
        } else if Self::known_dimension(&self.protocol_id) {
            self.protocol_confidence
        } else {
            self.organization_confidence
        };
        app || org || protocol || category || role || domain
    }

    fn is_default(&self) -> bool {
        self.domain.is_none()
            && self.organization_id == "unknown"
            && self.application_id == "unknown"
            && self.category_id == "unknown"
            && self.traffic_role == "unknown"
            && self.protocol_id == "unknown"
            && self.organization_confidence == 0.0
            && self.application_confidence == 0.0
            && self.protocol_confidence == 0.0
            && self.confidence == 0.0
            && self.reason == "no matching rule"
            && self.evidence_json == "[]"
    }
}

impl Default for FlowAttribution {
    fn default() -> Self {
        Self {
            domain: None,
            organization_id: "unknown".to_owned(),
            application_id: "unknown".to_owned(),
            category_id: "unknown".to_owned(),
            traffic_role: "unknown".to_owned(),
            protocol_id: "unknown".to_owned(),
            organization_confidence: 0.0,
            application_confidence: 0.0,
            protocol_confidence: 0.0,
            confidence: 0.0,
            reason: "no matching rule".to_owned(),
            evidence_json: "[]".to_owned(),
        }
    }
}

fn default_active_attribution() -> &'static Arc<FlowAttribution> {
    static DEFAULT: OnceLock<Arc<FlowAttribution>> = OnceLock::new();
    DEFAULT.get_or_init(|| Arc::new(FlowAttribution::default()))
}

fn shared_active_attribution(attribution: FlowAttribution) -> Arc<FlowAttribution> {
    if attribution.is_default() {
        Arc::clone(default_active_attribution())
    } else {
        Arc::new(attribution)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct DeviceIdentityUpdate {
    pub mac: Vec<u8>,
    pub vendor: Option<String>,
    pub device_type: Option<String>,
    pub os_family: Option<String>,
    pub model: Option<String>,
    pub confidence: Option<String>,
    pub vendor_confidence: f64,
    pub device_type_confidence: f64,
    pub os_confidence: f64,
    pub model_confidence: f64,
    pub private_mac: bool,
    pub evidence_json: String,
    pub evidence: Vec<DeviceEvidenceUpdate>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DeviceEvidenceUpdate {
    pub source: String,
    pub field: String,
    pub value: String,
    pub confidence: f64,
    pub observed_at: u64,
    pub metadata_json: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DeviceEvidenceRecord {
    pub gateway_id: String,
    pub mac: Vec<u8>,
    pub source: String,
    pub field: String,
    pub value: String,
    pub confidence: f64,
    pub first_seen: u64,
    pub last_seen: u64,
    pub hit_count: u64,
    pub metadata_json: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PersistDisposition {
    Accepted,
    Duplicate,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct RetentionPolicy {
    pub flow_sessions_days: u32,
    pub dns_days: u32,
    pub minute_days: u32,
    pub hour_days: u32,
    pub day_days: u32,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            // Session detail is kept for 24h; long-term trends are carried by
            // the minute/hour/day traffic aggregates, not by raw sessions.
            flow_sessions_days: 1,
            dns_days: 7,
            minute_days: 30,
            hour_days: 365,
            day_days: 0,
        }
    }
}

/// Limits work per SQLite retention invocation. Transaction time is a target:
/// an individual SQLite statement or trigger cannot be preempted safely here.
#[derive(Clone, Copy, Debug)]
pub struct RetentionBudget {
    pub max_rows_per_batch: usize,
    pub transaction_target: Duration,
    pub total_budget: Duration,
}

impl Default for RetentionBudget {
    fn default() -> Self {
        Self {
            max_rows_per_batch: 500,
            transaction_target: Duration::from_millis(100),
            total_budget: Duration::from_secs(5),
        }
    }
}

/// ClickHouse storage and HTTP client. `Storage::ClickHouse` uses `ClickHouseStorage`
/// in both feature sets. The `storage-v2` feature exposes the separate `traffic_store`
/// adapter for explicit callers.
#[cfg_attr(
    not(feature = "storage-v2"),
    doc = r"
The default library leaves the adapter out of the public module tree.

```compile_fail
fn v2_adapter_is_not_referenced_by_default_path() {
    use netqmon_storage::clickhouse::traffic_store::ClickHouseStore;
}
```
"
)]
pub mod clickhouse;
pub use clickhouse::{ClickHouseClient, ClickHouseConfig, ClickHouseStorage, from_hex, to_hex};

/// Unified storage error covering SQLite and `ClickHouse` operations.
#[derive(Debug)]
pub enum StorageError {
    Sqlite(rusqlite::Error),
    LegacyV1(LegacyV1Error),
    #[cfg(feature = "storage-v2")]
    V2(std::io::Error),
    ClickHouse(String),
    Connection(String),
    Serialization(String),
    Other(String),
}

impl std::fmt::Display for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sqlite(err) => write!(f, "sqlite error: {err}"),
            Self::LegacyV1(err) => write!(f, "{err}"),
            #[cfg(feature = "storage-v2")]
            Self::V2(err) => write!(f, "V2 traffic storage error: {err}"),
            Self::ClickHouse(err) => write!(f, "clickhouse error: {err}"),
            Self::Connection(err) => write!(f, "storage connection error: {err}"),
            Self::Serialization(err) => write!(f, "storage serialization error: {err}"),
            Self::Other(err) => write!(f, "storage error: {err}"),
        }
    }
}

impl std::error::Error for StorageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Sqlite(err) => Some(err),
            Self::LegacyV1(err) => Some(err),
            #[cfg(feature = "storage-v2")]
            Self::V2(err) => Some(err),
            _ => None,
        }
    }
}

impl From<rusqlite::Error> for StorageError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Sqlite(err)
    }
}

impl From<LegacyV1Error> for StorageError {
    fn from(err: LegacyV1Error) -> Self {
        Self::LegacyV1(err)
    }
}

pub type StorageResult<T> = Result<T, StorageError>;

pub trait StorageBackend {
    /// Loads the enrolled Gateway, if present.
    ///
    /// # Errors
    ///
    /// Returns an error when backend cannot execute or decode the query.
    fn gateway(&self) -> StorageResult<Option<GatewayRecord>>;
    /// Creates the v1 Gateway if none is enrolled.
    ///
    /// # Errors
    ///
    /// Returns an error when backend cannot execute the insert.
    fn save_gateway(
        &mut self,
        gateway_id: &str,
        name: &str,
        agent_version: &str,
        agent_token_hash: &[u8],
        now_ms: u64,
    ) -> StorageResult<bool>;
    /// Replaces credentials for a stale Gateway without changing its identity.
    ///
    /// The replacement must be conditional on `last_seen` being at or before
    /// `stale_before_ms`, so concurrent enrollment attempts cannot both rotate
    /// the same Gateway.
    ///
    /// # Errors
    ///
    /// Returns an error when the backend cannot execute the conditional update.
    fn replace_stale_gateway(
        &mut self,
        gateway_id: &str,
        name: &str,
        agent_version: &str,
        agent_token_hash: &[u8],
        stale_before_ms: u64,
        now_ms: u64,
    ) -> StorageResult<bool>;
    /// Returns whether the administrator account exists.
    ///
    /// # Errors
    ///
    /// Returns an error if lookup fails.
    fn admin_exists(&self) -> StorageResult<bool>;
    /// Creates the first administrator.
    ///
    /// # Errors
    ///
    /// Returns an error if creation fails.
    fn create_admin(
        &mut self,
        id: &str,
        username: &str,
        password_hash: &str,
        now_ms: u64,
    ) -> StorageResult<bool>;
    /// Looks up user by username.
    ///
    /// # Errors
    ///
    /// Returns an error if query fails.
    fn user_by_username(&self, username: &str) -> StorageResult<Option<UserRecord>>;
    /// Creates an authentication session.
    ///
    /// # Errors
    ///
    /// Returns an error if session cannot be saved.
    fn create_session(
        &mut self,
        user_id: &str,
        token_hash: &[u8],
        now_ms: u64,
        expires_at: u64,
    ) -> StorageResult<()>;
    /// Loads an active session by token hash.
    ///
    /// # Errors
    ///
    /// Returns an error if lookup fails.
    fn session(&self, token_hash: &[u8], now_ms: u64) -> StorageResult<Option<SessionRecord>>;
    /// Deletes a session by token hash.
    ///
    /// # Errors
    ///
    /// Returns an error if deletion fails.
    fn delete_session(&mut self, token_hash: &[u8]) -> StorageResult<bool>;
    /// Persists one idempotent telemetry batch.
    ///
    /// # Errors
    ///
    /// Returns an error when the batch cannot be persisted.
    fn persist_batch(
        &mut self,
        batch: &TelemetryBatch,
        received_at_ms: u64,
    ) -> StorageResult<PersistDisposition>;
    /// Persists a classified batch.
    ///
    /// # Errors
    ///
    /// Returns an error if batch cannot be persisted.
    fn persist_classified_batch(
        &mut self,
        batch: &TelemetryBatch,
        attributions: &[FlowAttribution],
        device_identities: &[DeviceIdentityUpdate],
        received_at_ms: u64,
    ) -> StorageResult<PersistDisposition>;
    /// Loads all accumulated identity evidence for one Gateway-scoped device.
    ///
    /// # Errors
    ///
    /// Returns an error when the evidence cannot be queried or decoded.
    fn device_evidence(
        &self,
        gateway_id: &str,
        mac: &[u8],
    ) -> StorageResult<Vec<DeviceEvidenceRecord>>;
    /// Resolves the most recent client-scoped DNS answer valid at a timestamp.
    ///
    /// # Errors
    ///
    /// Returns an error when backend cannot execute or decode the query.
    fn resolve_domain(
        &self,
        gateway_id: &str,
        client_ip: &[u8],
        answer_ip: &[u8],
        at_ms: u64,
    ) -> StorageResult<Option<String>>;
    /// Resolves the latest DNS observation within an explicit history window,
    /// including observations whose advertised DNS TTL has elapsed.
    fn resolve_recent_domain(
        &self,
        gateway_id: &str,
        client_ip: &[u8],
        answer_ip: &[u8],
        at_ms: u64,
        not_before_ms: u64,
    ) -> StorageResult<Option<(String, u64)>> {
        Ok(self
            .resolve_domain(gateway_id, client_ip, answer_ip, at_ms)?
            .map(|domain| (domain, at_ms.max(not_before_ms))))
    }
    /// Resolves multiple recent-domain windows in order. Backends with batch
    /// query support should override this method to avoid one query per key.
    fn resolve_recent_domains(
        &self,
        gateway_id: &str,
        lookups: &[RecentDomainLookup<'_>],
    ) -> StorageResult<Vec<Option<(String, u64)>>> {
        lookups
            .iter()
            .map(|lookup| {
                self.resolve_recent_domain(
                    gateway_id,
                    lookup.client_ip,
                    lookup.answer_ip,
                    lookup.at_ms,
                    lookup.not_before_ms,
                )
            })
            .collect()
    }
    /// Queries minute totals in the half-open time range.
    ///
    /// # Errors
    ///
    /// Returns an error when backend cannot execute or decode the query.
    fn query_total_traffic(&self, from_ms: u64, to_ms: u64) -> StorageResult<Vec<TrafficTotal>>;
    /// Aggregates complete minute buckets into hour and day tables.
    ///
    /// # Errors
    ///
    /// Returns an error when the aggregation cannot be executed.
    fn roll_up_hour_and_day(&mut self, now_ms: u64) -> StorageResult<()>;
    /// Applies the configured retention policy.
    ///
    /// # Errors
    ///
    /// Returns an error when the retention execution fails.
    fn run_retention(&mut self, now_ms: u64, policy: RetentionPolicy) -> StorageResult<()>;
    /// Loads the persisted retention policy.
    ///
    /// # Errors
    ///
    /// Returns an error if policy cannot be read.
    fn load_retention_policy(&self) -> StorageResult<RetentionPolicy>;
    /// Saves the retention policy.
    ///
    /// # Errors
    ///
    /// Returns an error if policy cannot be saved.
    fn save_retention_policy(&mut self, policy: &RetentionPolicy, now_ms: u64)
    -> StorageResult<()>;
    /// Counts currently active flows.
    ///
    /// # Errors
    ///
    /// Returns an error if count fails.
    fn active_flow_count(&self) -> StorageResult<i64>;
    /// Calculates the ratio of unknown traffic since timestamp.
    ///
    /// # Errors
    ///
    /// Returns an error if calculation fails.
    fn unknown_ratio(&self, since_ms: u64) -> StorageResult<f64>;
    /// Returns database size in bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if size cannot be determined.
    fn database_size_bytes(&self) -> StorageResult<i64>;
    /// Returns backend name identifier.
    fn backend_name(&self) -> &'static str;
}

/// A SQLite control-plane connection.
#[derive(Debug)]
pub struct SqliteStorage {
    connection: Connection,
    #[cfg(any(test, feature = "storage-v2"))]
    // Shared by ingest and idle maintenance on this writer connection.
    endpoint_cleanup_last_run: Option<Instant>,
}

/// Result of an optional threshold-triggered WAL truncate checkpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalCheckpointStats {
    pub wal_bytes_before: u64,
    pub wal_bytes_after: u64,
    pub elapsed_us: u64,
    pub busy: i64,
    pub log_frames: i64,
    pub checkpointed_frames: i64,
}

impl SqliteStorage {
    fn independent_connection(&self, read_only: bool) -> StorageResult<Option<Self>> {
        let Some(path) = self
            .connection
            .path()
            .filter(|path| !path.is_empty() && *path != ":memory:")
        else {
            return Ok(None);
        };
        let flags = if read_only {
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
        } else {
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
        };
        let mut connection =
            Connection::open_with_flags(path, flags | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
        connection.busy_timeout(if read_only {
            Duration::from_secs(5)
        } else {
            Duration::from_millis(50)
        })?;
        connection.pragma_update(None, "foreign_keys", "ON")?;
        connection.pragma_update(None, "query_only", read_only)?;
        if read_only {
            connection.execute_batch("BEGIN DEFERRED")?;
        }
        if !read_only {
            connection.pragma_update(None, "synchronous", "NORMAL")?;
            connection.set_transaction_behavior(rusqlite::TransactionBehavior::Immediate);
        }
        connection.set_prepared_statement_cache_capacity(64);
        Ok(Some(Self {
            connection,
            #[cfg(any(test, feature = "storage-v2"))]
            endpoint_cleanup_last_run: None,
        }))
    }

    /// Probes `path` read-only and refuses to open legacy V1 traffic or unreadable
    /// databases (fail-closed); otherwise creates or opens a V2 control-plane-only
    /// SQLite database without legacy `traffic_*` or `flow_*` tables.
    ///
    /// # Errors
    ///
    /// Returns `StorageError::LegacyV1` if V1 traffic tables or an unreadable file
    /// exist at `path`, or `StorageError::Sqlite` if initialization fails.
    pub fn open_control_plane(path: impl AsRef<Path>) -> StorageResult<Self> {
        Self::open_control_plane_with_probe_dir(path, None)
    }

    /// Probes `path` read-only using `probe_dir` for the bounded (< 1 MiB) probe copy when set,
    /// otherwise falling back to `NETQMON_LEGACY_PROBE_DIR` or the system temporary directory.
    ///
    /// # Errors
    ///
    /// Returns `StorageError::LegacyV1` if V1 traffic tables or an unreadable file
    /// exist at `path`, or `StorageError::Sqlite` if initialization fails.
    pub fn open_control_plane_with_probe_dir(
        path: impl AsRef<Path>,
        probe_dir: Option<&Path>,
    ) -> StorageResult<Self> {
        let path = legacy::checked_control_plane_path(path.as_ref(), probe_dir)?;
        Ok(Self::from_control_plane_connection(
            Connection::open_with_flags(
                path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                    | rusqlite::OpenFlags::SQLITE_OPEN_CREATE
                    | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
                    | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )?,
        )?)
    }

    /// Creates an in-memory V2 control-plane-only SQLite store.
    ///
    /// # Errors
    ///
    /// Returns an error when SQLite cannot initialize or migrate the control-plane schema.
    pub fn open_control_plane_in_memory() -> rusqlite::Result<Self> {
        Self::from_control_plane_connection(Connection::open_in_memory()?)
    }

    fn from_control_plane_connection(mut connection: Connection) -> rusqlite::Result<Self> {
        connection.busy_timeout(Duration::from_secs(5))?;
        connection.set_transaction_behavior(rusqlite::TransactionBehavior::Immediate);
        connection.pragma_update(None, "foreign_keys", "ON")?;
        connection.pragma_update(None, "journal_mode", "WAL")?;
        connection.pragma_update(None, "synchronous", "NORMAL")?;
        connection.set_prepared_statement_cache_capacity(64);
        legacy::control_plane_migrate(&connection)?;
        Ok(Self {
            connection,
            #[cfg(any(test, feature = "storage-v2"))]
            endpoint_cleanup_last_run: None,
        })
    }

    /// Loads the single enrolled Gateway.
    ///
    /// # Errors
    ///
    /// Returns an error when SQLite cannot execute or decode the query.
    pub fn gateway(&self) -> rusqlite::Result<Option<GatewayRecord>> {
        self.connection
            .prepare_cached(
                "SELECT id, agent_token_hash, last_seen FROM gateways ORDER BY created_at LIMIT 1",
            )?
            .query_row([], |row| {
                let token_hash: Vec<u8> = row.get(1)?;
                let agent_token_hash = token_hash.try_into().map_err(|_| {
                    rusqlite::Error::FromSqlConversionFailure(
                        1,
                        Type::Blob,
                        Box::new(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "agent token hash must contain 32 bytes",
                        )),
                    )
                })?;
                let last_seen = row.get::<_, i64>(2)?;
                let last_seen_ms = u64::try_from(last_seen).map_err(|_| {
                    rusqlite::Error::FromSqlConversionFailure(
                        2,
                        Type::Integer,
                        Box::new(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "gateway last_seen must be non-negative",
                        )),
                    )
                })?;
                Ok(GatewayRecord {
                    id: row.get(0)?,
                    agent_token_hash,
                    last_seen_ms,
                })
            })
            .optional()
    }

    /// Creates the v1 Gateway if none is enrolled.
    ///
    /// # Errors
    ///
    /// Returns an error when SQLite cannot execute the insert.
    pub fn save_gateway(
        &mut self,
        gateway_id: &str,
        name: &str,
        agent_version: &str,
        agent_token_hash: &[u8],
        now_ms: u64,
    ) -> rusqlite::Result<bool> {
        let count: i64 = self
            .connection
            .query_row("SELECT COUNT(*) FROM gateways", [], |row| row.get(0))?;
        if count != 0 {
            return Ok(false);
        }
        self.connection.execute(
            "INSERT INTO gateways(
                id, site_id, name, agent_token_hash, agent_version, status, last_seen, created_at
             ) VALUES (?1, 'default', ?2, ?3, ?4, 'online', ?5, ?5)",
            params![
                gateway_id,
                name,
                agent_token_hash,
                agent_version,
                to_i64(now_ms)
            ],
        )?;
        Ok(true)
    }

    /// Rotates credentials when the persisted Gateway has been stale long
    /// enough, preserving the Gateway ID and all child history.
    ///
    /// # Errors
    ///
    /// Returns an error when SQLite cannot execute the conditional update.
    pub fn replace_stale_gateway(
        &mut self,
        gateway_id: &str,
        name: &str,
        agent_version: &str,
        agent_token_hash: &[u8],
        stale_before_ms: u64,
        now_ms: u64,
    ) -> rusqlite::Result<bool> {
        let updated = self.connection.execute(
            "UPDATE gateways SET name = ?2, agent_token_hash = ?3,
                agent_version = ?4, status = 'online', last_seen = ?5
             WHERE id = ?1 AND last_seen <= ?6",
            params![
                gateway_id,
                name,
                agent_token_hash,
                agent_version,
                to_i64(now_ms),
                to_i64(stale_before_ms),
            ],
        )?;
        Ok(updated == 1)
    }

    /// Returns whether the first local administrator has been created.
    ///
    /// # Errors
    ///
    /// Returns an error if the administrator lookup cannot be executed.
    pub fn admin_exists(&self) -> rusqlite::Result<bool> {
        self.connection
            .query_row("SELECT EXISTS(SELECT 1 FROM users)", [], |row| row.get(0))
    }

    /// Atomically creates the only local administrator.
    ///
    /// # Errors
    ///
    /// Returns an error if the transaction cannot be started, queried, committed, or rolled
    /// back, or if the administrator record cannot be inserted.
    pub fn create_admin(
        &mut self,
        id: &str,
        username: &str,
        password_hash: &str,
        now_ms: u64,
    ) -> rusqlite::Result<bool> {
        let transaction = self.connection.transaction()?;
        let exists = transaction.query_row("SELECT EXISTS(SELECT 1 FROM users)", [], |row| {
            row.get::<_, bool>(0)
        })?;
        if exists {
            transaction.rollback()?;
            return Ok(false);
        }
        transaction.execute(
            "INSERT INTO users(id, username, password_hash, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![id, username, password_hash, to_i64(now_ms)],
        )?;
        transaction.commit()?;
        Ok(true)
    }

    /// Loads a local administrator by username.
    ///
    /// # Errors
    ///
    /// Returns an error if the administrator lookup cannot be executed or decoded.
    pub fn user_by_username(&self, username: &str) -> rusqlite::Result<Option<UserRecord>> {
        self.connection
            .query_row(
                "SELECT id, username, password_hash FROM users WHERE username = ?1",
                [username],
                |row| {
                    Ok(UserRecord {
                        id: row.get(0)?,
                        username: row.get(1)?,
                        password_hash: row.get(2)?,
                    })
                },
            )
            .optional()
    }

    /// Updates client editable attributes (display_name, device_type).
    ///
    /// # Errors
    ///
    /// Returns an error if the update query fails.
    pub fn update_client(
        &self,
        id: i64,
        display_name: Option<Option<&str>>,
        device_type: Option<Option<&str>>,
    ) -> rusqlite::Result<bool> {
        let count: i64 = self.connection.query_row(
            "SELECT COUNT(*) FROM devices WHERE id = ?1",
            [id],
            |row| row.get(0),
        )?;
        if count == 0 {
            return Ok(false);
        }
        if display_name.is_none() && device_type.is_none() {
            return Ok(true);
        }
        let mut sets = Vec::new();
        let mut params: Vec<rusqlite::types::Value> = Vec::new();

        if let Some(name_opt) = display_name {
            sets.push(format!("display_name = ?{}", params.len() + 1));
            match name_opt {
                Some(name) if !name.trim().is_empty() => {
                    params.push(rusqlite::types::Value::Text(name.trim().to_owned()));
                }
                _ => {
                    params.push(rusqlite::types::Value::Null);
                }
            }
        }

        if let Some(type_opt) = device_type {
            sets.push(format!("device_type_override = ?{}", params.len() + 1));
            match type_opt {
                Some(dtype) if !dtype.trim().is_empty() => {
                    params.push(rusqlite::types::Value::Text(dtype.trim().to_owned()));
                }
                _ => {
                    params.push(rusqlite::types::Value::Null);
                }
            }
        }

        let id_param_idx = params.len() + 1;
        params.push(rusqlite::types::Value::Integer(id));

        let sql = format!(
            "UPDATE devices SET {} WHERE id = ?{}",
            sets.join(", "),
            id_param_idx
        );
        self.connection
            .execute(&sql, rusqlite::params_from_iter(params))?;
        Ok(true)
    }

    /// Replaces expired sessions and stores a new hashed session token.
    ///
    /// # Errors
    ///
    /// Returns an error if the transaction cannot be started or committed, expired sessions
    /// cannot be removed, or the new session cannot be inserted.
    pub fn create_session(
        &mut self,
        user_id: &str,
        token_hash: &[u8],
        now_ms: u64,
        expires_at_ms: u64,
    ) -> rusqlite::Result<()> {
        let transaction = self.connection.transaction()?;
        transaction.execute(
            "DELETE FROM auth_sessions WHERE expires_at <= ?1",
            [to_i64(now_ms)],
        )?;
        transaction.execute(
            "INSERT INTO auth_sessions(token_hash, user_id, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![token_hash, user_id, to_i64(now_ms), to_i64(expires_at_ms)],
        )?;
        transaction.commit()
    }

    /// Resolves an unexpired session from a hashed token.
    ///
    /// # Errors
    ///
    /// Returns an error if the session lookup cannot be executed or decoded.
    pub fn session(
        &self,
        token_hash: &[u8],
        now_ms: u64,
    ) -> rusqlite::Result<Option<SessionRecord>> {
        self.connection
            .query_row(
                "SELECT users.id, users.username, auth_sessions.expires_at
                 FROM auth_sessions JOIN users ON users.id = auth_sessions.user_id
                 WHERE auth_sessions.token_hash = ?1 AND auth_sessions.expires_at > ?2",
                params![token_hash, to_i64(now_ms)],
                |row| {
                    let expires_at: i64 = row.get(2)?;
                    Ok(SessionRecord {
                        user_id: row.get(0)?,
                        username: row.get(1)?,
                        expires_at: u64::try_from(expires_at).unwrap_or(0),
                    })
                },
            )
            .optional()
    }

    /// Revokes a session by its hashed token.
    ///
    /// # Errors
    ///
    /// Returns an error if the session deletion cannot be executed.
    pub fn delete_session(&mut self, token_hash: &[u8]) -> rusqlite::Result<bool> {
        Ok(self.connection.execute(
            "DELETE FROM auth_sessions WHERE token_hash = ?1",
            [token_hash],
        )? != 0)
    }

    #[cfg(test)]
    pub(crate) fn persist_control_plane_batch(
        &mut self,
        batch: &TelemetryBatch,
        attributions: &[FlowAttribution],
        device_identities: &[DeviceIdentityUpdate],
        received_at_ms: u64,
    ) -> rusqlite::Result<PersistDisposition> {
        let received_at = to_i64(received_at_ms);
        let cleanup = self.endpoint_cleanup_delay().is_zero().then(Instant::now);
        let transaction = self.connection.transaction()?;
        let sequence = i64::from_ne_bytes(batch.sequence.to_ne_bytes());
        if !record_ingest_batch(&transaction, batch, sequence, received_at)? {
            transaction.rollback()?;
            return Ok(PersistDisposition::Duplicate);
        }
        persist_batch_metadata(
            &transaction,
            batch,
            attributions,
            device_identities,
            received_at,
            cleanup.is_some(),
        )?;
        transaction.commit()?;
        if cleanup.is_some() {
            self.endpoint_cleanup_last_run = cleanup;
        }
        Ok(PersistDisposition::Accepted)
    }

    /// Persist V2 traffic and its SQLite metadata before acknowledging the batch.
    /// If SQLite commit fails after the journal is durable, a retry can commit
    /// the metadata without projecting traffic twice.
    ///
    /// # Errors
    ///
    /// Returns any SQLite or V2 write error to the caller.
    #[cfg(feature = "storage-v2")]
    pub fn persist_v2_batch(
        &mut self,
        backend: &mut engine::TrafficEngine,
        batch: &TelemetryBatch,
        attributions: &[FlowAttribution],
        device_identities: &[DeviceIdentityUpdate],
        received_at_ms: u64,
    ) -> StorageResult<PersistDisposition> {
        let received_at = to_i64(received_at_ms);
        let cleanup = self.endpoint_cleanup_delay().is_zero().then(Instant::now);
        let tx = self.connection.transaction()?;
        // SQLite INTEGER is signed. Preserve every bit of the wire sequence
        // so the metadata receipt remains unique even past i64::MAX.
        let sequence = i64::from_ne_bytes(batch.sequence.to_ne_bytes());
        let metadata_new = record_ingest_batch(&tx, batch, sequence, received_at)?;
        if metadata_new {
            persist_batch_metadata(
                &tx,
                batch,
                attributions,
                device_identities,
                received_at,
                cleanup.is_some(),
            )?;
        }
        let disposition = backend
            .append_agent_batch(batch, attributions, received_at_ms)
            .map_err(StorageError::V2)?;
        tx.commit()?;
        if metadata_new && cleanup.is_some() {
            self.endpoint_cleanup_last_run = cleanup;
        }
        // A retry that repairs missing metadata is the first successful ingest
        // from the Collector's perspective. Run its post-accept effects once.
        Ok(if metadata_new {
            PersistDisposition::Accepted
        } else {
            disposition
        })
    }

    #[cfg(any(test, feature = "storage-v2"))]
    fn endpoint_cleanup_delay(&self) -> Duration {
        self.endpoint_cleanup_last_run
            .map_or(Duration::ZERO, |last_run| {
                Duration::from_secs(30).saturating_sub(last_run.elapsed())
            })
    }

    /// Run the shared endpoint expiration sweep when due and return the delay
    /// until the next sweep. Called by the collector even when ingest is idle.
    #[cfg(feature = "storage-v2")]
    pub fn maintain_endpoint_evidence(&mut self, now_ms: u64) -> rusqlite::Result<Duration> {
        let delay = self.endpoint_cleanup_delay();
        if !delay.is_zero() {
            return Ok(delay);
        }
        let started = Instant::now();
        let tx = self.connection.transaction()?;
        expire_endpoint_evidence(&tx, to_i64(now_ms))?;
        tx.commit()?;
        self.endpoint_cleanup_last_run = Some(started);
        Ok(self.endpoint_cleanup_delay())
    }

    /// Reclaim a bounded batch of DNS observations used for classification.
    /// Returns true when the delete did not fill the batch.
    ///
    /// # Errors
    ///
    /// Returns an error if the delete fails.
    #[cfg(feature = "storage-v2")]
    pub fn prune_v2_dns(
        &mut self,
        now_ms: u64,
        dns_days: u32,
        max_rows: usize,
    ) -> rusqlite::Result<bool> {
        let now = to_i64(now_ms);
        let cutoff = if dns_days == 0 {
            i64::MIN
        } else {
            now.saturating_sub(i64::from(dns_days) * DAY_MS)
        };
        let deleted = self.connection.execute(
            "DELETE FROM dns_observations WHERE rowid IN (
                SELECT rowid FROM dns_observations
                WHERE expires_at < ?1 OR observed_at < ?2 LIMIT ?3
            )",
            params![now, cutoff, i64::try_from(max_rows).unwrap_or(i64::MAX)],
        )?;
        Ok(deleted < max_rows)
    }

    /// Loads the accumulated identity evidence for one device.
    ///
    /// # Errors
    ///
    /// Returns an error when SQLite cannot execute or decode the query.
    pub fn device_evidence(
        &self,
        gateway_id: &str,
        mac: &[u8],
    ) -> rusqlite::Result<Vec<DeviceEvidenceRecord>> {
        let mut statement = self.connection.prepare_cached(
            "SELECT gateway_id, mac, source, field, value, confidence,
                    first_seen, last_seen, hit_count, metadata_json
             FROM device_evidence
             WHERE gateway_id = ?1 AND mac = ?2
             ORDER BY field, source, value",
        )?;
        statement
            .query_map(params![gateway_id, mac], |row| {
                Ok(DeviceEvidenceRecord {
                    gateway_id: row.get(0)?,
                    mac: row.get(1)?,
                    source: row.get(2)?,
                    field: row.get(3)?,
                    value: row.get(4)?,
                    confidence: row.get(5)?,
                    first_seen: u64::try_from(row.get::<_, i64>(6)?).unwrap_or(0),
                    last_seen: u64::try_from(row.get::<_, i64>(7)?).unwrap_or(0),
                    hit_count: u64::try_from(row.get::<_, i64>(8)?).unwrap_or(0),
                    metadata_json: row.get(9)?,
                })
            })?
            .collect()
    }

    /// Resolves the latest DNS answer scoped by Gateway and client, provided
    /// the observation was already present and has not exceeded its TTL.
    ///
    /// # Errors
    ///
    /// Returns an error when SQLite cannot execute or decode the query.
    pub fn resolve_domain(
        &self,
        gateway_id: &str,
        client_ip: &[u8],
        answer_ip: &[u8],
        at_ms: u64,
    ) -> rusqlite::Result<Option<String>> {
        let exact = self.connection
            .prepare_cached(
                "SELECT domain FROM dns_observations WHERE gateway_id=?1 AND client_ip=?2 AND answer_ip=?3
                 AND observed_at<=?4 AND expires_at>?4 ORDER BY observed_at DESC,id DESC LIMIT 1",
            )?
            .query_row(params![gateway_id, client_ip, answer_ip, to_i64(at_ms)], |row| row.get(0))
            .optional()?;
        if exact.is_some() {
            return Ok(exact);
        }
        self.connection
            .prepare_cached(SAME_DEVICE_DNS_QUERY)?
            .query_row(
                params![gateway_id, client_ip, answer_ip, to_i64(at_ms)],
                |row| row.get(0),
            )
            .optional()
    }

    /// Resolves the latest client-scoped DNS observation in a caller-bounded
    /// history window, even when its DNS TTL has elapsed.
    pub fn resolve_recent_domain(
        &self,
        gateway_id: &str,
        client_ip: &[u8],
        answer_ip: &[u8],
        at_ms: u64,
        not_before_ms: u64,
    ) -> rusqlite::Result<Option<(String, u64)>> {
        self.connection
            .prepare_cached(
                "SELECT domain, observed_at FROM dns_observations
                 WHERE gateway_id=?1 AND client_ip=?2 AND answer_ip=?3
                   AND observed_at>=?4 AND observed_at<=?5
                 ORDER BY observed_at DESC, id DESC LIMIT 1",
            )?
            .query_row(
                params![
                    gateway_id,
                    client_ip,
                    answer_ip,
                    to_i64(not_before_ms),
                    to_i64(at_ms)
                ],
                |row| Ok((row.get(0)?, row.get::<_, i64>(1)?.max(0) as u64)),
            )
            .optional()
    }

    /// Resolves recent DNS history for several client/answer pairs using
    /// bounded SQL chunks. Each lookup still uses the existing DNS index.
    pub fn resolve_recent_domains(
        &self,
        gateway_id: &str,
        lookups: &[RecentDomainLookup<'_>],
    ) -> rusqlite::Result<Vec<Option<(String, u64)>>> {
        let mut results = vec![None; lookups.len()];
        for (chunk_number, chunk) in lookups.chunks(DNS_RECENT_LOOKUP_CHUNK_SIZE).enumerate() {
            let chunk_start = chunk_number * DNS_RECENT_LOOKUP_CHUNK_SIZE;
            let mut values = Vec::with_capacity(1 + chunk.len() * 4);
            values.push(Value::Text(gateway_id.to_owned()));
            let mut rows = Vec::with_capacity(chunk.len());
            for (local_index, lookup) in chunk.iter().enumerate() {
                let first_parameter = 2 + local_index * 4;
                rows.push(format!(
                    "({local_index},?{first_parameter},?{},?{},?{})",
                    first_parameter + 1,
                    first_parameter + 2,
                    first_parameter + 3
                ));
                values.push(Value::Blob(lookup.client_ip.to_vec()));
                values.push(Value::Blob(lookup.answer_ip.to_vec()));
                values.push(Value::Integer(to_i64(lookup.at_ms)));
                values.push(Value::Integer(to_i64(lookup.not_before_ms)));
            }
            let sql = format!(
                "WITH lookups(lookup_id,client_ip,answer_ip,at_ms,not_before_ms) AS (
                    VALUES {}
                 )
                 SELECT q.lookup_id,d.domain,d.observed_at
                 FROM lookups q
                 LEFT JOIN dns_observations d ON d.id=(
                    SELECT id FROM dns_observations
                    WHERE gateway_id=?1 AND client_ip=q.client_ip AND answer_ip=q.answer_ip
                      AND observed_at>=q.not_before_ms AND observed_at<=q.at_ms
                    ORDER BY observed_at DESC,id DESC LIMIT 1
                 )",
                rows.join(",")
            );
            let mut statement = self.connection.prepare_cached(&sql)?;
            let resolved = statement.query_map(params_from_iter(values), |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<i64>>(2)?,
                ))
            })?;
            for row in resolved {
                let (lookup_id, domain, observed_at) = row?;
                if let (Some(domain), Some(observed_at)) = (domain, observed_at) {
                    if let Ok(lookup_id) = usize::try_from(lookup_id)
                        && let Some(result) =
                            results[chunk_start..][..chunk.len()].get_mut(lookup_id)
                    {
                        *result = Some((domain, observed_at.max(0) as u64));
                    }
                }
            }
        }
        Ok(results)
    }

    pub fn connection(&self) -> &Connection {
        &self.connection
    }

    /// Returns the path for a file-backed database.
    pub fn database_file_path(&self) -> Option<PathBuf> {
        self.connection
            .path()
            .filter(|path| !path.is_empty() && *path != ":memory:")
            .map(PathBuf::from)
    }

    /// Truncates a file-backed WAL only when its sidecar reaches `threshold_bytes`.
    ///
    /// This opens a short-lived independent connection so callers can run the
    /// checkpoint after releasing the Collector's state lock. A zero threshold
    /// disables the operation.
    pub fn checkpoint_wal_if_larger_than(
        path: impl AsRef<Path>,
        threshold_bytes: u64,
    ) -> rusqlite::Result<Option<WalCheckpointStats>> {
        if threshold_bytes == 0 {
            return Ok(None);
        }
        let path = path.as_ref();
        let wal_path = wal_sidecar_path(path);
        let wal_bytes_before = std::fs::metadata(&wal_path)
            .map(|metadata| metadata.len())
            .unwrap_or(0);
        if wal_bytes_before < threshold_bytes {
            return Ok(None);
        }

        let connection = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        // Keep the independent checkpoint connection responsive to an active
        // writer. A busy checkpoint is reported to the caller and can retry on
        // the next maintenance pass.
        connection.busy_timeout(Duration::from_millis(50))?;
        let started = std::time::Instant::now();
        let (busy, log_frames, checkpointed_frames) =
            connection.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })?;
        let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        let wal_bytes_after = std::fs::metadata(&wal_path)
            .map(|metadata| metadata.len())
            .unwrap_or(0);
        Ok(Some(WalCheckpointStats {
            wal_bytes_before,
            wal_bytes_after,
            elapsed_us,
            busy,
            log_frames,
            checkpointed_frames,
        }))
    }

    /// Loads the persisted retention policy or returns the default.
    ///
    /// # Errors
    ///
    /// Returns an error when SQLite cannot execute or decode the query.
    pub fn load_retention_policy(&self) -> rusqlite::Result<RetentionPolicy> {
        let json: Option<String> = self
            .connection
            .query_row(
                "SELECT value FROM settings WHERE key = 'retention'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        Ok(json
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default())
    }

    /// Persists the retention policy.
    ///
    /// # Errors
    ///
    /// Returns an error when SQLite cannot execute the upsert.
    pub fn save_retention_policy(
        &mut self,
        policy: &RetentionPolicy,
        now_ms: u64,
    ) -> rusqlite::Result<()> {
        let json = serde_json::to_string(policy).unwrap_or_else(|_| "null".to_owned());
        self.connection.execute(
            "INSERT INTO settings(key, value, updated_at) VALUES ('retention', ?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            params![json, to_i64(now_ms)],
        )?;
        Ok(())
    }

    /// Returns the database file size in bytes.
    ///
    /// # Errors
    ///
    /// Returns an error when SQLite cannot execute the PRAGMA queries.
    pub fn database_size_bytes(&self) -> rusqlite::Result<i64> {
        let page_count: i64 =
            self.connection
                .query_row("SELECT page_count FROM pragma_page_count", [], |row| {
                    row.get(0)
                })?;
        let page_size: i64 =
            self.connection
                .query_row("SELECT page_size FROM pragma_page_size", [], |row| {
                    row.get(0)
                })?;
        Ok(page_count * page_size)
    }
}

fn wal_sidecar_path(database_path: &Path) -> PathBuf {
    let mut path = database_path.as_os_str().to_os_string();
    path.push("-wal");
    PathBuf::from(path)
}

fn sqlite_traffic_removed_error(operation: &str) -> StorageError {
    StorageError::Other(format!(
        "legacy SQLite traffic {operation} has been removed; use V2 traffic storage or ClickHouse"
    ))
}

impl StorageBackend for SqliteStorage {
    fn gateway(&self) -> StorageResult<Option<GatewayRecord>> {
        Self::gateway(self).map_err(Into::into)
    }

    fn save_gateway(
        &mut self,
        gateway_id: &str,
        name: &str,
        agent_version: &str,
        agent_token_hash: &[u8],
        now_ms: u64,
    ) -> StorageResult<bool> {
        Self::save_gateway(
            self,
            gateway_id,
            name,
            agent_version,
            agent_token_hash,
            now_ms,
        )
        .map_err(Into::into)
    }

    fn replace_stale_gateway(
        &mut self,
        gateway_id: &str,
        name: &str,
        agent_version: &str,
        agent_token_hash: &[u8],
        stale_before_ms: u64,
        now_ms: u64,
    ) -> StorageResult<bool> {
        Self::replace_stale_gateway(
            self,
            gateway_id,
            name,
            agent_version,
            agent_token_hash,
            stale_before_ms,
            now_ms,
        )
        .map_err(Into::into)
    }

    fn admin_exists(&self) -> StorageResult<bool> {
        Self::admin_exists(self).map_err(Into::into)
    }

    fn create_admin(
        &mut self,
        id: &str,
        username: &str,
        password_hash: &str,
        now_ms: u64,
    ) -> StorageResult<bool> {
        Self::create_admin(self, id, username, password_hash, now_ms).map_err(Into::into)
    }

    fn user_by_username(&self, username: &str) -> StorageResult<Option<UserRecord>> {
        Self::user_by_username(self, username).map_err(Into::into)
    }

    fn create_session(
        &mut self,
        user_id: &str,
        token_hash: &[u8],
        now_ms: u64,
        expires_at: u64,
    ) -> StorageResult<()> {
        Self::create_session(self, user_id, token_hash, now_ms, expires_at).map_err(Into::into)
    }

    fn session(&self, token_hash: &[u8], now_ms: u64) -> StorageResult<Option<SessionRecord>> {
        Self::session(self, token_hash, now_ms).map_err(Into::into)
    }

    fn delete_session(&mut self, token_hash: &[u8]) -> StorageResult<bool> {
        Self::delete_session(self, token_hash).map_err(Into::into)
    }

    fn persist_batch(
        &mut self,
        _batch: &TelemetryBatch,
        _received_at_ms: u64,
    ) -> StorageResult<PersistDisposition> {
        Err(sqlite_traffic_removed_error("persist_batch"))
    }

    fn persist_classified_batch(
        &mut self,
        _batch: &TelemetryBatch,
        _attributions: &[FlowAttribution],
        _device_identities: &[DeviceIdentityUpdate],
        _received_at_ms: u64,
    ) -> StorageResult<PersistDisposition> {
        Err(sqlite_traffic_removed_error("persist_classified_batch"))
    }

    fn device_evidence(
        &self,
        gateway_id: &str,
        mac: &[u8],
    ) -> StorageResult<Vec<DeviceEvidenceRecord>> {
        Self::device_evidence(self, gateway_id, mac).map_err(Into::into)
    }

    fn resolve_domain(
        &self,
        gateway_id: &str,
        client_ip: &[u8],
        answer_ip: &[u8],
        at_ms: u64,
    ) -> StorageResult<Option<String>> {
        Self::resolve_domain(self, gateway_id, client_ip, answer_ip, at_ms).map_err(Into::into)
    }

    fn resolve_recent_domain(
        &self,
        gateway_id: &str,
        client_ip: &[u8],
        answer_ip: &[u8],
        at_ms: u64,
        not_before_ms: u64,
    ) -> StorageResult<Option<(String, u64)>> {
        Self::resolve_recent_domain(self, gateway_id, client_ip, answer_ip, at_ms, not_before_ms)
            .map_err(Into::into)
    }

    fn resolve_recent_domains(
        &self,
        gateway_id: &str,
        lookups: &[RecentDomainLookup<'_>],
    ) -> StorageResult<Vec<Option<(String, u64)>>> {
        Self::resolve_recent_domains(self, gateway_id, lookups).map_err(Into::into)
    }

    fn query_total_traffic(&self, _from_ms: u64, _to_ms: u64) -> StorageResult<Vec<TrafficTotal>> {
        Err(sqlite_traffic_removed_error("query_total_traffic"))
    }

    fn roll_up_hour_and_day(&mut self, _now_ms: u64) -> StorageResult<()> {
        Err(sqlite_traffic_removed_error("roll_up_hour_and_day"))
    }

    fn run_retention(&mut self, _now_ms: u64, _policy: RetentionPolicy) -> StorageResult<()> {
        Err(sqlite_traffic_removed_error("run_retention"))
    }

    fn load_retention_policy(&self) -> StorageResult<RetentionPolicy> {
        Self::load_retention_policy(self).map_err(Into::into)
    }

    fn save_retention_policy(
        &mut self,
        policy: &RetentionPolicy,
        now_ms: u64,
    ) -> StorageResult<()> {
        Self::save_retention_policy(self, policy, now_ms).map_err(Into::into)
    }

    fn active_flow_count(&self) -> StorageResult<i64> {
        Err(sqlite_traffic_removed_error("active_flow_count"))
    }

    fn unknown_ratio(&self, _since_ms: u64) -> StorageResult<f64> {
        Err(sqlite_traffic_removed_error("unknown_ratio"))
    }

    fn database_size_bytes(&self) -> StorageResult<i64> {
        Self::database_size_bytes(self).map_err(Into::into)
    }

    fn backend_name(&self) -> &'static str {
        "sqlite"
    }
}

/// Unified storage wrapper switching between SQLite control-plane and `ClickHouse` backends.
#[derive(Debug)]
pub enum Storage {
    Sqlite(SqliteStorage),
    ClickHouse(ClickHouseStorage),
}

#[allow(clippy::missing_errors_doc, clippy::missing_panics_doc)]
impl Storage {
    /// Returns the file path when this backend is a file-backed SQLite database.
    pub fn database_file_path(&self) -> Option<PathBuf> {
        match self {
            Self::Sqlite(storage) => storage.database_file_path(),
            Self::ClickHouse(_) => None,
        }
    }

    /// Opens an independent WAL reader without migrations.
    /// In-memory databases keep using the owning connection.
    pub fn query_reader(&self) -> StorageResult<Option<Self>> {
        match self {
            Self::Sqlite(storage) => storage
                .independent_connection(true)
                .map(|reader| reader.map(Self::Sqlite)),
            Self::ClickHouse(storage) => Ok(Some(Self::ClickHouse(storage.query_reader()))),
        }
    }

    /// Applies late DPI metadata without inserting telemetry or changing counters.
    ///
    /// # Errors
    /// Returns backend errors while updating existing sessions.
    pub fn reclassify_flow(
        &mut self,
        gateway: &str,
        flow: &FlowDelta,
        attribution: &FlowAttribution,
    ) -> StorageResult<()> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| {
                u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
            });
        self.reclassify_flow_at(gateway, flow, attribution, now)
    }

    /// Applies late classification using collector receipt time for the bounded
    /// correction window, independently of device packet timestamps.
    pub fn reclassify_flow_at(
        &mut self,
        gateway: &str,
        flow: &FlowDelta,
        attribution: &FlowAttribution,
        _received_at_ms: u64,
    ) -> StorageResult<()> {
        match self {
            Self::ClickHouse(storage) => storage.reclassify_flow(gateway, flow, attribution),
            Self::Sqlite(_) => Err(sqlite_traffic_removed_error("reclassify_flow")),
        }
    }

    #[must_use]
    pub fn sqlite(storage: SqliteStorage) -> Self {
        Self::Sqlite(storage)
    }

    #[must_use]
    pub fn clickhouse(storage: ClickHouseStorage) -> Self {
        Self::ClickHouse(storage)
    }

    #[must_use]
    pub fn sqlite_connection(&self) -> Option<&Connection> {
        match self {
            Self::Sqlite(s) => Some(s.connection()),
            Self::ClickHouse(_) => None,
        }
    }

    #[must_use]
    pub fn clickhouse_storage(&self) -> Option<&ClickHouseStorage> {
        match self {
            Self::Sqlite(_) => None,
            Self::ClickHouse(c) => Some(c),
        }
    }

    pub fn clickhouse_storage_mut(&mut self) -> Option<&mut ClickHouseStorage> {
        match self {
            Self::Sqlite(_) => None,
            Self::ClickHouse(c) => Some(c),
        }
    }

    #[must_use]
    pub fn connection(&self) -> &Connection {
        match self {
            Self::Sqlite(s) => s.connection(),
            Self::ClickHouse(_) => panic!("connection() called on ClickHouse storage backend"),
        }
    }

    pub fn gateway(&self) -> StorageResult<Option<GatewayRecord>> {
        StorageBackend::gateway(self)
    }

    pub fn save_gateway(
        &mut self,
        gateway_id: &str,
        name: &str,
        agent_version: &str,
        agent_token_hash: &[u8],
        now_ms: u64,
    ) -> StorageResult<bool> {
        StorageBackend::save_gateway(
            self,
            gateway_id,
            name,
            agent_version,
            agent_token_hash,
            now_ms,
        )
    }

    pub fn replace_stale_gateway(
        &mut self,
        gateway_id: &str,
        name: &str,
        agent_version: &str,
        agent_token_hash: &[u8],
        stale_before_ms: u64,
        now_ms: u64,
    ) -> StorageResult<bool> {
        StorageBackend::replace_stale_gateway(
            self,
            gateway_id,
            name,
            agent_version,
            agent_token_hash,
            stale_before_ms,
            now_ms,
        )
    }

    pub fn admin_exists(&self) -> StorageResult<bool> {
        StorageBackend::admin_exists(self)
    }

    pub fn create_admin(
        &mut self,
        id: &str,
        username: &str,
        password_hash: &str,
        now_ms: u64,
    ) -> StorageResult<bool> {
        StorageBackend::create_admin(self, id, username, password_hash, now_ms)
    }

    pub fn user_by_username(&self, username: &str) -> StorageResult<Option<UserRecord>> {
        StorageBackend::user_by_username(self, username)
    }

    pub fn create_session(
        &mut self,
        user_id: &str,
        token_hash: &[u8],
        now_ms: u64,
        expires_at: u64,
    ) -> StorageResult<()> {
        StorageBackend::create_session(self, user_id, token_hash, now_ms, expires_at)
    }

    pub fn session(&self, token_hash: &[u8], now_ms: u64) -> StorageResult<Option<SessionRecord>> {
        StorageBackend::session(self, token_hash, now_ms)
    }

    pub fn delete_session(&mut self, token_hash: &[u8]) -> StorageResult<bool> {
        StorageBackend::delete_session(self, token_hash)
    }

    pub fn persist_batch(
        &mut self,
        batch: &TelemetryBatch,
        received_at_ms: u64,
    ) -> StorageResult<PersistDisposition> {
        StorageBackend::persist_batch(self, batch, received_at_ms)
    }

    pub fn persist_classified_batch(
        &mut self,
        batch: &TelemetryBatch,
        attributions: &[FlowAttribution],
        device_identities: &[DeviceIdentityUpdate],
        received_at_ms: u64,
    ) -> StorageResult<PersistDisposition> {
        StorageBackend::persist_classified_batch(
            self,
            batch,
            attributions,
            device_identities,
            received_at_ms,
        )
    }

    pub fn device_evidence(
        &self,
        gateway_id: &str,
        mac: &[u8],
    ) -> StorageResult<Vec<DeviceEvidenceRecord>> {
        StorageBackend::device_evidence(self, gateway_id, mac)
    }

    pub fn resolve_domain(
        &self,
        gateway_id: &str,
        client_ip: &[u8],
        answer_ip: &[u8],
        at_ms: u64,
    ) -> StorageResult<Option<String>> {
        StorageBackend::resolve_domain(self, gateway_id, client_ip, answer_ip, at_ms)
    }

    pub fn resolve_recent_domain(
        &self,
        gateway_id: &str,
        client_ip: &[u8],
        answer_ip: &[u8],
        at_ms: u64,
        not_before_ms: u64,
    ) -> StorageResult<Option<(String, u64)>> {
        StorageBackend::resolve_recent_domain(
            self,
            gateway_id,
            client_ip,
            answer_ip,
            at_ms,
            not_before_ms,
        )
    }

    pub fn resolve_recent_domains(
        &self,
        gateway_id: &str,
        lookups: &[RecentDomainLookup<'_>],
    ) -> StorageResult<Vec<Option<(String, u64)>>> {
        StorageBackend::resolve_recent_domains(self, gateway_id, lookups)
    }

    pub fn query_total_traffic(
        &self,
        from_ms: u64,
        to_ms: u64,
    ) -> StorageResult<Vec<TrafficTotal>> {
        StorageBackend::query_total_traffic(self, from_ms, to_ms)
    }

    pub fn roll_up_hour_and_day(&mut self, now_ms: u64) -> StorageResult<()> {
        StorageBackend::roll_up_hour_and_day(self, now_ms)
    }

    pub fn run_retention(&mut self, now_ms: u64, policy: RetentionPolicy) -> StorageResult<()> {
        StorageBackend::run_retention(self, now_ms, policy)
    }

    pub fn load_retention_policy(&self) -> StorageResult<RetentionPolicy> {
        StorageBackend::load_retention_policy(self)
    }

    pub fn save_retention_policy(
        &mut self,
        policy: &RetentionPolicy,
        now_ms: u64,
    ) -> StorageResult<()> {
        StorageBackend::save_retention_policy(self, policy, now_ms)
    }

    pub fn active_flow_count(&self) -> StorageResult<i64> {
        StorageBackend::active_flow_count(self)
    }

    pub fn unknown_ratio(&self, since_ms: u64) -> StorageResult<f64> {
        StorageBackend::unknown_ratio(self, since_ms)
    }

    pub fn database_size_bytes(&self) -> StorageResult<i64> {
        StorageBackend::database_size_bytes(self)
    }

    pub fn backend_name(&self) -> &'static str {
        StorageBackend::backend_name(self)
    }

    /// Updates client editable attributes (display_name, device_type).
    ///
    /// # Errors
    ///
    /// Returns `StorageError` if the update query or mutation fails.
    pub fn update_client(
        &self,
        id: i64,
        display_name: Option<Option<&str>>,
        device_type: Option<Option<&str>>,
    ) -> StorageResult<bool> {
        match self {
            Self::Sqlite(s) => s
                .update_client(id, display_name, device_type)
                .map_err(Into::into),
            Self::ClickHouse(c) => c.update_client(id, display_name, device_type),
        }
    }
}

impl StorageBackend for Storage {
    fn gateway(&self) -> StorageResult<Option<GatewayRecord>> {
        match self {
            Self::Sqlite(s) => StorageBackend::gateway(s),
            Self::ClickHouse(c) => StorageBackend::gateway(c),
        }
    }

    fn save_gateway(
        &mut self,
        gateway_id: &str,
        name: &str,
        agent_version: &str,
        agent_token_hash: &[u8],
        now_ms: u64,
    ) -> StorageResult<bool> {
        match self {
            Self::Sqlite(s) => StorageBackend::save_gateway(
                s,
                gateway_id,
                name,
                agent_version,
                agent_token_hash,
                now_ms,
            ),
            Self::ClickHouse(c) => StorageBackend::save_gateway(
                c,
                gateway_id,
                name,
                agent_version,
                agent_token_hash,
                now_ms,
            ),
        }
    }

    fn replace_stale_gateway(
        &mut self,
        gateway_id: &str,
        name: &str,
        agent_version: &str,
        agent_token_hash: &[u8],
        stale_before_ms: u64,
        now_ms: u64,
    ) -> StorageResult<bool> {
        match self {
            Self::Sqlite(s) => StorageBackend::replace_stale_gateway(
                s,
                gateway_id,
                name,
                agent_version,
                agent_token_hash,
                stale_before_ms,
                now_ms,
            ),
            Self::ClickHouse(c) => StorageBackend::replace_stale_gateway(
                c,
                gateway_id,
                name,
                agent_version,
                agent_token_hash,
                stale_before_ms,
                now_ms,
            ),
        }
    }

    fn admin_exists(&self) -> StorageResult<bool> {
        match self {
            Self::Sqlite(s) => StorageBackend::admin_exists(s),
            Self::ClickHouse(c) => StorageBackend::admin_exists(c),
        }
    }

    fn create_admin(
        &mut self,
        id: &str,
        username: &str,
        password_hash: &str,
        now_ms: u64,
    ) -> StorageResult<bool> {
        match self {
            Self::Sqlite(s) => StorageBackend::create_admin(s, id, username, password_hash, now_ms),
            Self::ClickHouse(c) => {
                StorageBackend::create_admin(c, id, username, password_hash, now_ms)
            }
        }
    }

    fn user_by_username(&self, username: &str) -> StorageResult<Option<UserRecord>> {
        match self {
            Self::Sqlite(s) => StorageBackend::user_by_username(s, username),
            Self::ClickHouse(c) => StorageBackend::user_by_username(c, username),
        }
    }

    fn create_session(
        &mut self,
        user_id: &str,
        token_hash: &[u8],
        now_ms: u64,
        expires_at: u64,
    ) -> StorageResult<()> {
        match self {
            Self::Sqlite(s) => {
                StorageBackend::create_session(s, user_id, token_hash, now_ms, expires_at)
            }
            Self::ClickHouse(c) => {
                StorageBackend::create_session(c, user_id, token_hash, now_ms, expires_at)
            }
        }
    }

    fn session(&self, token_hash: &[u8], now_ms: u64) -> StorageResult<Option<SessionRecord>> {
        match self {
            Self::Sqlite(s) => StorageBackend::session(s, token_hash, now_ms),
            Self::ClickHouse(c) => StorageBackend::session(c, token_hash, now_ms),
        }
    }

    fn delete_session(&mut self, token_hash: &[u8]) -> StorageResult<bool> {
        match self {
            Self::Sqlite(s) => StorageBackend::delete_session(s, token_hash),
            Self::ClickHouse(c) => StorageBackend::delete_session(c, token_hash),
        }
    }

    fn persist_batch(
        &mut self,
        batch: &TelemetryBatch,
        received_at_ms: u64,
    ) -> StorageResult<PersistDisposition> {
        match self {
            Self::Sqlite(s) => StorageBackend::persist_batch(s, batch, received_at_ms),
            Self::ClickHouse(c) => StorageBackend::persist_batch(c, batch, received_at_ms),
        }
    }

    fn persist_classified_batch(
        &mut self,
        batch: &TelemetryBatch,
        attributions: &[FlowAttribution],
        device_identities: &[DeviceIdentityUpdate],
        received_at_ms: u64,
    ) -> StorageResult<PersistDisposition> {
        match self {
            Self::Sqlite(s) => StorageBackend::persist_classified_batch(
                s,
                batch,
                attributions,
                device_identities,
                received_at_ms,
            ),
            Self::ClickHouse(c) => StorageBackend::persist_classified_batch(
                c,
                batch,
                attributions,
                device_identities,
                received_at_ms,
            ),
        }
    }

    fn device_evidence(
        &self,
        gateway_id: &str,
        mac: &[u8],
    ) -> StorageResult<Vec<DeviceEvidenceRecord>> {
        match self {
            Self::Sqlite(s) => StorageBackend::device_evidence(s, gateway_id, mac),
            Self::ClickHouse(c) => StorageBackend::device_evidence(c, gateway_id, mac),
        }
    }

    fn resolve_domain(
        &self,
        gateway_id: &str,
        client_ip: &[u8],
        answer_ip: &[u8],
        at_ms: u64,
    ) -> StorageResult<Option<String>> {
        match self {
            Self::Sqlite(s) => {
                StorageBackend::resolve_domain(s, gateway_id, client_ip, answer_ip, at_ms)
            }
            Self::ClickHouse(c) => {
                StorageBackend::resolve_domain(c, gateway_id, client_ip, answer_ip, at_ms)
            }
        }
    }

    fn resolve_recent_domain(
        &self,
        gateway_id: &str,
        client_ip: &[u8],
        answer_ip: &[u8],
        at_ms: u64,
        not_before_ms: u64,
    ) -> StorageResult<Option<(String, u64)>> {
        match self {
            Self::Sqlite(s) => StorageBackend::resolve_recent_domain(
                s,
                gateway_id,
                client_ip,
                answer_ip,
                at_ms,
                not_before_ms,
            ),
            Self::ClickHouse(c) => StorageBackend::resolve_recent_domain(
                c,
                gateway_id,
                client_ip,
                answer_ip,
                at_ms,
                not_before_ms,
            ),
        }
    }

    fn resolve_recent_domains(
        &self,
        gateway_id: &str,
        lookups: &[RecentDomainLookup<'_>],
    ) -> StorageResult<Vec<Option<(String, u64)>>> {
        match self {
            Self::Sqlite(storage) => {
                StorageBackend::resolve_recent_domains(storage, gateway_id, lookups)
            }
            Self::ClickHouse(storage) => {
                StorageBackend::resolve_recent_domains(storage, gateway_id, lookups)
            }
        }
    }

    fn query_total_traffic(&self, from_ms: u64, to_ms: u64) -> StorageResult<Vec<TrafficTotal>> {
        match self {
            Self::Sqlite(s) => StorageBackend::query_total_traffic(s, from_ms, to_ms),
            Self::ClickHouse(c) => StorageBackend::query_total_traffic(c, from_ms, to_ms),
        }
    }

    fn roll_up_hour_and_day(&mut self, now_ms: u64) -> StorageResult<()> {
        match self {
            Self::Sqlite(s) => StorageBackend::roll_up_hour_and_day(s, now_ms),
            Self::ClickHouse(c) => StorageBackend::roll_up_hour_and_day(c, now_ms),
        }
    }

    fn run_retention(&mut self, now_ms: u64, policy: RetentionPolicy) -> StorageResult<()> {
        match self {
            Self::Sqlite(s) => StorageBackend::run_retention(s, now_ms, policy),
            Self::ClickHouse(c) => StorageBackend::run_retention(c, now_ms, policy),
        }
    }

    fn load_retention_policy(&self) -> StorageResult<RetentionPolicy> {
        match self {
            Self::Sqlite(s) => StorageBackend::load_retention_policy(s),
            Self::ClickHouse(c) => StorageBackend::load_retention_policy(c),
        }
    }

    fn save_retention_policy(
        &mut self,
        policy: &RetentionPolicy,
        now_ms: u64,
    ) -> StorageResult<()> {
        match self {
            Self::Sqlite(s) => StorageBackend::save_retention_policy(s, policy, now_ms),
            Self::ClickHouse(c) => StorageBackend::save_retention_policy(c, policy, now_ms),
        }
    }

    fn active_flow_count(&self) -> StorageResult<i64> {
        match self {
            Self::Sqlite(s) => StorageBackend::active_flow_count(s),
            Self::ClickHouse(c) => StorageBackend::active_flow_count(c),
        }
    }

    fn unknown_ratio(&self, since_ms: u64) -> StorageResult<f64> {
        match self {
            Self::Sqlite(s) => StorageBackend::unknown_ratio(s, since_ms),
            Self::ClickHouse(c) => StorageBackend::unknown_ratio(c, since_ms),
        }
    }

    fn database_size_bytes(&self) -> StorageResult<i64> {
        match self {
            Self::Sqlite(s) => StorageBackend::database_size_bytes(s),
            Self::ClickHouse(c) => StorageBackend::database_size_bytes(c),
        }
    }

    fn backend_name(&self) -> &'static str {
        match self {
            Self::Sqlite(s) => StorageBackend::backend_name(s),
            Self::ClickHouse(c) => StorageBackend::backend_name(c),
        }
    }
}

fn stage_active_flows(
    active: &HashMap<FlowKey, ActiveFlow>,
    batch: &TelemetryBatch,
) -> HashMap<FlowKey, ActiveFlow> {
    let mut staged = HashMap::new();
    for flow in &batch.flows {
        let key = FlowKey::from_batch(&batch.gateway_id, flow);
        if let std::collections::hash_map::Entry::Vacant(entry) = staged.entry(key)
            && let Some(current) = active.get(entry.key())
        {
            entry.insert(current.clone());
        }
    }
    staged
}

fn commit_active_flows(
    active: &mut HashMap<FlowKey, ActiveFlow>,
    batch: &TelemetryBatch,
    staged: HashMap<FlowKey, ActiveFlow>,
) {
    // An End can remove a staged entry, so publish deletions as well as updates.
    for flow in &batch.flows {
        active.remove(&FlowKey::from_batch(&batch.gateway_id, flow));
    }
    active.extend(staged);
}

#[cfg(any(test, feature = "storage-v2"))]
fn record_ingest_batch(
    tx: &Transaction<'_>,
    batch: &TelemetryBatch,
    sequence: i64,
    received_at: i64,
) -> rusqlite::Result<bool> {
    Ok(tx
        .prepare_cached(
            "INSERT OR IGNORE INTO ingest_batches(gateway_id, boot_id, sequence, received_at)
         VALUES (?1, ?2, ?3, ?4)",
        )?
        .execute(params![
            batch.gateway_id,
            batch.boot_id,
            sequence,
            received_at
        ])?
        != 0)
}

#[cfg(any(test, feature = "storage-v2"))]
fn persist_batch_metadata(
    tx: &Transaction<'_>,
    batch: &TelemetryBatch,
    attributions: &[FlowAttribution],
    device_identities: &[DeviceIdentityUpdate],
    received_at: i64,
    cleanup_due: bool,
) -> rusqlite::Result<()> {
    update_gateway(tx, batch, received_at)?;
    persist_devices(tx, batch, device_identities)?;
    if cleanup_due {
        expire_endpoint_evidence(tx, received_at)?;
    }
    persist_self_host_endpoint_evidence(tx, batch, attributions)?;
    persist_dns(tx, batch)
}

#[cfg(any(test, feature = "storage-v2"))]
fn update_gateway(tx: &Transaction<'_>, batch: &TelemetryBatch, now: i64) -> rusqlite::Result<()> {
    const GATEWAY_HEARTBEAT_INTERVAL_MS: i64 = 5_000;
    let health = batch.health.as_ref();
    tx.prepare_cached(
        "UPDATE gateways SET agent_version = ?2, kernel_version = ?3,
            openwrt_version = ?4, status = 'online', last_seen = ?5 WHERE id = ?1
         AND (status IS NOT 'online' OR agent_version IS NOT ?2
              OR kernel_version IS NOT ?3 OR openwrt_version IS NOT ?4
              OR last_seen <= ?5 - ?6)",
    )?
    .execute(params![
        batch.gateway_id,
        batch.agent_version,
        health.map_or("", |value| value.kernel_version.as_str()),
        health.map_or("", |value| value.openwrt_version.as_str()),
        now,
        GATEWAY_HEARTBEAT_INTERVAL_MS,
    ])?;
    Ok(())
}

#[cfg(any(test, feature = "storage-v2"))]
fn persist_devices(
    tx: &Transaction<'_>,
    batch: &TelemetryBatch,
    identities: &[DeviceIdentityUpdate],
) -> rusqlite::Result<()> {
    let mut identities_by_mac = HashMap::with_capacity(identities.len());
    for identity in identities {
        identities_by_mac
            .entry(identity.mac.as_slice())
            .or_insert(identity);
    }
    for device in &batch.device_observations {
        let seen = to_i64(device.last_seen_unix_ms);
        let identity = identities_by_mac.get(device.mac.as_slice()).copied();
        tx.prepare_cached(
            "INSERT INTO devices(
                gateway_id, mac, hostname, vendor, device_type, os_family, model,
                identity_confidence, vendor_confidence, device_type_confidence,
                os_confidence, model_confidence, private_mac,
                identity_evidence_json, first_seen, last_seen
             )
             VALUES (?1, ?2, NULLIF(?3, ''), ?4, ?5, ?6, ?7, COALESCE(?8, 'unknown'),
                     ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?15)
             ON CONFLICT(gateway_id, mac) DO UPDATE SET
               hostname = COALESCE(NULLIF(excluded.hostname, ''), devices.hostname),
               vendor = COALESCE(excluded.vendor, devices.vendor),
               device_type = COALESCE(excluded.device_type, devices.device_type),
               os_family = COALESCE(excluded.os_family, devices.os_family),
               model = COALESCE(excluded.model, devices.model),
               identity_confidence = excluded.identity_confidence,
               vendor_confidence = excluded.vendor_confidence,
               device_type_confidence = excluded.device_type_confidence,
               os_confidence = excluded.os_confidence,
               model_confidence = excluded.model_confidence,
               private_mac = excluded.private_mac,
               identity_evidence_json = excluded.identity_evidence_json,
               last_seen = MAX(devices.last_seen, excluded.last_seen)",
        )?
        .execute(params![
            batch.gateway_id,
            device.mac,
            device.hostname,
            identity.and_then(|value| value.vendor.as_deref()),
            identity.and_then(|value| value.device_type.as_deref()),
            identity.and_then(|value| value.os_family.as_deref()),
            identity.and_then(|value| value.model.as_deref()),
            identity.and_then(|value| value.confidence.as_deref()),
            identity.map_or(0.0, |value| value.vendor_confidence),
            identity.map_or(0.0, |value| value.device_type_confidence),
            identity.map_or(0.0, |value| value.os_confidence),
            identity.map_or(0.0, |value| value.model_confidence),
            identity.is_some_and(|value| value.private_mac),
            identity.map_or("[]", |value| value.evidence_json.as_str()),
            seen,
        ])?;
        let device_id: i64 = tx
            .prepare_cached("SELECT id FROM devices WHERE gateway_id = ?1 AND mac = ?2")?
            .query_row(params![batch.gateway_id, device.mac], |row| row.get(0))?;
        if let Some(ip_version) = ip_version(&device.ip) {
            tx.prepare_cached(
                "INSERT INTO device_addresses(device_id, ip, ip_version, first_seen, last_seen)
                 VALUES (?1, ?2, ?3, ?4, ?4)
                 ON CONFLICT(device_id, ip) DO UPDATE SET
                   last_seen = MAX(device_addresses.last_seen, excluded.last_seen)",
            )?
            .execute(params![device_id, device.ip, ip_version, seen])?;
        }
    }
    for identity in identities {
        persist_device_evidence(tx, &batch.gateway_id, &identity.mac, &identity.evidence)?;
    }
    Ok(())
}

#[cfg(any(test, feature = "storage-v2"))]
fn expire_endpoint_evidence(tx: &Transaction<'_>, now: i64) -> rusqlite::Result<()> {
    tx.prepare_cached("DELETE FROM self_host_endpoint_evidence WHERE expires_at <= ?1")?
        .execute([now])?;
    tx.prepare_cached(
        "UPDATE device_addresses SET application_id=NULL, application_confidence=0,
            application_source=NULL, application_last_seen=NULL
         WHERE application_id IS NOT NULL
           AND NOT EXISTS (
             SELECT 1 FROM devices d JOIN self_host_endpoint_evidence e
               ON e.gateway_id=d.gateway_id AND e.ip=device_addresses.ip
             WHERE d.id=device_addresses.device_id)",
    )?
    .execute([])?;
    Ok(())
}

#[cfg(any(test, feature = "storage-v2"))]
fn persist_self_host_endpoint_evidence(
    tx: &Transaction<'_>,
    batch: &TelemetryBatch,
    attributions: &[FlowAttribution],
) -> rusqlite::Result<()> {
    const EVIDENCE_TTL_MS: i64 = 24 * 60 * 60 * 1_000;
    let newest = batch
        .flows
        .iter()
        .map(|flow| to_i64(flow.last_seen_unix_ms))
        .max()
        .unwrap_or_else(|| to_i64(batch.sent_at));
    let mut affected = HashSet::<Vec<u8>>::new();
    for (index, flow) in batch.flows.iter().enumerate() {
        let Some(attribution) = attributions.get(index) else {
            continue;
        };
        if attribution_evidence_type(attribution, "self_host_shared_ip") {
            tx.prepare_cached(
                "DELETE FROM self_host_endpoint_evidence WHERE gateway_id=?1 AND ip=?2",
            )?
            .execute(params![batch.gateway_id, flow.remote_ip])?;
            affected.insert(flow.remote_ip.clone());
            continue;
        }
        if attribution.application_id == "unknown"
            || attribution.application_confidence < 0.9
            || matches!(flow.remote_port, 80 | 443)
            || !attribution_evidence_type(attribution, "self_host_application")
        {
            continue;
        }
        let observed_at = to_i64(flow.last_seen_unix_ms.max(batch.sent_at));
        let source = if attribution_evidence_type(attribution, "service_binding") {
            "service_binding"
        } else {
            "classifier"
        };
        tx.prepare_cached(
            "INSERT INTO self_host_endpoint_evidence(
                gateway_id, ip, protocol, port, application_id, confidence,
                source, last_seen, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(gateway_id, ip, protocol, port, application_id) DO UPDATE SET
               confidence = MAX(self_host_endpoint_evidence.confidence, excluded.confidence),
               source = excluded.source,
               last_seen = MAX(self_host_endpoint_evidence.last_seen, excluded.last_seen),
               expires_at = MAX(self_host_endpoint_evidence.expires_at, excluded.expires_at)",
        )?
        .execute(params![
            batch.gateway_id,
            flow.remote_ip,
            flow.protocol,
            flow.remote_port,
            attribution.application_id,
            attribution.application_confidence,
            source,
            observed_at,
            observed_at.saturating_add(EVIDENCE_TTL_MS),
        ])?;
        affected.insert(flow.remote_ip.clone());
    }
    refresh_self_host_addresses(tx, &batch.gateway_id, newest, affected)
}

#[cfg(any(test, feature = "storage-v2"))]
fn refresh_self_host_addresses(
    tx: &Transaction<'_>,
    gateway_id: &str,
    newest: i64,
    affected: HashSet<Vec<u8>>,
) -> rusqlite::Result<()> {
    for ip in affected {
        let application_count: i64 = tx
            .prepare_cached(
                "SELECT COUNT(DISTINCT application_id) FROM self_host_endpoint_evidence
             WHERE gateway_id = ?1 AND ip = ?2 AND expires_at > ?3",
            )?
            .query_row(params![gateway_id, ip, newest], |row| row.get(0))?;
        if application_count == 1 {
            let (application_id, confidence, source, last_seen): (String, f64, String, i64) = tx
                .prepare_cached(
                    "SELECT application_id, MAX(confidence), MIN(source), MAX(last_seen)
                     FROM self_host_endpoint_evidence
                     WHERE gateway_id = ?1 AND ip = ?2 AND expires_at > ?3
                     GROUP BY application_id",
                )?
                .query_row(params![gateway_id, ip, newest], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
                })?;
            tx.prepare_cached(
                "UPDATE device_addresses SET application_id=?1, application_confidence=?2,
                    application_source=?3, application_last_seen=?4
                 WHERE ip=?5 AND device_id IN (SELECT id FROM devices WHERE gateway_id=?6)",
            )?
            .execute(params![
                application_id,
                confidence,
                source,
                last_seen,
                ip,
                gateway_id
            ])?;
        } else {
            tx.prepare_cached(
                "UPDATE device_addresses SET application_id=NULL, application_confidence=0,
                    application_source=NULL, application_last_seen=NULL
                 WHERE ip=?1 AND device_id IN (SELECT id FROM devices WHERE gateway_id=?2)",
            )?
            .execute(params![ip, gateway_id])?;
        }
    }
    Ok(())
}

fn attribution_evidence_type(attribution: &FlowAttribution, evidence_type: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(&attribution.evidence_json)
        .ok()
        .and_then(|value| value.as_array().cloned())
        .is_some_and(|items| {
            items.iter().any(|item| {
                item.get("type").and_then(serde_json::Value::as_str) == Some(evidence_type)
            })
        })
}

#[cfg(any(test, feature = "storage-v2"))]
fn persist_device_evidence(
    tx: &Transaction<'_>,
    gateway_id: &str,
    mac: &[u8],
    evidence: &[DeviceEvidenceUpdate],
) -> rusqlite::Result<()> {
    for item in evidence {
        let observed_at = to_i64(item.observed_at);
        tx.prepare_cached(
            "INSERT INTO device_evidence(
                gateway_id, mac, source, field, value, confidence,
                first_seen, last_seen, hit_count, metadata_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, 1, ?8)
             ON CONFLICT(gateway_id, mac, source, field, value) DO UPDATE SET
               confidence = MAX(device_evidence.confidence, excluded.confidence),
               first_seen = MIN(device_evidence.first_seen, excluded.first_seen),
               last_seen = MAX(device_evidence.last_seen, excluded.last_seen),
               hit_count = device_evidence.hit_count + 1,
               metadata_json = CASE
                 WHEN excluded.metadata_json <> '{}' THEN excluded.metadata_json
                 ELSE device_evidence.metadata_json
               END",
        )?
        .execute(params![
            gateway_id,
            mac,
            item.source,
            item.field,
            item.value,
            item.confidence.clamp(0.0, 1.0),
            observed_at,
            item.metadata_json,
        ])?;
    }
    Ok(())
}

#[cfg(any(test, feature = "storage-v2"))]
fn persist_dns(tx: &Transaction<'_>, batch: &TelemetryBatch) -> rusqlite::Result<()> {
    if batch.dns_observations.is_empty() {
        return Ok(());
    }
    let mut insert = tx.prepare_cached(
        "INSERT INTO dns_observations(
            gateway_id, client_ip, domain, answer_ip, record_type, ttl,
            observed_at, expires_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
    )?;
    for observation in &batch.dns_observations {
        let observed_at = to_i64(observation.observed_at_unix_ms);
        let ttl_ms = i64::from(observation.ttl_seconds).saturating_mul(1_000);
        insert.execute(params![
            batch.gateway_id,
            observation.client_ip,
            observation.domain,
            observation.answer_ip,
            observation.record_type,
            observation.ttl_seconds,
            observed_at,
            observed_at.saturating_add(ttl_ms),
        ])?;
    }
    Ok(())
}

#[cfg(any(test, feature = "storage-v2"))]
fn ip_version(ip: &[u8]) -> Option<i64> {
    match ip.len() {
        4 => Some(4),
        16 => Some(6),
        _ => None,
    }
}

fn to_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct FlowKey {
    gateway_id: String,
    ip_version: i64,
    protocol: i64,
    client_ip: Vec<u8>,
    client_port: i64,
    remote_ip: Vec<u8>,
    remote_port: i64,
    direction: i64,
}

impl FlowKey {
    fn from_batch(gateway_id: &str, flow: &FlowDelta) -> Self {
        Self {
            gateway_id: gateway_id.to_owned(),
            ip_version: i64::from(flow.ip_version),
            protocol: i64::from(flow.protocol),
            client_ip: flow.client_ip.clone(),
            client_port: i64::from(flow.client_port),
            remote_ip: flow.remote_ip.clone(),
            remote_port: i64::from(flow.remote_port),
            direction: i64::from(flow.direction),
        }
    }

    fn id(&self) -> String {
        format!(
            "{}:{}:{}:{:x?}:{}:{:x?}:{}:{}",
            self.gateway_id,
            self.ip_version,
            self.protocol,
            self.client_ip,
            self.client_port,
            self.remote_ip,
            self.remote_port,
            self.direction
        )
    }

    fn session_id(&self, started_at: i64) -> String {
        format!("{}:{started_at}", self.id())
    }
}

#[derive(Clone, Debug)]
struct ActiveFlow {
    // Most IDs are derivable from the flow key and start time; retain an
    // override only for historical rows that used a non-canonical ID.
    session_id_override: Option<Box<str>>,
    client_mac: Vec<u8>,
    device_id: Option<i64>,
    upload_bytes: i64,
    download_bytes: i64,
    packets: i64,
    started_at: i64,
    last_seen_at: i64,
    checkpointed_at: i64,
    last_received_at: i64,
    // Unknown classifications are common. Share the canonical default across
    // cache entries and detach only when attribution receives new evidence.
    attribution: Arc<FlowAttribution>,
    scope: i64,
    path_type: i64,
    nat: i64,
    source_segment: String,
    destination_segment: String,
}

impl ActiveFlow {
    fn attribution_mut(&mut self) -> &mut FlowAttribution {
        Arc::make_mut(&mut self.attribution)
    }

    fn merge_attribution(&mut self, incoming: &FlowAttribution) -> bool {
        if Arc::ptr_eq(&self.attribution, default_active_attribution()) && incoming.is_default() {
            false
        } else {
            self.attribution_mut().merge(incoming)
        }
    }

    fn session_id<'a>(&'a self, key: &'a FlowKey) -> Cow<'a, str> {
        self.session_id_override.as_deref().map_or_else(
            || Cow::Owned(key.session_id(self.started_at)),
            Cow::Borrowed,
        )
    }

    fn new(
        _key: &FlowKey,
        flow: &FlowDelta,
        attribution: FlowAttribution,
        received_at: i64,
    ) -> Self {
        let observed_started_at = to_i64(flow.first_seen_unix_ms);
        let started_at = if observed_started_at == 0 {
            received_at
        } else {
            observed_started_at
        };
        let last_seen_at = if flow_has_traffic(flow) {
            to_i64(flow.last_seen_unix_ms).max(started_at)
        } else {
            0
        };
        Self {
            session_id_override: None,
            client_mac: flow.client_mac.clone(),
            device_id: None,
            upload_bytes: 0,
            download_bytes: 0,
            packets: 0,
            started_at,
            last_seen_at,
            checkpointed_at: started_at,
            last_received_at: received_at,
            attribution: shared_active_attribution(attribution),
            scope: i64::from(flow.scope),
            path_type: i64::from(flow.path_type),
            nat: i64::from(flow.nat),
            source_segment: flow.source_segment.clone(),
            destination_segment: flow.destination_segment.clone(),
        }
    }

    fn add(&mut self, flow: &FlowDelta, attribution: &FlowAttribution, received_at: i64) -> bool {
        self.last_received_at = self.last_received_at.max(received_at);
        if self.client_mac.is_empty() && !flow.client_mac.is_empty() {
            self.client_mac.clone_from(&flow.client_mac);
        }
        self.upload_bytes = self.upload_bytes.saturating_add(to_i64(flow.upload_bytes));
        self.download_bytes = self
            .download_bytes
            .saturating_add(to_i64(flow.download_bytes));
        self.packets = self.packets.saturating_add(to_i64(flow.packets));
        if flow_has_traffic(flow) {
            self.last_seen_at = self.last_seen_at.max(to_i64(flow.last_seen_unix_ms));
        }
        self.scope = i64::from(flow.scope);
        self.path_type = i64::from(flow.path_type);
        self.nat = i64::from(flow.nat);
        self.source_segment.clone_from(&flow.source_segment);
        self.destination_segment
            .clone_from(&flow.destination_segment);
        self.merge_attribution(attribution)
    }
}

pub(crate) fn flow_has_traffic(flow: &FlowDelta) -> bool {
    flow.upload_bytes > 0 || flow.download_bytes > 0 || flow.packets > 0
}

pub(crate) fn flow_lifecycle_end_at(flow: &FlowDelta, received_at: i64) -> i64 {
    let observed_at = to_i64(flow.last_seen_unix_ms);
    if observed_at > 0 {
        observed_at
    } else {
        received_at
    }
}

#[cfg(test)]
mod tests;

fn sample_matches(key: &FlowKey, current: &ActiveFlow, gateway: &str, flow: &FlowDelta) -> bool {
    key.gateway_id == gateway
        && key.ip_version == i64::from(flow.ip_version)
        && key.protocol == i64::from(flow.protocol)
        && key.client_ip == flow.client_ip
        && key.client_port == i64::from(flow.client_port)
        && key.remote_ip == flow.remote_ip
        && key.remote_port == i64::from(flow.remote_port)
        && current.started_at <= to_i64(flow.last_seen_unix_ms.saturating_add(1))
        && current.last_seen_at >= to_i64(flow.first_seen_unix_ms.saturating_sub(1))
}

// Late DPI must not erase the independently established DNS/application identity.
fn apply_late_protocol(current: &mut FlowAttribution, incoming: &FlowAttribution) {
    // Legacy ClickHouse protocol rewrite. SQLite uses the transactional,
    // dimension-aware path in attribution::reclassify_sqlite instead.
    current.protocol_id.clone_from(&incoming.protocol_id);
    current.protocol_confidence = incoming.protocol_confidence;
    if incoming.application_id != "unknown"
        && incoming.application_confidence >= current.application_confidence
    {
        current
            .organization_id
            .clone_from(&incoming.organization_id);
        current.organization_confidence = incoming.organization_confidence;
        current.application_id.clone_from(&incoming.application_id);
        current.application_confidence = incoming.application_confidence;
    }
    if incoming.category_id != "unknown" {
        current.category_id.clone_from(&incoming.category_id);
    }
    if incoming.traffic_role != "unknown" {
        current.traffic_role.clone_from(&incoming.traffic_role);
    }
    if incoming.domain.is_some() {
        current.domain.clone_from(&incoming.domain);
    }
    current.confidence = current.confidence.max(incoming.confidence);
    current.reason.clone_from(&incoming.reason);
    current.evidence_json.clone_from(&incoming.evidence_json);
}
