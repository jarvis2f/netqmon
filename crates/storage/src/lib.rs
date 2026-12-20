//! SQLite control-plane, journal/Parquet traffic engine, and ClickHouse persistence for netqmon.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use netqmon_protocol::v1::{FlowDelta, TelemetryBatch};
use rusqlite::Transaction;
use rusqlite::types::{Type, Value};
use rusqlite::{Connection, OptionalExtension, params, params_from_iter};

pub mod behavior;
pub mod control_plane_import;
pub mod insight_minutes;
pub mod quality;

mod aggregate;
mod archive;
mod cold;
mod dedup;
mod dictionary;
mod domain;
pub mod engine;
mod fact;
mod ingest;
mod journal;
mod manifest;
mod page_cache;
pub mod query;
mod seal;
mod store;

mod sqlite;
pub use domain::{MAX_DOMAIN_LENGTH, MAX_LABEL_LENGTH, is_ip_literal_domain, normalize_domain};
#[cfg(test)]
use sqlite::SAME_DEVICE_DNS_QUERY;
pub use sqlite::{SqliteStorage, WalCheckpointStats};
pub(crate) use sqlite::{
    attribution_evidence_type, control_plane_migrate, sqlite_traffic_removed_error,
    wal_sidecar_path,
};

/// Durability barrier for storage writes.
///
/// The `memory-sim` feature skips OS fsync barriers so a virtual-time
/// simulator can exercise the full state machine without paying per-tick disk
/// latency. Production builds keep the real barriers.
#[cfg(feature = "memory-sim")]
#[allow(clippy::unnecessary_wraps)]
pub(crate) fn sync_all(_file: &std::fs::File) -> std::io::Result<()> {
    Ok(())
}

#[cfg(not(feature = "memory-sim"))]
pub(crate) fn sync_all(file: &std::fs::File) -> std::io::Result<()> {
    file.sync_all()
}

#[cfg(feature = "memory-sim")]
#[allow(clippy::unnecessary_wraps)]
pub(crate) fn sync_data(_file: &std::fs::File) -> std::io::Result<()> {
    Ok(())
}

#[cfg(not(feature = "memory-sim"))]
pub(crate) fn sync_data(file: &std::fs::File) -> std::io::Result<()> {
    file.sync_data()
}

/// Default database location for the single-container deployment.
pub const DEFAULT_DATABASE_PATH: &str = "/data/netqmon.db";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayRecord {
    pub id: String,
    pub agent_token_hash: [u8; 32],
    pub last_seen_ms: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TiePreference {
    KeepExisting,
    PreferIncoming,
}

impl TiePreference {
    fn prefers_incoming(self) -> bool {
        matches!(self, Self::PreferIncoming)
    }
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

    fn improves_dimension(
        old: &str,
        old_score: f64,
        new: &str,
        new_score: f64,
        tie: TiePreference,
    ) -> bool {
        Self::known_dimension(new)
            && (!Self::known_dimension(old)
                || new_score > old_score
                || (tie.prefers_incoming() && new != old && new_score == old_score))
    }

    /// Merges incoming dimension-level classification evidence into `self`,
    /// returning `true` when any field changed.
    pub fn merge(&mut self, incoming: &Self) -> bool {
        self.merge_with_tie_preference(incoming, TiePreference::KeepExisting)
    }

    pub(crate) fn merge_prefer_incoming(&mut self, incoming: &Self) -> bool {
        self.merge_with_tie_preference(incoming, TiePreference::PreferIncoming)
    }

    fn should_update_fallback_classification(
        application_id: &str,
        existing: &str,
        incoming: &str,
        improved_non_application: bool,
    ) -> bool {
        !Self::known_dimension(application_id)
            && Self::known_dimension(incoming)
            && (!Self::known_dimension(existing) || improved_non_application)
    }

    fn merge_with_tie_preference(&mut self, incoming: &Self, tie: TiePreference) -> bool {
        let app = Self::improves_dimension(
            &self.application_id,
            self.application_confidence,
            &incoming.application_id,
            incoming.application_confidence,
            tie,
        );
        let org = Self::improves_dimension(
            &self.organization_id,
            self.organization_confidence,
            &incoming.organization_id,
            incoming.organization_confidence,
            tie,
        );
        let protocol = Self::improves_dimension(
            &self.protocol_id,
            self.protocol_confidence,
            &incoming.protocol_id,
            incoming.protocol_confidence,
            tie,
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
        let category = Self::should_update_fallback_classification(
            &self.application_id,
            &self.category_id,
            &incoming.category_id,
            protocol || org,
        );
        let role = Self::should_update_fallback_classification(
            &self.application_id,
            &self.traffic_role,
            &incoming.traffic_role,
            protocol || org,
        );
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
            flow_sessions_days: 7,
            dns_days: 0,
            minute_days: 1,
            hour_days: 7,
            day_days: 30,
        }
    }
}

/// ClickHouse storage and HTTP client.
pub mod clickhouse;
pub use clickhouse::{
    ClickHouseBehaviorClient, ClickHouseClient, ClickHouseConfig, ClickHouseStorage, from_hex,
    to_hex,
};

/// Unified storage error covering SQLite, local traffic storage, and `ClickHouse` operations.
#[derive(Debug)]
pub enum StorageError {
    Sqlite(rusqlite::Error),
    Traffic(std::io::Error),
    ClickHouse(String),
    Connection(String),
    Serialization(String),
    Other(String),
}

impl std::fmt::Display for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sqlite(err) => write!(f, "sqlite error: {err}"),
            Self::Traffic(err) => write!(f, "traffic storage error: {err}"),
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
            Self::Traffic(err) => Some(err),
            _ => None,
        }
    }
}

impl From<rusqlite::Error> for StorageError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Sqlite(err)
    }
}

pub type StorageResult<T> = Result<T, StorageError>;

/// Latest recorded gateway WAN address and when it changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayPublicAddressRecord {
    pub address: String,
    pub updated_at: u64,
}

/// One persisted traffic behavior episode spanning activation through resolution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BehaviorEpisodeRecord {
    pub gateway_id: String,
    pub device_mac: Vec<u8>,
    pub behavior_id: String,
    pub stable_group_id: String,
    pub rule_version: String,
    pub active_since_window_end_ms: i64,
    pub group_kind: String,
    pub client_ip: Option<String>,
    pub protocol: Option<u8>,
    pub client_port: Option<u16>,
    pub state: String,
    pub started_at_ms: i64,
    pub ended_at_ms: Option<i64>,
    pub last_evaluated_window_end_ms: i64,
    pub peak_consecutive_hits: u64,
    pub peak_window_from_ms: i64,
    pub peak_window_to_ms: i64,
    pub peak_evidence_json: String,
    pub updated_at_ms: i64,
}

/// Bounded filter for persisted behavior episode history queries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BehaviorEpisodeQuery {
    pub from_ms: i64,
    pub to_ms: i64,
    pub gateway_id: Option<String>,
    pub device_mac: Option<Vec<u8>>,
    pub behavior_id: Option<String>,
    pub limit: usize,
}

pub trait StorageBackend {
    fn load_setting(&self, key: &str) -> StorageResult<Option<String>>;
    fn save_setting(&mut self, key: &str, value: &str, now_ms: u64) -> StorageResult<()>;
    /// Loads the enrolled Gateway, if present.
    ///
    /// # Errors
    ///
    /// Returns an error when backend cannot execute or decode the query.
    fn gateway(&self) -> StorageResult<Option<GatewayRecord>>;
    /// Records the Gateway public address when it differs from the latest
    /// stored value, keeping one history row per address change.
    ///
    /// # Errors
    ///
    /// Returns an error when the history cannot be read or written.
    fn record_gateway_public_address(
        &mut self,
        gateway_id: &str,
        address: &str,
        now_ms: u64,
    ) -> StorageResult<bool>;
    /// Returns the latest recorded Gateway public address.
    ///
    /// # Errors
    ///
    /// Returns an error when backend cannot execute or decode the query.
    fn gateway_public_address(
        &self,
        gateway_id: &str,
    ) -> StorageResult<Option<GatewayPublicAddressRecord>>;
    /// Inserts or updates one persisted traffic behavior episode.
    ///
    /// # Errors
    ///
    /// Returns an error when backend cannot persist the episode row.
    fn upsert_behavior_episode(&mut self, record: &BehaviorEpisodeRecord) -> StorageResult<()>;
    /// Retracts a previously persisted episode invalidated by a late window refold.
    ///
    /// # Errors
    ///
    /// Returns an error when backend cannot remove or tombstone the episode.
    #[allow(clippy::too_many_arguments)]
    fn retract_behavior_episode(
        &mut self,
        gateway_id: &str,
        device_mac: &[u8],
        behavior_id: &str,
        stable_group_id: &str,
        rule_version: &str,
        active_since_window_end_ms: i64,
        updated_at_ms: i64,
    ) -> StorageResult<()>;
    /// Queries bounded persisted behavior episodes overlapping `[from_ms, to_ms)`.
    ///
    /// # Errors
    ///
    /// Returns an error when backend cannot execute or decode the query.
    fn query_behavior_episodes(
        &self,
        query: &BehaviorEpisodeQuery,
    ) -> StorageResult<Vec<BehaviorEpisodeRecord>>;
    /// Deletes persisted behavior episodes older than `cutoff_ms`.
    ///
    /// # Errors
    ///
    /// Returns an error when backend cannot execute the retention cleanup.
    fn prune_behavior_episodes(&mut self, cutoff_ms: i64) -> StorageResult<u64>;
    /// Creates the Gateway if none is enrolled.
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
    /// Reports whether any DNS observation exists with `expires_at > min_at_ms`.
    ///
    /// Callers can use this to skip per-flow storage DNS lookups when no
    /// unexpired observations exist in storage.
    fn has_live_dns_observations(&self, _min_at_ms: u64) -> StorageResult<bool> {
        Ok(true)
    }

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
    fn load_retention_policy(&self) -> StorageResult<RetentionPolicy> {
        Ok(self
            .load_setting("retention")?
            .and_then(|v| serde_json::from_str(&v).ok())
            .unwrap_or_default())
    }
    /// Saves the retention policy.
    ///
    /// # Errors
    ///
    /// Returns an error if policy cannot be saved.
    fn save_retention_policy(
        &mut self,
        policy: &RetentionPolicy,
        now_ms: u64,
    ) -> StorageResult<()> {
        let value = serde_json::to_string(policy)
            .map_err(|e| StorageError::Serialization(e.to_string()))?;
        self.save_setting("retention", &value, now_ms)
    }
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

    pub fn record_gateway_public_address(
        &mut self,
        gateway_id: &str,
        address: &str,
        now_ms: u64,
    ) -> StorageResult<bool> {
        StorageBackend::record_gateway_public_address(self, gateway_id, address, now_ms)
    }

    pub fn gateway_public_address(
        &self,
        gateway_id: &str,
    ) -> StorageResult<Option<GatewayPublicAddressRecord>> {
        StorageBackend::gateway_public_address(self, gateway_id)
    }

    pub fn upsert_behavior_episode(&mut self, record: &BehaviorEpisodeRecord) -> StorageResult<()> {
        StorageBackend::upsert_behavior_episode(self, record)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn retract_behavior_episode(
        &mut self,
        gateway_id: &str,
        device_mac: &[u8],
        behavior_id: &str,
        stable_group_id: &str,
        rule_version: &str,
        active_since_window_end_ms: i64,
        updated_at_ms: i64,
    ) -> StorageResult<()> {
        StorageBackend::retract_behavior_episode(
            self,
            gateway_id,
            device_mac,
            behavior_id,
            stable_group_id,
            rule_version,
            active_since_window_end_ms,
            updated_at_ms,
        )
    }

    pub fn query_behavior_episodes(
        &self,
        query: &BehaviorEpisodeQuery,
    ) -> StorageResult<Vec<BehaviorEpisodeRecord>> {
        StorageBackend::query_behavior_episodes(self, query)
    }

    pub fn prune_behavior_episodes(&mut self, cutoff_ms: i64) -> StorageResult<u64> {
        StorageBackend::prune_behavior_episodes(self, cutoff_ms)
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

    pub fn has_live_dns_observations(&self, min_at_ms: u64) -> StorageResult<bool> {
        StorageBackend::has_live_dns_observations(self, min_at_ms)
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

    pub fn load_setting(&self, key: &str) -> StorageResult<Option<String>> {
        StorageBackend::load_setting(self, key)
    }

    pub fn save_setting(&mut self, key: &str, value: &str, now_ms: u64) -> StorageResult<()> {
        StorageBackend::save_setting(self, key, value, now_ms)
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

    fn record_gateway_public_address(
        &mut self,
        gateway_id: &str,
        address: &str,
        now_ms: u64,
    ) -> StorageResult<bool> {
        match self {
            Self::Sqlite(s) => {
                StorageBackend::record_gateway_public_address(s, gateway_id, address, now_ms)
            }
            Self::ClickHouse(c) => {
                StorageBackend::record_gateway_public_address(c, gateway_id, address, now_ms)
            }
        }
    }

    fn gateway_public_address(
        &self,
        gateway_id: &str,
    ) -> StorageResult<Option<GatewayPublicAddressRecord>> {
        match self {
            Self::Sqlite(s) => StorageBackend::gateway_public_address(s, gateway_id),
            Self::ClickHouse(c) => StorageBackend::gateway_public_address(c, gateway_id),
        }
    }

    fn upsert_behavior_episode(&mut self, record: &BehaviorEpisodeRecord) -> StorageResult<()> {
        match self {
            Self::Sqlite(s) => StorageBackend::upsert_behavior_episode(s, record),
            Self::ClickHouse(c) => StorageBackend::upsert_behavior_episode(c, record),
        }
    }

    fn retract_behavior_episode(
        &mut self,
        gateway_id: &str,
        device_mac: &[u8],
        behavior_id: &str,
        stable_group_id: &str,
        rule_version: &str,
        active_since_window_end_ms: i64,
        updated_at_ms: i64,
    ) -> StorageResult<()> {
        match self {
            Self::Sqlite(s) => StorageBackend::retract_behavior_episode(
                s,
                gateway_id,
                device_mac,
                behavior_id,
                stable_group_id,
                rule_version,
                active_since_window_end_ms,
                updated_at_ms,
            ),
            Self::ClickHouse(c) => StorageBackend::retract_behavior_episode(
                c,
                gateway_id,
                device_mac,
                behavior_id,
                stable_group_id,
                rule_version,
                active_since_window_end_ms,
                updated_at_ms,
            ),
        }
    }

    fn query_behavior_episodes(
        &self,
        query: &BehaviorEpisodeQuery,
    ) -> StorageResult<Vec<BehaviorEpisodeRecord>> {
        match self {
            Self::Sqlite(s) => StorageBackend::query_behavior_episodes(s, query),
            Self::ClickHouse(c) => StorageBackend::query_behavior_episodes(c, query),
        }
    }

    fn prune_behavior_episodes(&mut self, cutoff_ms: i64) -> StorageResult<u64> {
        match self {
            Self::Sqlite(s) => StorageBackend::prune_behavior_episodes(s, cutoff_ms),
            Self::ClickHouse(c) => StorageBackend::prune_behavior_episodes(c, cutoff_ms),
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

    fn has_live_dns_observations(&self, min_at_ms: u64) -> StorageResult<bool> {
        match self {
            Self::Sqlite(s) => StorageBackend::has_live_dns_observations(s, min_at_ms),
            Self::ClickHouse(c) => StorageBackend::has_live_dns_observations(c, min_at_ms),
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

    fn load_setting(&self, key: &str) -> StorageResult<Option<String>> {
        match self {
            Self::Sqlite(s) => StorageBackend::load_setting(s, key),
            Self::ClickHouse(c) => StorageBackend::load_setting(c, key),
        }
    }

    fn save_setting(&mut self, key: &str, value: &str, now_ms: u64) -> StorageResult<()> {
        match self {
            Self::Sqlite(s) => StorageBackend::save_setting(s, key, value, now_ms),
            Self::ClickHouse(c) => StorageBackend::save_setting(c, key, value, now_ms),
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
    for flow in &batch.flows {
        active.remove(&FlowKey::from_batch(&batch.gateway_id, flow));
    }
    active.extend(staged);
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

fn apply_late_protocol_preserving_identity(
    current: &mut FlowAttribution,
    incoming: &FlowAttribution,
) {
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
