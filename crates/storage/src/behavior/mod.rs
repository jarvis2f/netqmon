//! Shared values for offline traffic behavior replay. No reader or rule runs here.
//!
//! Dictionary IDs belong to one snapshot. Keep its dictionary with the fixture.
//! Only synthetic inputs and results belong in public replay artifacts.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

pub use netqmon_protocol::v1::Direction;
use netqmon_protocol::v1::FlowScope;
use serde::{Deserialize, Serialize};

use crate::engine::{ApplicationId, DeviceId, GatewayId};

pub mod reader;
const MINUTE_MS: i64 = 60_000;

/// Non-empty UTC epoch millisecond interval `[from_ms, to_ms)` of whole minutes.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "WindowBounds")]
pub struct BehaviorWindow {
    from_ms: i64,
    to_ms: i64,
}

#[derive(Deserialize)]
struct WindowBounds {
    from_ms: i64,
    to_ms: i64,
}

impl TryFrom<WindowBounds> for BehaviorWindow {
    type Error = &'static str;

    fn try_from(bounds: WindowBounds) -> Result<Self, Self::Error> {
        Self::new(bounds.from_ms, bounds.to_ms).map_err(|_| "invalid whole-minute behavior window")
    }
}

impl BehaviorWindow {
    /// # Errors
    /// Rejects negative, empty, reversed or unaligned intervals without rounding.
    pub fn new(from_ms: i64, to_ms: i64) -> Result<Self, BehaviorReasonCode> {
        if from_ms < 0 || from_ms >= to_ms {
            return Err(BehaviorReasonCode::InvalidWindow);
        }
        if from_ms % MINUTE_MS != 0 || to_ms % MINUTE_MS != 0 {
            return Err(BehaviorReasonCode::UnalignedWindow);
        }
        Ok(Self { from_ms, to_ms })
    }

    #[must_use]
    pub const fn from_ms(self) -> i64 {
        self.from_ms
    }

    #[must_use]
    pub const fn to_ms(self) -> i64 {
        self.to_ms
    }

    #[must_use]
    pub const fn duration_ms(self) -> i64 {
        self.to_ms - self.from_ms
    }

    #[must_use]
    pub const fn minute_count(self) -> i64 {
        self.duration_ms() / MINUTE_MS
    }

    /// Tests an event timestamp, including the start and excluding the end.
    #[must_use]
    pub const fn contains(self, timestamp_ms: i64) -> bool {
        self.from_ms <= timestamp_ms && timestamp_ms < self.to_ms
    }

    /// Tests a bucket start, rejecting timestamps inside a minute.
    #[must_use]
    pub const fn contains_minute(self, minute_ms: i64) -> bool {
        minute_ms % MINUTE_MS == 0 && self.contains(minute_ms)
    }
}

/// Preserve the recorded scope for reconciliation. Only Internet is eligible.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BehaviorScope {
    Internet,
    Internal,
    Tunnel,
    Unknown,
    Unspecified,
}

impl From<FlowScope> for BehaviorScope {
    fn from(scope: FlowScope) -> Self {
        match scope {
            FlowScope::Internet => Self::Internet,
            FlowScope::Internal => Self::Internal,
            FlowScope::Tunnel => Self::Tunnel,
            FlowScope::Unknown => Self::Unknown,
            FlowScope::Unspecified => Self::Unspecified,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BehaviorRuleId {
    MultiPeerUpload,
    SustainedUpload,
    SustainedDownload,
    SustainedBidirectional,
    DeviceMultiPeerUpload,
}

/// Completeness describes the observable ledger at the selected snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BehaviorCompleteness {
    Complete,
    Partial,
    Stale,
    Unavailable,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BehaviorReasonCode {
    InvalidWindow,
    UnalignedWindow,
    ParseSessionIdFailed,
    MissingDictionaryEntry,
    DroppedContributions,
    DetailLossOverlap,
    RetentionClipped,
    HistoryUnconfirmed,
    ScanPartial,
    BudgetRowsExceeded,
    BudgetMemoryExceeded,
    BudgetTimeExceeded,
    BudgetCandidatesExceeded,
    BudgetGroupsExceeded,
    BudgetPeersExceeded,
    CounterOverflow,
    SnapshotInconsistent,
    UnsupportedBackend,
    NotReady,
    Cancelled,
}

/// Session detail loss summary for the effective window. Unknown history
/// remains unconfirmed even if the marker reports zero rows.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct BehaviorDetailLoss {
    pub known: bool,
    pub rows: u64,
    pub bytes: u64,
    pub first_ms: Option<i64>,
    pub last_ms: Option<i64>,
    pub since_ms: Option<i64>,
    pub overlaps_window: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BehaviorBasis {
    ContributionMinute,
}

/// Offline equivalent of the client coverage fields. Keep raw requested bounds
/// even on rejection. Effective bounds can coincide after retention clipping.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BehaviorCoverage {
    pub basis: BehaviorBasis,
    pub requested_from_ms: i64,
    pub requested_to_ms: i64,
    pub effective_from_ms: i64,
    pub effective_to_ms: i64,
    pub retained_from_ms: Option<i64>,
    pub retention_clipped: bool,
    pub history_unconfirmed: bool,
    pub scan_partial: bool,
    pub detail_loss: BehaviorDetailLoss,
    pub completeness: BehaviorCompleteness,
    pub reason_codes: BTreeSet<BehaviorReasonCode>,
}

/// Independent per-round limits. Charge examined hot and decoded cold rows
/// before filtering. Count peer entries across all groups, including repeats
/// of a peer in different groups. A limit cannot override the memory bound.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BehaviorBudget {
    pub max_rows: u64,
    pub max_memory_bytes: u64,
    pub max_wall_time_ms: u64,
    pub max_candidates: usize,
    pub max_groups: usize,
    pub max_peers: usize,
}

impl Default for BehaviorBudget {
    fn default() -> Self {
        Self {
            max_rows: 50_000,
            max_memory_bytes: 16 * 1024 * 1024,
            max_wall_time_ms: 200,
            max_candidates: 32,
            max_groups: 1_024,
            max_peers: 50_000,
        }
    }
}

/// IPv4-mapped IPv6 collapses to IPv4 for grouping only. Session IDs retain
/// the original address families and octets.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(from = "IpAddr")]
pub struct CanonicalIp(IpAddr);

impl From<IpAddr> for CanonicalIp {
    fn from(ip: IpAddr) -> Self {
        Self(ip.to_canonical())
    }
}

impl CanonicalIp {
    #[must_use]
    pub const fn get(self) -> IpAddr {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct DeviceGroupKey {
    pub gateway_id: GatewayId,
    pub device_id: DeviceId,
    pub scope: BehaviorScope,
}

/// A device-side port group can span both directions and multiple lifetimes.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct PortGroupKey {
    pub gateway_id: GatewayId,
    pub device_id: DeviceId,
    pub client_ip: CanonicalIp,
    pub protocol: u8,
    pub client_port: u16,
    pub scope: BehaviorScope,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BehaviorGroupKey {
    Device(DeviceGroupKey),
    Port(PortGroupKey),
}

/// One authoritative additive slice. Multiple rows may share a directed
/// session ID and minute. Preserve both byte columns even for Unspecified.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BehaviorContribRecord {
    pub window_minute_ms: i64,
    pub gateway_id: GatewayId,
    pub device_id: DeviceId,
    pub scope: BehaviorScope,
    pub session_id: String,
    pub client_ip: CanonicalIp,
    pub client_port: u16,
    pub remote_ip: CanonicalIp,
    pub remote_port: u16,
    /// IANA transport protocol number, independent of application attribution.
    pub protocol: u8,
    pub direction: Direction,
    pub started_at_ms: u64,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub application_id: ApplicationId,
    /// Resolved using the snapshot dictionary. Missing references are errors.
    pub is_unknown: bool,
}

/// Readers and fixtures can stream individual inputs without a window-sized buffer.
pub type FeatureInput = BehaviorContribRecord;

/// Integer counts and numerators for one group. Active minutes are counts.
/// Unique sessions use the full directed identity, peers span directions.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct BehaviorFeatureSummary {
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub active_upload_minutes: u64,
    pub active_download_minutes: u64,
    pub distinct_remote_ips: u64,
    pub distinct_remote_ports: u64,
    pub unique_sessions: u64,
    pub bidirectional_peers: u64,
    pub top10_peer_upload_bytes: u64,
    pub unknown_bytes: u64,
}

/// One versioned oracle or replay verdict. An unevaluated rule has no entry.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BehaviorRuleHit {
    pub rule_version: String,
    pub hit: bool,
}

/// One JSONL line per window and group, sorted by (window, group). Use an
/// empty rules map for incomplete evidence. Keep runtime statistics separate.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BehaviorJsonlRecord {
    pub window: BehaviorWindow,
    pub group: BehaviorGroupKey,
    pub coverage: BehaviorCoverage,
    pub features: BehaviorFeatureSummary,
    pub rules: BTreeMap<BehaviorRuleId, BehaviorRuleHit>,
}

/// Per-read measurements, including discarded rows and repeated decodes.
/// Report decoded and matched counts separately when no cold row matches.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct BehaviorSnapshotReadStats {
    pub hot_rows: u64,
    pub cold_rows_decoded: u64,
    pub cold_rows_matched: u64,
    pub cold_row_groups_read: u64,
    pub lock_hold_us: u64,
    pub decode_us: u64,
    pub budget_hits: BTreeSet<BehaviorReasonCode>,
}

pub mod rules;

#[cfg(test)]
mod tests;
