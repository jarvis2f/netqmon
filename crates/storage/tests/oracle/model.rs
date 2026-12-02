//! Independent, pure-memory event-sourced Reference Model (Oracle).
//!
//! This module intentionally does NOT import or call any production aggregation,
//! attribution merge, or SQLite/ClickHouse query code. Expected metrics are
//! derived strictly from the canonical event stream according to
//! `04-CORRECTNESS-CONTRACT.md` and `P00-C/REPORT.md` §5.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;

pub const MINUTE_MS: u64 = 60_000;
pub const HOUR_MS: u64 = 60 * MINUTE_MS;
pub const DAY_MS: u64 = 24 * HOUR_MS;

/// Canonical base day aligned to UTC day/hour/5m/1m boundaries.
pub const BASE_ALIGNED_MS: u64 = 19_676 * DAY_MS; // 1_700_006_400_000

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ScopeKind {
    Unspecified = 0,
    Internet = 1,
    Internal = 2,
    Tunnel = 3,
    Unknown = 4,
}

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DirectionKind {
    Unspecified = 0,
    Upload = 1,
    Download = 2,
}

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifecycleKind {
    Unspecified = 0,
    Active = 1,
    Idle = 2,
    Ended = 3,
}

#[derive(Clone, Debug, PartialEq)]
pub struct EvidenceAttribution {
    pub domain: Option<String>,
    pub organization_id: String,
    pub application_id: String,
    pub category_id: String,
    pub traffic_role: String,
    pub protocol_id: String,
    pub organization_confidence: f64,
    pub application_confidence: f64,
    pub protocol_confidence: f64,
    pub reason: String,
    pub evidence_json: String,
}

impl Default for EvidenceAttribution {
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
            reason: "no matching rule".to_owned(),
            evidence_json: "[]".to_owned(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct CanonicalFlowDelta {
    pub ip_version: u32,
    pub protocol: u32,
    pub client_ip: Vec<u8>,
    pub client_port: u32,
    pub remote_ip: Vec<u8>,
    pub remote_port: u32,
    pub direction: DirectionKind,
    pub scope: ScopeKind,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub packets: u64,
    pub first_seen_unix_ms: u64,
    pub last_seen_unix_ms: u64,
    pub lifecycle: LifecycleKind,
    pub client_mac: Vec<u8>,
    pub policy_flow_id: String,
    pub attribution: EvidenceAttribution,
}

impl CanonicalFlowDelta {
    #[must_use]
    pub fn has_traffic(&self) -> bool {
        self.upload_bytes > 0 || self.download_bytes > 0 || self.packets > 0
    }
}

#[derive(Clone, Debug)]
pub struct CanonicalDeviceObs {
    pub mac: Vec<u8>,
    pub ip: Vec<u8>,
    pub hostname: String,
    pub last_seen_unix_ms: u64,
}

#[derive(Clone, Debug)]
pub struct CanonicalDnsObs {
    pub client_ip: Vec<u8>,
    pub domain: String,
    pub answer_ip: Vec<u8>,
    pub record_type: i32,
    pub ttl_seconds: u32,
    pub observed_at_unix_ms: u64,
}

#[derive(Clone, Debug)]
pub struct CanonicalBatch {
    pub gateway_id: String,
    pub boot_id: String,
    pub sequence: u64,
    pub sent_at: u64,
    pub received_at: u64,
    pub flows: Vec<CanonicalFlowDelta>,
    pub devices: Vec<CanonicalDeviceObs>,
    pub dns: Vec<CanonicalDnsObs>,
}

#[derive(Clone, Copy, Debug)]
pub struct OracleRetentionPolicy {
    pub flow_sessions_days: u32,
    pub dns_days: u32,
    pub minute_days: u32,
    pub hour_days: u32,
    pub day_days: u32,
}

impl Default for OracleRetentionPolicy {
    fn default() -> Self {
        Self {
            flow_sessions_days: 7,
            dns_days: 7,
            minute_days: 30,
            hour_days: 365,
            day_days: 0,
        }
    }
}

#[derive(Clone, Debug)]
pub enum OracleEvent {
    IngestBatch(CanonicalBatch),
    ReclassifyFlow {
        gateway_id: String,
        flow: CanonicalFlowDelta,
        attribution: EvidenceAttribution,
        received_at: u64,
    },
    RollUpHourAndDay {
        now_ms: u64,
    },
    RunRetention {
        now_ms: u64,
        policy: OracleRetentionPolicy,
    },
    SimulateCrashRestart,
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct OracleScenario {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub use_disk_storage: bool,
    pub events: Vec<OracleEvent>,
}

/// Canonical immutable session identity: includes `started_at` (and optional
/// `policy_flow_id`) so 5-tuple reuse never merges adjacent flows.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionKey {
    pub gateway_id: String,
    pub ip_version: u32,
    pub protocol: u32,
    pub client_ip: Vec<u8>,
    pub client_port: u32,
    pub remote_ip: Vec<u8>,
    pub remote_port: u32,
    pub direction: DirectionKind,
    pub started_at: u64,
    pub policy_flow_id: Option<String>,
}

impl SessionKey {
    #[must_use]
    pub fn from_delta(gateway_id: &str, flow: &CanonicalFlowDelta, fallback_ts: u64) -> Self {
        let started_at = if flow.first_seen_unix_ms == 0 {
            fallback_ts
        } else {
            flow.first_seen_unix_ms
        };
        Self {
            gateway_id: gateway_id.to_owned(),
            ip_version: flow.ip_version,
            protocol: flow.protocol,
            client_ip: flow.client_ip.clone(),
            client_port: flow.client_port,
            remote_ip: flow.remote_ip.clone(),
            remote_port: flow.remote_port,
            direction: flow.direction,
            started_at,
            policy_flow_id: (!flow.policy_flow_id.is_empty()).then(|| flow.policy_flow_id.clone()),
        }
    }
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct DeltaContribution {
    pub event_time_ms: u64,
    pub batch_sent_at_ms: u64,
    pub scope: ScopeKind,
    pub direction: DirectionKind,
    pub client_mac: Vec<u8>,
    pub remote_ip: Vec<u8>,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub packets: u64,
    pub has_traffic: bool,
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct SessionState {
    pub key: SessionKey,
    pub upload_bytes: u128,
    pub download_bytes: u128,
    pub packets: u128,
    pub raw_delta_count: usize,
    pub non_zero_delta_count: usize,
    pub first_seen_at: u64,
    pub last_seen_at: u64,
    pub ended_at: Option<u64>,
    pub scope: ScopeKind,
    pub client_mac: Vec<u8>,
    pub remote_ip: Vec<u8>,
    pub final_attribution: EvidenceAttribution,
    pub contributions: Vec<DeltaContribution>,
}

impl SessionState {
    #[must_use]
    pub fn total_bytes(&self) -> u128 {
        self.upload_bytes + self.download_bytes
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    pub upload_bytes: u128,
    pub download_bytes: u128,
    pub packets: u128,
    pub unique_flows: usize,
    pub non_zero_deltas: usize,
    pub raw_deltas: usize,
}

impl Counters {
    #[must_use]
    pub fn total_bytes(self) -> u128 {
        self.upload_bytes + self.download_bytes
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TierBounds {
    pub inner: u128,
    pub outer: u128,
}

/// Independent reference attribution merge: each dimension improves monotonically
/// by confidence without clobbering unrelated dimensions.
pub fn resolve_attribution(current: &mut EvidenceAttribution, incoming: &EvidenceAttribution) {
    let known = |id: &str| !id.is_empty() && id != "unknown";
    let improves = |old: &str, old_score: f64, new: &str, new_score: f64| {
        known(new) && (!known(old) || new_score > old_score)
    };

    let app_improved = improves(
        &current.application_id,
        current.application_confidence,
        &incoming.application_id,
        incoming.application_confidence,
    );
    if app_improved {
        current.application_id.clone_from(&incoming.application_id);
        current.application_confidence = incoming.application_confidence;
        current.category_id.clone_from(&incoming.category_id);
        current.traffic_role.clone_from(&incoming.traffic_role);
    } else {
        if !known(&current.application_id) && known(&incoming.category_id) {
            current.category_id.clone_from(&incoming.category_id);
        }
        if !known(&current.application_id) && known(&incoming.traffic_role) {
            current.traffic_role.clone_from(&incoming.traffic_role);
        }
    }

    if improves(
        &current.organization_id,
        current.organization_confidence,
        &incoming.organization_id,
        incoming.organization_confidence,
    ) {
        current
            .organization_id
            .clone_from(&incoming.organization_id);
        current.organization_confidence = incoming.organization_confidence;
    }

    if improves(
        &current.protocol_id,
        current.protocol_confidence,
        &incoming.protocol_id,
        incoming.protocol_confidence,
    ) {
        current.protocol_id.clone_from(&incoming.protocol_id);
        current.protocol_confidence = incoming.protocol_confidence;
    }

    if incoming.domain.is_some() && (current.domain.is_none() || app_improved) {
        current.domain.clone_from(&incoming.domain);
    }
}

#[derive(Clone, Debug, Default)]
pub struct OracleModel {
    pub accepted_batches: HashSet<(String, String, u64)>,
    pub duplicate_batches: usize,
    pub known_devices: HashMap<(String, Vec<u8>), BTreeSet<Vec<u8>>>,
    pub sessions: BTreeMap<SessionKey, SessionState>,
}

impl OracleModel {
    #[must_use]
    pub fn evaluate(scenario: &OracleScenario) -> Self {
        let mut model = Self::default();
        for event in &scenario.events {
            model.apply(event);
        }
        model
    }

    pub fn apply(&mut self, event: &OracleEvent) {
        match event {
            OracleEvent::IngestBatch(batch) => self.apply_batch(batch),
            OracleEvent::ReclassifyFlow {
                gateway_id,
                flow,
                attribution,
                ..
            } => self.apply_reclassify(gateway_id, flow, attribution),
            OracleEvent::RollUpHourAndDay { .. }
            | OracleEvent::RunRetention { .. }
            | OracleEvent::SimulateCrashRestart => {
                // Reference model is eternal event-sourced truth: rollups, retention
                // of minute tier, and collector restarts never lose/duplicate logical
                // history or deduplication identity.
            }
        }
    }

    fn apply_batch(&mut self, batch: &CanonicalBatch) {
        let batch_key = (
            batch.gateway_id.clone(),
            batch.boot_id.clone(),
            batch.sequence,
        );
        if !self.accepted_batches.insert(batch_key) {
            self.duplicate_batches += 1;
            return;
        }

        for dev in &batch.devices {
            self.known_devices
                .entry((batch.gateway_id.clone(), dev.mac.clone()))
                .or_default()
                .insert(dev.ip.clone());
        }

        for flow in &batch.flows {
            let key = SessionKey::from_delta(&batch.gateway_id, flow, batch.received_at);
            let entry = self
                .sessions
                .entry(key.clone())
                .or_insert_with(|| SessionState {
                    key,
                    upload_bytes: 0,
                    download_bytes: 0,
                    packets: 0,
                    raw_delta_count: 0,
                    non_zero_delta_count: 0,
                    first_seen_at: flow.first_seen_unix_ms,
                    last_seen_at: flow.last_seen_unix_ms,
                    ended_at: None,
                    scope: flow.scope,
                    client_mac: flow.client_mac.clone(),
                    remote_ip: flow.remote_ip.clone(),
                    final_attribution: EvidenceAttribution::default(),
                    contributions: Vec::new(),
                });

            resolve_attribution(&mut entry.final_attribution, &flow.attribution);
            entry.upload_bytes += u128::from(flow.upload_bytes);
            entry.download_bytes += u128::from(flow.download_bytes);
            entry.packets += u128::from(flow.packets);
            entry.raw_delta_count += 1;
            if flow.has_traffic() {
                entry.non_zero_delta_count += 1;
                entry.last_seen_at = entry.last_seen_at.max(flow.last_seen_unix_ms);
            }
            if entry.client_mac.is_empty() && !flow.client_mac.is_empty() {
                entry.client_mac.clone_from(&flow.client_mac);
            }
            if flow.lifecycle == LifecycleKind::Ended {
                let end_ts = if flow.last_seen_unix_ms > 0 {
                    flow.last_seen_unix_ms
                } else {
                    batch.received_at
                };
                entry.ended_at = Some(entry.ended_at.map_or(end_ts, |prev| prev.max(end_ts)));
            }

            let event_ts = if flow.last_seen_unix_ms > 0 {
                flow.last_seen_unix_ms
            } else {
                batch.sent_at
            };
            entry.contributions.push(DeltaContribution {
                event_time_ms: event_ts,
                batch_sent_at_ms: batch.sent_at,
                scope: flow.scope,
                direction: flow.direction,
                client_mac: entry.client_mac.clone(),
                remote_ip: flow.remote_ip.clone(),
                upload_bytes: flow.upload_bytes,
                download_bytes: flow.download_bytes,
                packets: flow.packets,
                has_traffic: flow.has_traffic(),
            });
        }
    }

    fn apply_reclassify(
        &mut self,
        gateway_id: &str,
        flow: &CanonicalFlowDelta,
        attribution: &EvidenceAttribution,
    ) {
        let target_start = flow.first_seen_unix_ms;
        for (key, state) in &mut self.sessions {
            let exact_policy_match = !flow.policy_flow_id.is_empty()
                && key.policy_flow_id.as_deref() == Some(flow.policy_flow_id.as_str());
            let exact_tuple_and_start = key.gateway_id == gateway_id
                && key.ip_version == flow.ip_version
                && key.protocol == flow.protocol
                && key.client_ip == flow.client_ip
                && key.client_port == flow.client_port
                && key.remote_ip == flow.remote_ip
                && key.remote_port == flow.remote_port
                && key.started_at == target_start;

            if exact_policy_match || exact_tuple_and_start {
                resolve_attribution(&mut state.final_attribution, attribution);
            }
        }
    }

    #[must_use]
    pub fn total_counters(&self) -> Counters {
        let mut out = Counters::default();
        for s in self.sessions.values() {
            out.upload_bytes += s.upload_bytes;
            out.download_bytes += s.download_bytes;
            out.packets += s.packets;
            out.unique_flows += 1;
            out.non_zero_deltas += s.non_zero_delta_count;
            out.raw_deltas += s.raw_delta_count;
        }
        out
    }

    #[must_use]
    pub fn bytes_by_application(&self) -> BTreeMap<String, u128> {
        let mut map = BTreeMap::new();
        for s in self.sessions.values() {
            *map.entry(s.final_attribution.application_id.clone())
                .or_insert(0) += s.total_bytes();
        }
        map
    }

    #[must_use]
    pub fn bytes_by_domain(&self) -> BTreeMap<String, u128> {
        let mut map = BTreeMap::new();
        for s in self.sessions.values() {
            let dom = s
                .final_attribution
                .domain
                .clone()
                .unwrap_or_else(|| "unknown".to_owned());
            *map.entry(dom).or_insert(0) += s.total_bytes();
        }
        map
    }

    #[must_use]
    pub fn bytes_by_destination(&self) -> BTreeMap<Vec<u8>, u128> {
        let mut map = BTreeMap::new();
        for s in self.sessions.values() {
            *map.entry(s.remote_ip.clone()).or_insert(0) += s.total_bytes();
        }
        map
    }

    #[must_use]
    pub fn bytes_by_scope(&self) -> BTreeMap<ScopeKind, u128> {
        let mut map = BTreeMap::new();
        for s in self.sessions.values() {
            *map.entry(s.scope).or_insert(0) += s.total_bytes();
        }
        map
    }

    #[must_use]
    pub fn identified_and_unidentified_bytes(&self, gateway_id: &str) -> (u128, u128) {
        let mut identified = 0_u128;
        let mut unidentified = 0_u128;
        for s in self.sessions.values() {
            if s.key.gateway_id != gateway_id {
                continue;
            }
            let is_known = !s.client_mac.is_empty()
                && self
                    .known_devices
                    .contains_key(&(gateway_id.to_owned(), s.client_mac.clone()));
            if is_known {
                identified += s.total_bytes();
            } else {
                unidentified += s.total_bytes();
            }
        }
        (identified, unidentified)
    }

    /// Computes exact event-time byte sum in `[from_ms, to_ms)`.
    #[must_use]
    pub fn event_time_bytes_in_window(&self, from_ms: u64, to_ms: u64) -> u128 {
        self.sessions
            .values()
            .flat_map(|s| s.contributions.iter())
            .filter(|c| c.event_time_ms >= from_ms && c.event_time_ms < to_ms)
            .map(|c| u128::from(c.upload_bytes) + u128::from(c.download_bytes))
            .sum()
    }

    /// Computes exact aligned bucket bounds `[Inner, Outer]` for a tier of width `bucket_ms`
    /// given an arbitrary query window `[from_ms, to_ms)`.
    #[must_use]
    pub fn tier_bucket_bounds(
        &self,
        from_ms: u64,
        to_ms: u64,
        bucket_ms: u64,
        use_sent_at: bool,
    ) -> TierBounds {
        let mut by_bucket: BTreeMap<u64, u128> = BTreeMap::new();
        for s in self.sessions.values() {
            for c in &s.contributions {
                let ts = if use_sent_at {
                    c.batch_sent_at_ms
                } else {
                    c.event_time_ms
                };
                let bucket = (ts / bucket_ms) * bucket_ms;
                *by_bucket.entry(bucket).or_insert(0) +=
                    u128::from(c.upload_bytes) + u128::from(c.download_bytes);
            }
        }
        let inner_start = if from_ms.is_multiple_of(bucket_ms) {
            from_ms
        } else {
            ((from_ms / bucket_ms) + 1) * bucket_ms
        };
        let inner_end = (to_ms / bucket_ms) * bucket_ms;
        let outer_start = (from_ms / bucket_ms) * bucket_ms;
        let outer_end = if to_ms.is_multiple_of(bucket_ms) {
            to_ms
        } else {
            ((to_ms / bucket_ms) + 1) * bucket_ms
        };

        let inner = by_bucket
            .iter()
            .filter(|(b, _)| **b >= inner_start && **b < inner_end)
            .map(|(_, v)| *v)
            .sum();
        let outer = by_bucket
            .iter()
            .filter(|(b, _)| **b >= outer_start && **b < outer_end)
            .map(|(_, v)| *v)
            .sum();
        TierBounds { inner, outer }
    }
}

/// Structured mismatch diagnostic required by P03-B acceptance criteria.
#[derive(Clone, Debug)]
pub struct OracleMismatch {
    pub gate: &'static str,
    pub fixture: &'static str,
    pub dimension: String,
    pub expected: String,
    pub actual: String,
    pub hint: String,
}

impl fmt::Display for OracleMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[ORACLE FAIL] gate={} fixture={} dimension={}\n  expected: {}\n  actual:   {}\n  hint:     {}",
            self.gate, self.fixture, self.dimension, self.expected, self.actual, self.hint
        )
    }
}
