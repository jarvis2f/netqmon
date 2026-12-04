//! Backend observations consumed by the shared oracle gates.

use std::collections::BTreeMap;

use netqmon_storage::PersistDisposition;

use crate::model::{OracleEvent, OracleScenario};

#[derive(Default)]
pub struct Counters {
    pub upload_bytes: i128,
    pub download_bytes: i128,
    pub packets: i128,
    pub flow_count: i128,
    pub row_count: i64,
    pub any_negative: bool,
}

impl Counters {
    pub fn total_bytes(&self) -> i128 {
        self.upload_bytes + self.download_bytes
    }
}

#[allow(dead_code)]
pub struct FlowSessionRow {
    pub id: String,
    pub started_at: i64,
    pub last_seen_at: i64,
    pub upload_bytes: i64,
    pub download_bytes: i64,
    pub packets: i64,
    pub application_id: String,
    pub protocol_id: String,
    pub domain: Option<String>,
    pub device_id: Option<i64>,
    pub scope: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EndpointWindowObservation {
    pub destination_bytes: i128,
    pub destination_total_groups: u64,
    pub geo_bytes: i128,
    pub traffic_bytes: i128,
    pub traffic_point_count: usize,
    pub insight_minute_bytes: i128,
    pub insight_minute_rows: usize,
    pub insight_session_bytes: i128,
    pub insight_session_rows: usize,
    pub insight_rejected_reversed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TierSliceObservation {
    pub bucket_ms: i32,
    pub from_ms: i64,
    pub to_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChartPointObservation {
    pub chart_start_ms: i64,
    pub upload_bytes: u64,
    pub download_bytes: u64,
}

impl ChartPointObservation {
    #[must_use]
    pub fn total_bytes(&self) -> i128 {
        i128::from(self.upload_bytes) + i128::from(self.download_bytes)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoutingQueryObservation {
    pub tiers: Vec<TierSliceObservation>,
    pub selected_parts: usize,
    pub effective_chart_bucket_ms: i64,
    pub points: Vec<ChartPointObservation>,
    pub strict_unaligned_rejected: bool,
    pub strict_finer_tier_rejected: bool,
    pub routed_slice_tiers: Vec<(i32, i128)>,
}

pub trait OracleHarness: Sized {
    const EXCLUSIVE_TIERS: bool = false;

    fn new(use_disk: bool) -> Self;
    fn apply_event(&mut self, event: &OracleEvent);
    fn dispositions(&self) -> &[(String, u64, PersistDisposition)];

    fn replay_scenario(&mut self, scenario: &OracleScenario) {
        for event in &scenario.events {
            self.apply_event(event);
        }
    }

    fn sum_table(&self, table: &str) -> Counters;
    /// SQLite exposes its additive rollup counter to the legacy session-count check.
    fn session_count_for_gate(&self) -> i128 {
        self.sum_table("traffic_total_minute").flow_count
    }
    fn sum_flow_sessions(&self) -> Counters;
    fn flow_sessions(&self) -> Vec<FlowSessionRow>;
    fn bytes_by_application(
        &self,
        table: &str,
        timestamp_filter: Option<i64>,
    ) -> BTreeMap<String, i128>;
    fn bytes_by_domain(&self, table: &str) -> BTreeMap<String, i128>;
    fn bytes_by_destination(&self, table: &str) -> BTreeMap<Vec<u8>, i128>;
    fn device_count(&self) -> i64;
    fn scope_bytes(&self, scope: i64) -> i128;
    fn unidentified_scope_bytes(&self) -> i128;

    fn total_traffic_bytes(&self, from: u64, to: u64) -> Vec<i128>;
    fn session_bytes_by_last_seen(&self, from: u64, to: u64) -> i128;
    fn hour_table_bytes(&self, from: u64, to: u64) -> i128;
    fn unknown_ratio(&self, since: u64) -> f64;
    fn observe_endpoint_windows(
        &self,
        from: u64,
        to: u64,
        internet_only: bool,
    ) -> EndpointWindowObservation;
    fn observe_tier_routing(
        &self,
        from: u64,
        to: u64,
        chart_bucket_ms: i64,
        max_strict_tier: Option<i32>,
    ) -> RoutingQueryObservation;
}
