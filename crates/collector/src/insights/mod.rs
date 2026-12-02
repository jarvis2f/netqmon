#![allow(clippy::pedantic)]

pub mod capture;
mod clickhouse;
pub mod device;
pub mod dns;
pub mod model;

pub(crate) use capture::query_capture_insights_with_received_at as detect_capture_clickhouse;
pub(crate) use clickhouse::detect as detect_clickhouse;
pub use model::{
    AffectedClient, Insight, InsightCategory, InsightSeverity, InsightWindow, format_mac, to_i64,
    to_u64,
};

const DEFAULT_HIGH_UPLOAD_BYTES: u64 = 1024 * 1024 * 1024;
const DEFAULT_COLLECTOR_LAG_MS: u64 = 30_000;

#[must_use]
pub fn high_upload_threshold_bytes() -> u64 {
    std::env::var("NETQMON_INSIGHTS_HIGH_UPLOAD_BYTES")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|value| *value > 0)
        .unwrap_or(DEFAULT_HIGH_UPLOAD_BYTES)
}

#[must_use]
pub fn collector_lag_threshold_ms() -> u64 {
    std::env::var("NETQMON_INSIGHTS_COLLECTOR_LAG_MS")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|value| *value > 0)
        .unwrap_or(DEFAULT_COLLECTOR_LAG_MS)
}
