//! Frozen V1 baseline and current storage correctness gates.
//!
//! Run with:
//! `DYLD_FALLBACK_LIBRARY_PATH=/opt/homebrew/lib NETQMON_DPI_ENABLED=false cargo test -p netqmon-storage --test oracle_equivalence -- --nocapture --test-threads=1`

#![allow(
    clippy::cast_possible_wrap,
    clippy::cast_precision_loss,
    clippy::too_many_lines
)]

#[path = "oracle/equivalence_harness.rs"]
mod equivalence_harness;
#[path = "oracle/fixtures.rs"]
mod fixtures;
#[path = "oracle/gates.rs"]
mod gates;
#[path = "oracle/harness.rs"]
mod harness;
#[path = "oracle/model.rs"]
mod model;
#[path = "oracle/parquet_parity.rs"]
mod parquet_parity;
// Compile the private reference store without expanding the production API.
#[path = "../src"]
mod reference_source {
    pub mod dictionary;
    pub mod store;
}
use reference_source::{dictionary, store};
mod fact {
    pub use netqmon_storage::engine::{
        ApplicationId, CategoryId, DeviceId, DomainId, FlowSessionFact, FlowSessionKey, GatewayId,
        IpVersion, OrganizationId, ProtocolId, RemoteIpId, TrafficFact,
    };
}

use equivalence_harness::EquivalenceHarness;
use gates::{GateStatus, evaluate_all_gates, judge_gate_report};

/// Frozen V1 SQLite oracle gate results captured on commit `bd2a951` prior to
/// removing the legacy SQLite traffic backend.
///
/// Generated at `bd2a951` using:
/// `DYLD_FALLBACK_LIBRARY_PATH=/opt/homebrew/lib NETQMON_DPI_ENABLED=false cargo test --locked -p netqmon-storage --test oracle_equivalence -- --nocapture --test-threads=1`
/// (Totals: 6 PASS, 7 FAIL, 3 PENDING-P05 across 9 scenarios).
const FROZEN_V1_BASELINE: &[(&str, &str, GateStatus)] = &[
    ("HG-1", "short_flow_conservation", GateStatus::Pass),
    ("HG-1", "late_window_and_crash_checkpoint", GateStatus::Fail),
    (
        "HG-2",
        "zero_byte_control_and_unique_flow_count",
        GateStatus::Fail,
    ),
    ("HG-3", "dedup_ooo_boot_restart", GateStatus::Pass),
    ("HG-3", "post_retention_replay_dedup", GateStatus::Fail),
    ("HG-4", "five_tuple_port_reuse_isolation", GateStatus::Fail),
    (
        "HG-5",
        "progressive_idempotent_reclassify",
        GateStatus::Pass,
    ),
    (
        "HG-5",
        "long_flow_and_cross_retention_transfer",
        GateStatus::Fail,
    ),
    ("HG-6", "sqlite_tier_rollup_conservation", GateStatus::Pass),
    (
        "HG-6",
        "historical_read_after_minute_retention",
        GateStatus::Fail,
    ),
    (
        "HG-6",
        "rust_parquet_1m_5m_1h_1d_routing",
        GateStatus::PendingP05,
    ),
    ("HG-7", "storage_half_open_boundaries", GateStatus::Pass),
    (
        "HG-7",
        "collector_http_query_window_uniformity",
        GateStatus::PendingP05,
    ),
    ("HG-8", "device_ipv6_and_scope_closure", GateStatus::Pass),
    (
        "HG-8",
        "unknown_vs_protocol_orthogonality_and_cdn",
        GateStatus::Fail,
    ),
    (
        "HG-9",
        "rust_parquet_vs_in_memory_oracle_parity",
        GateStatus::PendingP05,
    ),
];

#[test]
fn traffic_gate_table() {
    let traffic_reports = evaluate_all_gates::<EquivalenceHarness>(parquet_parity::check());

    assert_eq!(FROZEN_V1_BASELINE.len(), traffic_reports.len());
    println!("Gate | Subcheck | Fixture | SQLite (frozen bd2a951) | Traffic store");
    for (&(base_gate, base_subcheck, base_status), report) in
        FROZEN_V1_BASELINE.iter().zip(&traffic_reports)
    {
        assert_eq!((base_gate, base_subcheck), (report.gate, report.subcheck));
        println!(
            "{} | {} | {} | {} | {}",
            report.gate,
            report.subcheck,
            report.fixture,
            base_status.as_str(),
            report.status.as_str(),
        );
        println!("  {}", report.summary);
    }
    println!(
        "Fixture suite: {} scenarios",
        fixtures::all_fixtures().len()
    );
    let frozen_count = |status| {
        FROZEN_V1_BASELINE
            .iter()
            .filter(|(_, _, s)| *s == status)
            .count()
    };
    println!(
        "SQLite (frozen bd2a951): {} PASS, {} FAIL, {} PENDING-P05",
        frozen_count(GateStatus::Pass),
        frozen_count(GateStatus::Fail),
        frozen_count(GateStatus::PendingP05),
    );
    let traffic_count = |status| {
        traffic_reports
            .iter()
            .filter(|report| report.status == status)
            .count()
    };
    println!(
        "Traffic store: {} PASS, {} FAIL, {} PENDING-P05",
        traffic_count(GateStatus::Pass),
        traffic_count(GateStatus::Fail),
        traffic_count(GateStatus::PendingP05),
    );

    assert_eq!(frozen_count(GateStatus::Pass), 6);
    assert_eq!(frozen_count(GateStatus::Fail), 7);
    assert_eq!(frozen_count(GateStatus::PendingP05), 3);

    for report in &traffic_reports {
        judge_gate_report(report).unwrap_or_else(|error| panic!("{error}"));
    }
}
