#![allow(clippy::too_many_lines)]

use std::collections::HashMap;
use std::path::PathBuf;

use netqmon_protocol::v1::quality_observation::Detail;
use netqmon_protocol::v1::{
    ActiveProbeWindow, DnsQualityWindow, QualityBatch, QualityCoverage, QualityMetrics,
    QualityObservation, TcpQualityWindow,
};
use netqmon_storage::quality::QualityStore;
use rusqlite::Error;
use serde_json::{Value, json};
use tempfile::TempDir;

const SECOND: u64 = 1_000;
const MINUTE: u64 = 60_000;
const BASE: u64 = 1_699_999_200_000;
const GATEWAY: &str = "gw-metrics";
const STREAM: &str = "0123456789abcdef0123456789abcdef";

fn temp_path(name: &str) -> (TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join(name);
    (dir, path)
}

fn batch(sequence: u64, observations: Vec<QualityObservation>) -> QualityBatch {
    QualityBatch {
        gateway_id: GATEWAY.to_owned(),
        stream_id: STREAM.to_owned(),
        sequence,
        quality_protocol_version: netqmon_protocol::quality::VERSION,
        observations,
        ..Default::default()
    }
}

fn filters(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn store_with(
    name: &str,
    observations: Vec<QualityObservation>,
    now_ms: u64,
) -> (TempDir, QualityStore) {
    let (dir, path) = temp_path(name);
    let mut store = QualityStore::open(&path).unwrap();
    if !observations.is_empty() {
        let allowed = vec![true; observations.len()];
        let batch = batch(1, observations);
        store.ingest(&batch, b"digest", &allowed, now_ms).unwrap();
    }
    (dir, store)
}

fn overview_for(name: &str, observations: Vec<QualityObservation>, now_ms: u64) -> Value {
    let (_dir, store) = store_with(name, observations, now_ms);
    store
        .query(GATEWAY, "overview", &filters(&[]), false)
        .unwrap()
}

fn assert_close(value: &Value, expected: f64) {
    let actual = value
        .as_f64()
        .unwrap_or_else(|| panic!("not a number: {value}"));
    assert!(
        (actual - expected).abs() < 1e-6,
        "expected {expected}, got {actual}"
    );
}

fn active_observation(
    at_ms: u64,
    target_id: &str,
    method: &str,
    metrics: QualityMetrics,
) -> QualityObservation {
    QualityObservation {
        observed_at_ms: at_ms,
        path: "wan".to_owned(),
        family: "ipv4".to_owned(),
        metrics: Some(metrics),
        detail: Some(Detail::Active(ActiveProbeWindow {
            target_id: target_id.to_owned(),
            method: method.to_owned(),
            outcome: "success".to_owned(),
            ..Default::default()
        })),
        ..Default::default()
    }
}

fn coverage_observation(
    at_ms: u64,
    path: &str,
    family: &str,
    reason: &str,
    metrics: QualityMetrics,
) -> QualityObservation {
    QualityObservation {
        observed_at_ms: at_ms,
        path: path.to_owned(),
        family: family.to_owned(),
        metrics: Some(metrics),
        detail: Some(Detail::Coverage(QualityCoverage {
            reasons: vec![reason.to_owned()],
            ..Default::default()
        })),
        ..Default::default()
    }
}

#[test]
fn target_pages_select_one_recent_source_per_id_before_pagination() {
    let old = active_observation(BASE, "a", "icmp", histogram_metrics(&[8], 1000, 1000));
    let mut recent = active_observation(
        BASE + SECOND,
        "a",
        "icmp",
        histogram_metrics(&[3], 2000, 2000),
    );
    recent.path = "wan2".into();
    let other = active_observation(BASE, "b", "icmp", histogram_metrics(&[1], 3000, 3000));
    let (_dir, store) = store_with("target-pages", vec![recent, old, other], BASE + 2 * SECOND);
    let query = |args: &[(&str, &str)]| {
        store
            .query(GATEWAY, "targets", &filters(args), false)
            .unwrap()
    };
    assert_eq!(query(&[])["items"].as_array().unwrap().len(), 3);
    let first = query(&[("group_by", "latest"), ("limit", "1")]);
    assert_eq!(first["items"][0]["path"], "wan2");
    assert_eq!(first["items"][0]["attempts"], 3);
    assert_eq!(first["items"][0]["source_status"], "single");
    assert_eq!(first["has_more"], true);
    let next = query(&[("group_by", "latest"), ("limit", "1"), ("page", "2")]);
    assert_eq!(next["items"][0]["id"], "b");
    assert_eq!(next["has_more"], false);
}

#[test]
fn latest_target_tracks_route_changes_within_a_bucket_and_pins_empty_paths() {
    let earlier = active_observation(BASE, "a", "icmp", histogram_metrics(&[8], 1000, 1000));
    let mut later = earlier.clone();
    later.observed_at_ms += SECOND;
    later.path.clear();
    later.metrics = Some(QualityMetrics {
        latency_sum_us: 6000,
        ..histogram_metrics(&[3], 2000, 2000)
    });
    let (_dir, store) = store_with("target-routes", vec![later, earlier], BASE + 2 * SECOND);
    let page = store
        .query(
            GATEWAY,
            "targets",
            &filters(&[("group_by", "latest")]),
            false,
        )
        .unwrap();
    assert_eq!(page["items"][0]["path"], "");
    let scope = filters(&[("target_id", "a"), ("measurements", "active"), ("path", "")]);
    let overview = store.query(GATEWAY, "overview", &scope, false).unwrap();
    assert_eq!(overview["attempts"], 3);
    assert_eq!(overview["source_status"], "single");
    let series = store.query(GATEWAY, "series", &scope, false).unwrap();
    assert_eq!(series["points"][0]["latency_ms"], 2.0);
}

#[test]
fn mixed_passive_sources_can_be_selected_for_both_summary_and_series() {
    let tcp = QualityObservation {
        observed_at_ms: BASE,
        path: "if-2".into(),
        family: "ipv4".into(),
        metrics: Some(histogram_metrics(&[3], 1_000, 1_000)),
        detail: Some(Detail::Tcp(TcpQualityWindow::default())),
        ..Default::default()
    };
    let mut ipv6 = tcp.clone();
    ipv6.family = "ipv6".into();
    let (_dir, store) = store_with("family", vec![tcp, ipv6], BASE + SECOND);
    let mut args = filters(&[("measurements", "passive"), ("method", "passive_tcp")]);
    let mixed = store.query(GATEWAY, "overview", &args, false).unwrap();
    assert_eq!(mixed["source_status"], "mixed");
    assert_eq!(mixed["source_options"].as_array().unwrap().len(), 2);
    let source = &mixed["source_options"][1];
    for key in ["method", "family", "path", "id"] {
        args.insert(key.into(), source[key].as_str().unwrap().into());
    }
    let overview = store.query(GATEWAY, "overview", &args, false).unwrap();
    assert_eq!(overview["attempts"], 3);
    let series = store.query(GATEWAY, "series", &args, false).unwrap();
    assert_eq!(series["points"][0]["latency_ms"], 1.0);
}

#[test]
fn passive_sources_resolve_only_unambiguous_interface_names_in_range() {
    let dns = |scope: &str| QualityObservation {
        observed_at_ms: BASE + MINUTE,
        path: "if-2".into(),
        family: "ipv4".into(),
        metrics: Some(histogram_metrics(&[3], 1_000, 1_000)),
        detail: Some(Detail::Dns(DnsQualityWindow {
            scope: scope.into(),
            ..Default::default()
        })),
        ..Default::default()
    };
    let link = |at, name: &str, index| QualityObservation {
        observed_at_ms: at,
        path: name.into(),
        metrics: Some(QualityMetrics::default()),
        detail: Some(Detail::Interface(netqmon_protocol::v1::InterfaceWindow {
            ifindex: index,
            generation: 1,
            ..Default::default()
        })),
        ..Default::default()
    };
    let (_dir, store) = store_with(
        "passive-interface",
        vec![
            dns("client_to_router"),
            dns("forwarded_dns"),
            link(BASE, "old", 2),
            link(BASE + MINUTE, "br-lan", 2),
            link(BASE + MINUTE, "wan", 20),
        ],
        BASE + 2 * MINUTE,
    );
    let mut args = filters(&[("measurements", "passive"), ("method", "passive_dns")]);
    let mixed = store.query(GATEWAY, "overview", &args, false).unwrap();
    assert_eq!(mixed["source_options"].as_array().unwrap().len(), 2);
    assert!(mixed["source_options"][0].get("interface_name").is_none());
    args.insert("from_ms".into(), (BASE + MINUTE).to_string());
    let recent = store.query(GATEWAY, "overview", &args, false).unwrap();
    assert_eq!(recent["source_options"].as_array().unwrap().len(), 2);
    for source in recent["source_options"].as_array().unwrap() {
        assert_eq!(source["path"], "if-2");
        assert_eq!(source["interface_name"], "br-lan");
    }
}

#[test]
fn dashboard_scopes_keep_active_passive_and_wan_separate() {
    let at = BASE + SECOND;
    let mut tcp = QualityObservation {
        observed_at_ms: at,
        path: "wan".into(),
        family: "ipv4".into(),
        metrics: Some(histogram_metrics(&[10], 1_000, 1_000)),
        detail: Some(Detail::Tcp(TcpQualityWindow::default())),
        ..Default::default()
    };
    let first = tcp.clone();
    tcp.observed_at_ms += SECOND;
    let (_dir, store) = store_with(
        "dashboard-scopes",
        vec![
            first,
            tcp,
            active_observation(at, "probe-a", "icmp", histogram_metrics(&[3], 1_000, 1_000)),
            active_observation(at, "probe-b", "icmp", histogram_metrics(&[4], 1_000, 1_000)),
            coverage_observation(
                at,
                "wan",
                "ipv4",
                "wan_available",
                QualityMetrics {
                    attempts: 1,
                    successes: 1,
                    ..Default::default()
                },
            ),
        ],
        BASE + 3 * SECOND,
    );
    let passive = filters(&[("measurements", "passive"), ("method", "passive_tcp")]);
    let summary = store.query(GATEWAY, "overview", &passive, false).unwrap();
    assert_eq!(summary["attempts"], 20);
    assert_eq!(summary["latency_ms"], 1.0);
    assert_eq!(summary["source_status"], "single");
    let series = store.query(GATEWAY, "series", &passive, false).unwrap();
    assert_eq!(series["points"][0]["attempts"], 20);
    assert_eq!(series["points"][0]["availability_pct"], 100.0);
    let active = filters(&[("measurements", "active")]);
    let summary = store.query(GATEWAY, "overview", &active, false).unwrap();
    assert_eq!(summary["attempts"], 7);
    assert_eq!(summary["source_status"], "mixed");
    assert!(summary["latency_ms"].is_null());
    assert!(summary["loss_pct"].is_null());
    assert!(summary["availability_pct"].is_null());
    let wan = filters(&[("measurements", "wan")]);
    let summary = store.query(GATEWAY, "overview", &wan, false).unwrap();
    assert_eq!(summary["availability_pct"], 100.0);
    assert!(summary["attempts"].is_null());
    assert!(summary["latency_ms"].is_null());
}

fn histogram_metrics(counts: &[u64], min_us: u64, max_us: u64) -> QualityMetrics {
    let mut histogram = [0u64; 20];
    for (bin, count) in counts.iter().enumerate() {
        histogram[bin] = *count;
    }
    let latency_count = counts.iter().sum();
    QualityMetrics {
        attempts: latency_count,
        successes: latency_count,
        eligible: latency_count,
        observed: latency_count,
        latency_count,
        latency_sum_us: latency_count * 1_000,
        latency_min_us: min_us,
        latency_max_us: max_us,
        histogram_schema: 1,
        histogram: histogram.to_vec(),
        ..Default::default()
    }
}

fn coverage_metrics(
    eligible: u64,
    observed: u64,
    excluded: u64,
    dropped: u64,
    latency_count: u64,
) -> QualityMetrics {
    QualityMetrics {
        attempts: eligible,
        successes: observed,
        eligible,
        observed,
        excluded,
        dropped,
        latency_count,
        latency_sum_us: latency_count * 1_000,
        latency_min_us: 1_000,
        latency_max_us: 1_000,
        ..Default::default()
    }
}

#[test]
fn histogram_quantiles_thresholds_rank_bounds_and_same_source() {
    let now = BASE + MINUTE;

    let overview = overview_for(
        "quantile-p50",
        vec![active_observation(
            BASE + SECOND,
            "target-1",
            "icmp",
            histogram_metrics(&[0, 10], 150, 240),
        )],
        now,
    );
    assert_eq!(overview["sample_count"], json!(10));
    assert_close(&overview["latency_p50_ms"], 0.24);
    assert!(overview["latency_p95_ms"].is_null());
    assert!(overview["latency_p99_ms"].is_null());
    assert_close(&overview["latency_min_ms"], 0.15);
    assert_close(&overview["latency_max_ms"], 0.24);

    let overview = overview_for(
        "quantile-p95",
        vec![active_observation(
            BASE + SECOND,
            "target-1",
            "icmp",
            histogram_metrics(&[0, 0, 0, 20], 500, 8_000),
        )],
        now,
    );
    assert_eq!(overview["sample_count"], json!(20));
    assert_close(&overview["latency_p50_ms"], 1.0);
    assert_close(&overview["latency_p95_ms"], 1.0);
    assert!(overview["latency_p99_ms"].is_null());

    let overview = overview_for(
        "quantile-p99",
        vec![active_observation(
            BASE + SECOND,
            "target-1",
            "icmp",
            histogram_metrics(&[10, 10, 20, 10, 44, 4, 2], 100, 10_000),
        )],
        now,
    );
    assert_eq!(overview["sample_count"], json!(100));
    assert_close(&overview["latency_p50_ms"], 1.0);
    assert_close(&overview["latency_p95_ms"], 4.0);
    assert_close(&overview["latency_p99_ms"], 8.0);

    let mut tail_counts = [0u64; 20];
    tail_counts[19] = 100;
    let overview = overview_for(
        "quantile-tail",
        vec![active_observation(
            BASE + SECOND,
            "target-1",
            "icmp",
            histogram_metrics(&tail_counts, 1_000, 40_000),
        )],
        now,
    );
    assert_close(&overview["latency_p50_ms"], 40.0);
    assert_close(&overview["latency_p95_ms"], 40.0);
    assert_close(&overview["latency_p99_ms"], 40.0);

    let (_dir, store) = store_with(
        "quantile-mixed",
        vec![
            active_observation(
                BASE + SECOND,
                "target-1",
                "icmp",
                histogram_metrics(&[0, 0, 0, 20], 500, 8_000),
            ),
            active_observation(
                BASE + 2 * SECOND,
                "target-1",
                "tcp",
                histogram_metrics(&[0, 0, 0, 20], 500, 8_000),
            ),
        ],
        now,
    );
    let mixed = store
        .query(GATEWAY, "overview", &filters(&[]), false)
        .unwrap();
    assert!(mixed["latency_p50_ms"].is_null());
    assert!(mixed["latency_p95_ms"].is_null());
    assert!(mixed["latency_p99_ms"].is_null());
    let icmp = store
        .query(GATEWAY, "overview", &filters(&[("method", "icmp")]), false)
        .unwrap();
    assert_eq!(icmp["source"], json!("icmp"));
    assert_eq!(icmp["sample_count"], json!(20));
    assert_close(&icmp["latency_p50_ms"], 1.0);
    assert_close(&icmp["latency_p95_ms"], 1.0);
    assert!(icmp["latency_p99_ms"].is_null());
}

#[test]
fn coverage_counts_status_and_results_are_reported() {
    let now = BASE + MINUTE;

    let empty = overview_for("coverage-empty", Vec::new(), now);
    assert_eq!(empty["coverage_status"], json!("no_data"));
    assert!(empty["coverage_pct"].is_null());
    assert_eq!(empty["sample_count"], json!(0));
    assert_eq!(empty["eligible_count"], json!(0));
    assert_eq!(empty["observed_count"], json!(0));
    assert_eq!(empty["excluded_count"], json!(0));
    assert_eq!(empty["drop_count"], json!(0));
    assert_eq!(empty["results"], json!({}));

    let mut healthy_obs = active_observation(
        BASE + SECOND,
        "target-1",
        "https",
        coverage_metrics(4, 4, 0, 0, 4),
    );
    if let Some(Detail::Active(active)) = healthy_obs.detail.as_mut() {
        active.status_code = Some(200);
    }
    let healthy = overview_for("coverage-healthy", vec![healthy_obs], now);
    assert_eq!(healthy["coverage_status"], json!("healthy"));
    assert_close(&healthy["coverage_pct"], 100.0);
    assert_eq!(healthy["sample_count"], json!(4));
    assert_eq!(healthy["eligible_count"], json!(4));
    assert_eq!(healthy["observed_count"], json!(4));
    assert_eq!(healthy["excluded_count"], json!(0));
    assert_eq!(healthy["drop_count"], json!(0));
    assert_eq!(healthy["results"], json!({"success": 1, "http_200": 1}));

    let partial = overview_for(
        "coverage-partial-observed",
        vec![active_observation(
            BASE + SECOND,
            "target-1",
            "icmp",
            coverage_metrics(5, 4, 0, 0, 4),
        )],
        now,
    );
    assert_eq!(partial["coverage_status"], json!("partial"));
    assert_close(&partial["coverage_pct"], 80.0);
    assert_eq!(partial["eligible_count"], json!(5));
    assert_eq!(partial["observed_count"], json!(4));

    let partial = overview_for(
        "coverage-partial-excluded",
        vec![active_observation(
            BASE + SECOND,
            "target-1",
            "icmp",
            coverage_metrics(4, 4, 1, 0, 4),
        )],
        now,
    );
    assert_eq!(partial["coverage_status"], json!("partial"));
    assert_close(&partial["coverage_pct"], 100.0);
    assert_eq!(partial["excluded_count"], json!(1));

    let partial = overview_for(
        "coverage-partial-dropped",
        vec![active_observation(
            BASE + SECOND,
            "target-1",
            "icmp",
            coverage_metrics(4, 4, 0, 2, 4),
        )],
        now,
    );
    assert_eq!(partial["coverage_status"], json!("partial"));
    assert_eq!(partial["drop_count"], json!(2));

    let unknown = overview_for(
        "coverage-unknown",
        vec![active_observation(
            BASE + SECOND,
            "target-1",
            "icmp",
            coverage_metrics(0, 0, 0, 0, 0),
        )],
        now,
    );
    assert_eq!(unknown["coverage_status"], json!("unknown"));
    assert!(unknown["coverage_pct"].is_null());
    assert_eq!(unknown["sample_count"], json!(0));

    let mut dns_detail_obs = QualityObservation {
        observed_at_ms: BASE + SECOND,
        path: "wan".to_owned(),
        family: "ipv4".to_owned(),
        metrics: Some(QualityMetrics {
            attempts: 2,
            successes: 2,
            eligible: 2,
            observed: 2,
            ..Default::default()
        }),
        detail: Some(Detail::Dns(DnsQualityWindow {
            scope: "lan".to_owned(),
            rcode: 2,
        })),
        ..Default::default()
    };
    let dns_results = overview_for("coverage-dns", vec![dns_detail_obs.clone()], now);
    assert_eq!(dns_results["results"], json!({"rcode_2": 2}));

    dns_detail_obs.metrics = Some(QualityMetrics {
        attempts: 2,
        successes: 0,
        eligible: 2,
        observed: 2,
        ..Default::default()
    });
    let dns_zero = overview_for("coverage-dns-zero", vec![dns_detail_obs], now);
    assert_eq!(dns_zero["results"], json!({}));

    let mut active_dns = active_observation(
        BASE + SECOND,
        "target-1",
        "dns",
        coverage_metrics(1, 1, 0, 0, 0),
    );
    if let Some(Detail::Active(active)) = active_dns.detail.as_mut() {
        active.outcome = "timeout".to_owned();
        active.status_code = Some(3);
    }
    let active_dns = overview_for("coverage-active-dns", vec![active_dns], now);
    assert_eq!(active_dns["results"], json!({"timeout": 1, "rcode_3": 1}));

    let coverage = overview_for(
        "coverage-reasons",
        vec![coverage_observation(
            BASE + SECOND,
            "wan",
            "ipv4",
            "route_change",
            coverage_metrics(2, 2, 0, 0, 0),
        )],
        now,
    );
    assert_eq!(coverage["results"], json!({"route_change": 1}));

    let mut reasons = coverage_observation(
        BASE + SECOND,
        "wan",
        "ipv4",
        "event_drop",
        coverage_metrics(3, 3, 0, 0, 0),
    );
    if let Some(Detail::Coverage(c)) = reasons.detail.as_mut() {
        c.reasons = vec![
            "event_drop".to_owned(),
            "interface_reset".to_owned(),
            "netlink_unavailable".to_owned(),
            "ignored_reason".to_owned(),
        ];
    }
    let coverage = overview_for("coverage-reasons-multi", vec![reasons], now);
    assert_eq!(
        coverage["results"],
        json!({
            "event_drop": 1,
            "interface_reset": 1,
            "netlink_unavailable": 1
        })
    );
}

#[test]
fn coverage_rolls_up_drop_sources_without_double_counting_legacy_totals() {
    let old = coverage_observation(
        BASE + SECOND,
        "wan",
        "ipv4",
        "event_drop",
        coverage_metrics(0, 0, 0, 4, 0),
    );
    let mut new = coverage_observation(
        BASE + 2 * SECOND,
        "wan",
        "ipv4",
        "event_drop",
        coverage_metrics(0, 0, 0, 5, 0),
    );
    if let Some(Detail::Coverage(c)) = new.detail.as_mut() {
        c.ring_drops = 2;
        c.window_drops = 3;
    }
    let overview = overview_for("drop-sources", vec![old, new], BASE + MINUTE);
    assert_eq!(overview["drop_count"], 9);
    assert_eq!(
        overview["results"],
        json!({"event_drop":2,"ring_drops":2,"window_drops":3})
    );
}

#[test]
fn probe_phase_durations_average_and_require_single_source() {
    let now = BASE + MINUTE;
    let mut first = active_observation(
        BASE + SECOND,
        "target-1",
        "https",
        coverage_metrics(1, 1, 0, 0, 0),
    );
    if let Some(Detail::Active(active)) = first.detail.as_mut() {
        active.dns_us = Some(1_000);
        active.connect_us = Some(2_000);
        active.tls_us = Some(3_000);
        active.ttfb_us = Some(4_000);
        active.total_us = Some(10_000);
        active.status_code = Some(200);
    }
    let mut second = active_observation(
        BASE + 2 * SECOND,
        "target-1",
        "https",
        coverage_metrics(1, 0, 0, 0, 0),
    );
    if let Some(Detail::Active(active)) = second.detail.as_mut() {
        active.dns_us = Some(3_000);
        active.connect_us = Some(4_000);
        active.total_us = Some(20_000);
        active.outcome = "timeout".to_owned();
        active.status_code = Some(503);
    }

    let (_dir, mut store) = store_with("phase-single", vec![first, second], now);
    let overview = store
        .query(GATEWAY, "overview", &filters(&[]), false)
        .unwrap();
    assert_eq!(overview["source"], json!("https"));
    assert_eq!(overview["attempts"], json!(2));
    assert_eq!(overview["successes"], json!(1));
    assert_eq!(
        overview["phase_ms"],
        json!({
            "dns": 2.0,
            "connect": 3.0,
            "tls": 3.0,
            "ttfb": 4.0,
            "total": 15.0
        })
    );
    assert_eq!(
        overview["results"],
        json!({
            "success": 1,
            "timeout": 1,
            "http_200": 1,
            "http_503": 1
        })
    );

    let mixed_obs = active_observation(
        BASE + 3 * SECOND,
        "target-2",
        "icmp",
        coverage_metrics(1, 1, 0, 0, 0),
    );
    let mixed_batch = batch(2, vec![mixed_obs]);
    store
        .ingest(&mixed_batch, b"digest-2", &[true], now)
        .unwrap();
    let mixed = store
        .query(GATEWAY, "overview", &filters(&[]), false)
        .unwrap();
    assert!(mixed["phase_ms"].is_null());
    assert!(mixed.get("source").is_none());
    assert_eq!(
        mixed["results"],
        json!({
            "success": 2,
            "timeout": 1,
            "http_200": 1,
            "http_503": 1
        })
    );
}

#[test]
fn availability_epochs_aggregate_and_require_unscoped_queries() {
    let now = BASE + MINUTE;
    let target = active_observation(
        BASE + SECOND,
        "target-1",
        "icmp",
        coverage_metrics(4, 4, 0, 0, 4),
    );
    let observations = vec![
        target,
        coverage_observation(
            BASE + 9_999,
            "wan",
            "ipv4",
            "wan_available",
            QualityMetrics {
                eligible: 1,
                observed: 1,
                attempts: 1,
                successes: 1,
                ..Default::default()
            },
        ),
        coverage_observation(
            BASE + 19_999,
            "wan",
            "ipv4",
            "wan_available",
            QualityMetrics {
                eligible: 1,
                observed: 1,
                attempts: 1,
                successes: 1,
                ..Default::default()
            },
        ),
        coverage_observation(
            BASE + 29_999,
            "wan",
            "ipv4",
            "wan_unavailable",
            QualityMetrics {
                eligible: 1,
                observed: 1,
                attempts: 1,
                ..Default::default()
            },
        ),
        coverage_observation(
            BASE + 39_999,
            "wan",
            "ipv4",
            "wan_unknown",
            QualityMetrics {
                eligible: 1,
                observed: 0,
                excluded: 1,
                ..Default::default()
            },
        ),
    ];
    let (_dir, store) = store_with("availability", observations, now);
    let overview = store
        .query(GATEWAY, "overview", &filters(&[]), false)
        .unwrap();
    assert_eq!(overview["source"], json!("icmp"));
    assert_eq!(overview["attempts"], json!(4));
    assert_eq!(overview["successes"], json!(4));
    assert_close(&overview["availability_pct"], 2.0 / 3.0 * 100.0);
    assert_eq!(
        overview["availability_epochs"],
        json!({"wan_available": 2, "wan_unavailable": 1, "wan_unknown": 1})
    );

    let scoped_target = store
        .query(
            GATEWAY,
            "overview",
            &filters(&[("target_id", "target-1")]),
            false,
        )
        .unwrap();
    assert_eq!(scoped_target["attempts"], json!(4));
    assert_close(&scoped_target["availability_pct"], 100.0);
    assert!(scoped_target.get("availability_epochs").is_none());

    let scoped_method = store
        .query(GATEWAY, "overview", &filters(&[("method", "icmp")]), false)
        .unwrap();
    assert_eq!(scoped_method["attempts"], json!(4));
    assert_close(&scoped_method["availability_pct"], 100.0);
    assert!(scoped_method.get("availability_epochs").is_none());

    let from = BASE.to_string();
    let to = (BASE + 40_000).to_string();
    let series = store
        .query(
            GATEWAY,
            "series",
            &filters(&[("from_ms", &from), ("to_ms", &to)]),
            false,
        )
        .unwrap();
    let points = series["points"].as_array().unwrap();
    assert_eq!(points.len(), 4);
    assert_eq!(points[0]["at_ms"], json!(BASE));
    assert_eq!(points[0]["attempts"], json!(4));
    assert_close(&points[0]["availability_pct"], 100.0);
    assert_eq!(
        points[0]["availability_epochs"],
        json!({"wan_available": 1})
    );
    assert_eq!(points[1]["at_ms"], json!(BASE + 10_000));
    assert_eq!(
        points[1]["availability_epochs"],
        json!({"wan_available": 1})
    );
    assert_eq!(
        points[2]["availability_epochs"],
        json!({"wan_unavailable": 1})
    );
    assert_close(&points[2]["availability_pct"], 0.0);
    assert_eq!(points[3]["availability_epochs"], json!({"wan_unknown": 1}));
    assert!(points[3]["availability_pct"].is_null());
}

#[test]
fn series_points_limit_downsampling_and_clamping() {
    let observations = (0..10)
        .map(|index| {
            active_observation(
                BASE + index * 10 * SECOND,
                "target-1",
                "icmp",
                coverage_metrics(1, 1, 0, 0, 1),
            )
        })
        .collect();
    let now = BASE + 100 * SECOND;
    let (_dir, store) = store_with("series-points", observations, now);
    let from = BASE.to_string();
    let to = (BASE + 100 * SECOND).to_string();
    let window = filters(&[("from_ms", &from), ("to_ms", &to)]);

    let series = store.query(GATEWAY, "series", &window, false).unwrap();
    let points = series["points"].as_array().unwrap();
    assert_eq!(points.len(), 10);
    for (index, point) in points.iter().enumerate() {
        assert_eq!(point["at_ms"], json!(BASE + index as u64 * 10 * SECOND));
        assert_eq!(point["attempts"], json!(1));
    }

    let mut limited = window.clone();
    limited.insert("points".to_owned(), "3".to_owned());
    let series = store.query(GATEWAY, "series", &limited, false).unwrap();
    let points = series["points"].as_array().unwrap();
    assert_eq!(points.len(), 3);
    assert_eq!(
        points
            .iter()
            .map(|p| p["at_ms"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        vec![BASE, BASE + 40 * SECOND, BASE + 80 * SECOND]
    );
    assert_eq!(
        points
            .iter()
            .map(|p| p["attempts"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        vec![4, 4, 2]
    );

    let mut zero = window.clone();
    zero.insert("points".to_owned(), "0".to_owned());
    let series = store.query(GATEWAY, "series", &zero, false).unwrap();
    let points = series["points"].as_array().unwrap();
    assert_eq!(points.len(), 1);
    assert_eq!(points[0]["at_ms"], json!(BASE));
    assert_eq!(points[0]["attempts"], json!(10));

    let mut invalid = window;
    invalid.insert("points".to_owned(), "not-a-number".to_owned());
    assert!(matches!(
        store.query(GATEWAY, "series", &invalid, false),
        Err(Error::InvalidQuery)
    ));

    let (_sparse_dir, sparse) = store_with(
        "series-points-cap",
        vec![
            active_observation(
                BASE + 10 * SECOND,
                "target-1",
                "icmp",
                coverage_metrics(1, 1, 0, 0, 1),
            ),
            active_observation(
                BASE + 719 * 10 * SECOND,
                "target-1",
                "icmp",
                coverage_metrics(1, 1, 0, 0, 1),
            ),
        ],
        BASE + 721 * 10 * SECOND,
    );
    let from = BASE.to_string();
    let to = (BASE + 721 * 10 * SECOND).to_string();
    let mut at_cap = filters(&[("from_ms", &from), ("to_ms", &to), ("points", "720")]);
    let capped = sparse.query(GATEWAY, "series", &at_cap, false).unwrap();
    at_cap.insert("points".to_owned(), "1000000".to_owned());
    let clamped = sparse.query(GATEWAY, "series", &at_cap, false).unwrap();
    assert_eq!(clamped, capped);
    let points = clamped["points"].as_array().unwrap();
    assert_eq!(points.len(), 2);
    assert_eq!(
        points
            .iter()
            .map(|p| p["at_ms"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        vec![BASE, BASE + 718 * 10 * SECOND]
    );
    assert_eq!(
        points
            .iter()
            .map(|p| p["attempts"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        vec![1, 1]
    );
}

#[test]
fn quality_buckets_read_legacy_full_json_and_write_compact_defaults() {
    let now = BASE + MINUTE;
    let observation = active_observation(
        BASE + SECOND,
        "target-1",
        "icmp",
        coverage_metrics(4, 4, 0, 0, 4),
    );
    let (_dir, store) = store_with("bucket-json", vec![observation], now);
    let baseline = store
        .query(GATEWAY, "overview", &filters(&[]), false)
        .unwrap();
    let rows = {
        let mut stmt = store
            .connection()
            .prepare(
                "SELECT dimension,deep,width_ms,at_ms,id,method,family,path,
                 stats FROM quality_bucket",
            )
            .unwrap();
        stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, String>(8)?,
            ))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect::<Vec<_>>()
    };
    assert!(!rows.is_empty());
    let keys = [
        "results",
        "phases",
        "windows",
        "attempts",
        "successes",
        "timeouts",
        "latency_count",
        "latency_sum_us",
        "jitter_sum_us",
        "jitter_count",
        "eligible",
        "observed",
        "excluded",
        "dropped",
        "rx_sum",
        "rx_count",
        "tx_sum",
        "tx_count",
        "retransmitted",
        "segments",
        "syn_retries",
        "resets",
        "zero_windows",
        "ecn_ce",
        "ece",
        "cwr",
        "incomplete",
        "client_latency_us",
        "client_latency_count",
        "histogram",
        "latency_min_us",
        "latency_max_us",
        "drops",
        "backlog_bytes",
        "qlen",
    ];
    for (dimension, deep, width_ms, at_ms, id, method, family, path, compact) in rows {
        let compact_value: Value = serde_json::from_str(&compact).unwrap();
        let compact_object = compact_value.as_object().unwrap();
        for omitted in ["phases", "histogram", "timeouts", "jitter_sum_us", "rx_sum"] {
            assert!(
                !compact_object.contains_key(omitted),
                "compact bucket kept default {omitted}: {compact}"
            );
        }
        let mut full = json!({
            "results": {},
            "phases": {},
            "windows": 0,
            "attempts": 0,
            "successes": 0,
            "timeouts": 0,
            "latency_count": 0,
            "latency_sum_us": 0,
            "jitter_sum_us": 0,
            "jitter_count": 0,
            "eligible": 0,
            "observed": 0,
            "excluded": 0,
            "dropped": 0,
            "rx_sum": 0,
            "rx_count": 0,
            "tx_sum": 0,
            "tx_count": 0,
            "retransmitted": 0,
            "segments": 0,
            "syn_retries": 0,
            "resets": 0,
            "zero_windows": 0,
            "ecn_ce": 0,
            "ece": 0,
            "cwr": 0,
            "incomplete": 0,
            "client_latency_us": 0,
            "client_latency_count": 0,
            "histogram": [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],
            "latency_min_us": null,
            "latency_max_us": null,
            "drops": null,
            "backlog_bytes": null,
            "qlen": null
        });
        let full_object = full.as_object_mut().unwrap();
        for (key, value) in compact_object {
            full_object.insert(key.clone(), value.clone());
        }
        let full_object = full.as_object().unwrap();
        for key in keys {
            assert!(full_object.contains_key(key), "legacy bucket missing {key}");
        }
        store
            .connection()
            .execute(
                "UPDATE quality_bucket SET stats=?1 WHERE gateway_id=?2
                 AND dimension=?3 AND deep=?4 AND width_ms=?5 AND at_ms=?6
                 AND id=?7 AND method=?8 AND family=?9 AND path=?10",
                rusqlite::params![
                    full.to_string(),
                    GATEWAY,
                    dimension,
                    deep,
                    width_ms,
                    at_ms,
                    id,
                    method,
                    family,
                    path,
                ],
            )
            .unwrap();
    }
    let legacy = store
        .query(GATEWAY, "overview", &filters(&[]), false)
        .unwrap();
    assert_eq!(legacy, baseline);
}

#[test]
fn target_filtered_series_does_not_create_availability_empty_points() {
    let now = BASE + MINUTE;
    let observations = vec![
        active_observation(
            BASE + SECOND,
            "target-1",
            "icmp",
            coverage_metrics(4, 4, 0, 0, 4),
        ),
        coverage_observation(
            BASE + 25_999,
            "wan",
            "ipv4",
            "wan_available",
            QualityMetrics {
                eligible: 1,
                observed: 1,
                attempts: 1,
                successes: 1,
                ..Default::default()
            },
        ),
        active_observation(
            BASE + 31 * SECOND,
            "target-1",
            "icmp",
            coverage_metrics(4, 4, 0, 0, 4),
        ),
    ];
    let (_dir, store) = store_with("target-availability-series", observations, now);
    let from = BASE.to_string();
    let to = (BASE + 40_000).to_string();
    let all = store
        .query(
            GATEWAY,
            "series",
            &filters(&[("from_ms", &from), ("to_ms", &to)]),
            false,
        )
        .unwrap();
    assert_eq!(all["points"].as_array().unwrap().len(), 3);

    let scoped = store
        .query(
            GATEWAY,
            "series",
            &filters(&[
                ("target_id", "target-1"),
                ("from_ms", &from),
                ("to_ms", &to),
            ]),
            false,
        )
        .unwrap();
    let points = scoped["points"].as_array().unwrap();
    assert_eq!(
        points
            .iter()
            .map(|point| point["at_ms"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        vec![BASE, BASE + 30_000]
    );
    for point in points {
        assert_eq!(point["attempts"], json!(4));
        assert_close(&point["availability_pct"], 100.0);
        assert!(point.get("availability_epochs").is_none());
        assert!(point["sample_count"].as_u64().is_some());
    }
}
