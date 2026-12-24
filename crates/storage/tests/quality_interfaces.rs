#![allow(clippy::too_many_lines)]

use std::collections::HashMap;
use std::path::PathBuf;

use netqmon_protocol::v1::quality_observation::Detail;
use netqmon_protocol::v1::{
    ActiveProbeWindow, InterfaceWindow, QualityBatch, QualityMetrics, QualityObservation,
    TcpQualityWindow,
};
use netqmon_storage::quality::QualityStore;
use serde_json::{Value, json};
use tempfile::TempDir;

const SECOND: u64 = 1_000;
const BASE: u64 = 1_699_999_200_000;
const NOW: u64 = BASE + 30 * SECOND;
const GATEWAY: &str = "gw-interfaces";
const STREAM: &str = "0123456789abcdef0123456789abcdef";

fn temp_path(name: &str) -> (TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join(name);
    (dir, path)
}

fn filters(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn ingest(store: &mut QualityStore, sequence: u64, observations: Vec<QualityObservation>) {
    let allowed = vec![true; observations.len()];
    let batch = QualityBatch {
        gateway_id: GATEWAY.to_owned(),
        stream_id: STREAM.to_owned(),
        sequence,
        quality_protocol_version: netqmon_protocol::quality::VERSION,
        observations,
        ..Default::default()
    };
    store
        .ingest(&batch, &sequence.to_be_bytes(), &allowed, NOW)
        .unwrap();
}

fn active_obs(at_ms: u64, family: &str, attempts: u64) -> QualityObservation {
    QualityObservation {
        observed_at_ms: at_ms,
        path: "wan".to_owned(),
        family: family.to_owned(),
        metrics: Some(QualityMetrics {
            attempts,
            successes: attempts,
            eligible: attempts,
            observed: attempts,
            latency_count: attempts,
            latency_sum_us: attempts * 1_000,
            latency_min_us: 1_000,
            latency_max_us: 1_000,
            ..Default::default()
        }),
        detail: Some(Detail::Active(ActiveProbeWindow {
            target_id: "target-1".to_owned(),
            method: "icmp".to_owned(),
            outcome: "success".to_owned(),
            ..Default::default()
        })),
        ..Default::default()
    }
}

fn interface_obs(at_ms: u64, window: InterfaceWindow) -> QualityObservation {
    QualityObservation {
        observed_at_ms: at_ms,
        path: "wan".to_owned(),
        family: String::new(),
        metrics: Some(QualityMetrics {
            observed: 1,
            eligible: 1,
            ..Default::default()
        }),
        detail: Some(Detail::Interface(window)),
        ..Default::default()
    }
}

#[allow(clippy::too_many_arguments)]
fn link_window(
    ifindex: u32,
    generation: u64,
    rx_bps: u64,
    tx_bps: u64,
    drops: u64,
    errors: u64,
    backlog_bytes: u64,
    qlen: u64,
) -> InterfaceWindow {
    InterfaceWindow {
        ifindex,
        generation,
        rx_bps: Some(rx_bps),
        tx_bps: Some(tx_bps),
        rx_bytes: Some(1_500),
        tx_bytes: Some(3_000),
        rx_packets: Some(15),
        tx_packets: Some(25),
        drops: Some(drops),
        errors: Some(errors),
        backlog_bytes: Some(backlog_bytes),
        qlen: Some(qlen),
        ..Default::default()
    }
}

fn queue_window(
    ifindex: u32,
    generation: u64,
    handle: u32,
    parent: u32,
    backlog_bytes: u64,
    qlen: u64,
    qdisc_drops: u64,
) -> InterfaceWindow {
    InterfaceWindow {
        ifindex,
        generation,
        kind: "fq_codel".to_owned(),
        handle,
        parent,
        backlog_bytes: Some(backlog_bytes),
        qlen: Some(qlen),
        qdisc_drops: Some(qdisc_drops),
        requeues: Some(1),
        overlimits: Some(2),
        ..Default::default()
    }
}

fn item<'a>(items: &'a [Value], id: &str) -> &'a Value {
    items
        .iter()
        .find(|item| item["id"] == json!(id))
        .unwrap_or_else(|| panic!("missing interface item {id}"))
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

#[test]
fn series_combines_same_generation_link_and_queues() {
    let (_dir, path) = temp_path("quality-interfaces.sqlite3");
    let mut store = QualityStore::open(&path).unwrap();
    ingest(
        &mut store,
        1,
        vec![
            active_obs(BASE + SECOND, "ipv4", 1),
            active_obs(BASE + SECOND, "ipv6", 2),
        ],
    );
    ingest(
        &mut store,
        2,
        vec![
            interface_obs(
                BASE + 3 * SECOND,
                link_window(3, 7, 50_000_000, 10_000_000, 5, 1, 4_096, 4),
            ),
            interface_obs(BASE + 3 * SECOND, queue_window(3, 7, 1, 2, 8_192, 9, 2)),
            interface_obs(BASE + 3 * SECOND, queue_window(3, 7, 1, 3, 2_048, 3, 7)),
        ],
    );

    let series_filters = filters(&[
        ("from_ms", &BASE.to_string()),
        ("to_ms", &(BASE + 10_000).to_string()),
        ("family", "ipv4"),
        ("download_bps", "100000000"),
        ("upload_bps", "50000000"),
    ]);
    let series = store
        .query(GATEWAY, "series", &series_filters, false)
        .unwrap();
    let points = series["points"].as_array().unwrap();
    assert_eq!(points.len(), 1);
    let point = &points[0];
    assert_eq!(point["at_ms"], json!(BASE));
    assert_eq!(point["attempts"], json!(1));
    assert_eq!(point["rx_bps"], json!(50_000_000.0));
    assert_eq!(point["tx_bps"], json!(10_000_000.0));
    assert_eq!(point["drops"], json!(5));
    assert_eq!(point["backlog_bytes"], json!(8_192));
    assert_eq!(point["qlen"], json!(9));
    assert_close(&point["utilization_pct"], 50.0);
    assert!(point["results"].get("qdisc_drops").is_none());

    let list_filters = filters(&[
        ("from_ms", &BASE.to_string()),
        ("to_ms", &(BASE + 10_000).to_string()),
        ("download_bps", "100000000"),
        ("upload_bps", "50000000"),
    ]);
    let list = store
        .query(GATEWAY, "interfaces", &list_filters, false)
        .unwrap();
    let items = list["items"].as_array().unwrap();
    assert_eq!(items.len(), 3);

    let link = item(items, "3-7--0-0");
    assert_eq!(link["rx_bps"], json!(50_000_000.0));
    assert_eq!(link["tx_bps"], json!(10_000_000.0));
    assert_eq!(link["drops"], json!(5));
    assert_eq!(link["backlog_bytes"], json!(4_096));
    assert_eq!(link["qlen"], json!(4));
    assert_close(&link["utilization_pct"], 50.0);
    for (key, value) in [
        ("interface_errors", 1),
        ("rx_bytes", 1_500),
        ("tx_bytes", 3_000),
        ("rx_packets", 15),
        ("tx_packets", 25),
    ] {
        assert_eq!(link["results"][key], json!(value));
    }

    let first = item(items, "3-7-fq_codel-1-2");
    assert_eq!(first["rx_bps"], Value::Null);
    assert_eq!(first["tx_bps"], Value::Null);
    assert_eq!(first["drops"], Value::Null);
    assert_eq!(first["backlog_bytes"], json!(8_192));
    assert_eq!(first["qlen"], json!(9));
    assert_eq!(first["results"]["qdisc_drops"], json!(2));
    assert_eq!(first["results"]["requeues"], json!(1));
    assert_eq!(first["results"]["overlimits"], json!(2));
    assert_eq!(first["utilization_pct"], Value::Null);

    let second = item(items, "3-7-fq_codel-1-3");
    assert_eq!(second["drops"], Value::Null);
    assert_eq!(second["backlog_bytes"], json!(2_048));
    assert_eq!(second["qlen"], json!(3));
    assert_eq!(second["results"]["qdisc_drops"], json!(7));
    assert_eq!(second["results"]["requeues"], json!(1));
    assert_eq!(second["results"]["overlimits"], json!(2));

    let mut grouped_filters = list_filters;
    grouped_filters.insert("group_by".into(), "path".into());
    grouped_filters.insert("limit".into(), "1".into());
    let grouped = store
        .query(GATEWAY, "interfaces", &grouped_filters, false)
        .unwrap();
    assert_eq!(grouped["has_more"], false);
    let rows = grouped["items"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    let wan = item(rows, "wan");
    assert_eq!(wan["rx_bps"], json!(50_000_000.0));
    assert_eq!(wan["drops"], 5);
    assert!(wan["results"].get("qdisc_drops").is_none());
}

#[test]
fn mixed_generations_stay_separate_in_lists_and_do_not_combine_in_series() {
    let (_dir, path) = temp_path("quality-interfaces-generations.sqlite3");
    let mut store = QualityStore::open(&path).unwrap();
    ingest(&mut store, 1, vec![active_obs(BASE + SECOND, "ipv4", 1)]);
    ingest(
        &mut store,
        2,
        vec![
            interface_obs(
                BASE + 3 * SECOND,
                link_window(3, 7, 50_000_000, 10_000_000, 5, 1, 4_096, 4),
            ),
            interface_obs(BASE + 3 * SECOND, queue_window(3, 7, 1, 2, 8_192, 9, 4)),
            interface_obs(
                BASE + 4 * SECOND,
                link_window(3, 8, 20_000_000, 5_000_000, 1, 2, 1_024, 2),
            ),
            interface_obs(BASE + 4 * SECOND, queue_window(3, 8, 1, 2, 2_048, 3, 6)),
        ],
    );

    let list_filters = filters(&[
        ("from_ms", &BASE.to_string()),
        ("to_ms", &(BASE + 10_000).to_string()),
        ("download_bps", "100000000"),
        ("upload_bps", "50000000"),
    ]);
    let list = store
        .query(GATEWAY, "interfaces", &list_filters, false)
        .unwrap();
    let items = list["items"].as_array().unwrap();
    assert_eq!(items.len(), 4);

    let current_link = item(items, "3-7--0-0");
    assert_eq!(current_link["drops"], json!(5));
    assert_eq!(current_link["backlog_bytes"], json!(4_096));
    assert_eq!(current_link["qlen"], json!(4));
    assert_close(&current_link["utilization_pct"], 50.0);

    let current_queue = item(items, "3-7-fq_codel-1-2");
    assert_eq!(current_queue["backlog_bytes"], json!(8_192));
    assert_eq!(current_queue["qlen"], json!(9));
    assert_eq!(current_queue["results"]["qdisc_drops"], json!(4));

    let next_link = item(items, "3-8--0-0");
    assert_eq!(next_link["drops"], json!(1));
    assert_eq!(next_link["backlog_bytes"], json!(1_024));
    assert_eq!(next_link["qlen"], json!(2));
    assert_close(&next_link["utilization_pct"], 20.0);

    let next_queue = item(items, "3-8-fq_codel-1-2");
    assert_eq!(next_queue["backlog_bytes"], json!(2_048));
    assert_eq!(next_queue["qlen"], json!(3));
    assert_eq!(next_queue["results"]["qdisc_drops"], json!(6));

    let mut grouped_filters = list_filters;
    grouped_filters.insert("group_by".into(), "path".into());
    let grouped = store
        .query(GATEWAY, "interfaces", &grouped_filters, false)
        .unwrap();
    let rows = grouped["items"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    let wan = item(rows, "wan");
    assert_eq!(wan["rx_bps"], 35_000_000.0);
    assert_eq!(wan["drops"], 6);
    assert!(wan["results"].get("qdisc_drops").is_none());

    let series_filters = filters(&[
        ("from_ms", &BASE.to_string()),
        ("to_ms", &(BASE + 10_000).to_string()),
        ("family", "ipv4"),
        ("download_bps", "100000000"),
        ("upload_bps", "50000000"),
    ]);
    let series = store
        .query(GATEWAY, "series", &series_filters, false)
        .unwrap();
    let points = series["points"].as_array().unwrap();
    assert_eq!(points.len(), 1);
    let point = &points[0];
    assert_eq!(point["at_ms"], json!(BASE));
    assert_eq!(point["attempts"], json!(1));
    assert_eq!(point["rx_bps"], Value::Null);
    assert_eq!(point["tx_bps"], Value::Null);
    assert_eq!(point["drops"], Value::Null);
    assert_eq!(point["backlog_bytes"], Value::Null);
    assert_eq!(point["qlen"], Value::Null);
    assert_eq!(point["utilization_pct"], Value::Null);
    assert!(point["results"].get("qdisc_drops").is_none());
}

#[test]
fn generations_in_separate_points_keep_their_own_metrics() {
    let (_dir, path) = temp_path("quality-interfaces-points.sqlite3");
    let mut store = QualityStore::open(&path).unwrap();
    ingest(&mut store, 1, vec![active_obs(BASE + SECOND, "ipv4", 1)]);
    ingest(
        &mut store,
        2,
        vec![
            interface_obs(
                BASE + 2 * SECOND,
                link_window(3, 7, 50_000_000, 10_000_000, 5, 1, 4_096, 4),
            ),
            interface_obs(BASE + 2 * SECOND, queue_window(3, 7, 1, 2, 8_192, 9, 4)),
            interface_obs(
                BASE + 12 * SECOND,
                link_window(3, 8, 20_000_000, 5_000_000, 1, 2, 1_024, 2),
            ),
            interface_obs(BASE + 12 * SECOND, queue_window(3, 8, 1, 2, 2_048, 3, 6)),
        ],
    );

    let series_filters = filters(&[
        ("from_ms", &BASE.to_string()),
        ("to_ms", &(BASE + 20_000).to_string()),
        ("family", "ipv4"),
        ("download_bps", "100000000"),
        ("upload_bps", "50000000"),
    ]);
    let series = store
        .query(GATEWAY, "series", &series_filters, false)
        .unwrap();
    let points = series["points"].as_array().unwrap();
    assert_eq!(points.len(), 2);

    let first = &points[0];
    assert_eq!(first["at_ms"], json!(BASE));
    assert_eq!(first["attempts"], json!(1));
    assert_eq!(first["rx_bps"], json!(50_000_000.0));
    assert_eq!(first["tx_bps"], json!(10_000_000.0));
    assert_eq!(first["drops"], json!(5));
    assert_eq!(first["backlog_bytes"], json!(8_192));
    assert_eq!(first["qlen"], json!(9));
    assert_close(&first["utilization_pct"], 50.0);
    assert!(first["results"].get("qdisc_drops").is_none());

    let second = &points[1];
    assert_eq!(second["at_ms"], json!(BASE + 10_000));
    assert_eq!(second["rx_bps"], json!(20_000_000.0));
    assert_eq!(second["tx_bps"], json!(5_000_000.0));
    assert_eq!(second["drops"], json!(1));
    assert_eq!(second["backlog_bytes"], json!(2_048));
    assert_eq!(second["qlen"], json!(3));
    assert_close(&second["utilization_pct"], 20.0);
    assert!(second["results"].get("qdisc_drops").is_none());
}

#[test]
fn interface_detail_groups_before_paging_and_hides_noqueue() {
    let (_dir, path) = temp_path("quality-source.sqlite3");
    let mut store = QualityStore::open(&path).unwrap();
    let mut rows = vec![];
    for (generation, rate) in [(1, 10), (2, 20), (2, 30)] {
        let at = BASE + (rows.len() as u64 + 1) * SECOND;
        let mut noqueue = queue_window(3, generation, 0, u32::MAX, 0, 0, 99);
        noqueue.kind = "noqueue".into();
        rows.push(interface_obs(
            at,
            link_window(3, generation, rate, rate, 1, 0, 0, 0),
        ));
        rows.push(interface_obs(at, noqueue));
        rows.push(interface_obs(
            at,
            queue_window(3, generation, 1, 2, rate, rate, 2),
        ));
        rows.push(interface_obs(
            at,
            queue_window(3, generation, 2, 2, rate, rate, 4),
        ));
    }
    ingest(&mut store, 1, rows);
    let page = |n: &str| {
        store
            .query(
                GATEWAY,
                "interfaces",
                &filters(&[
                    ("from_ms", &BASE.to_string()),
                    ("to_ms", &(BASE + 20_000).to_string()),
                    ("group_by", "source"),
                    ("path", "wan"),
                    ("limit", "1"),
                    ("page", n),
                ]),
                false,
            )
            .unwrap()
    };
    let first = page("1");
    assert_eq!(first["items"][0]["rx_bps"], 20.0);
    assert_eq!(first["items"][0]["drops"], 3);
    assert_eq!(first["has_more"], true);
    let second = page("2");
    let q = &second["items"][0];
    assert_eq!(q["kind"], "fq_codel");
    assert_eq!(q["handle"], 1);
    assert_eq!(q["parent"], 2);
    assert_eq!(q["backlog_bytes"], 30);
    assert_eq!(q["results"]["qdisc_drops"], 6);
    let last = page("3");
    assert_eq!(last["items"][0]["handle"], 2);
    assert_eq!(last["items"][0]["results"]["qdisc_drops"], 12);
    assert_eq!(last["has_more"], false);
}

fn passive_tcp_obs(
    at_ms: u64,
    path: &str,
    direction: &str,
    retransmitted: u64,
    segments: u64,
) -> QualityObservation {
    QualityObservation {
        observed_at_ms: at_ms,
        path: path.to_owned(),
        family: "ipv4".to_owned(),
        grant_id: "grant-1".to_owned(),
        metrics: Some(QualityMetrics {
            observed: 1,
            eligible: 1,
            ..Default::default()
        }),
        detail: Some(Detail::Tcp(TcpQualityWindow {
            deep: true,
            direction: direction.to_owned(),
            retransmitted,
            segments,
            ..Default::default()
        })),
        ..Default::default()
    }
}

#[test]
fn series_falls_back_to_unique_unmapped_passive_path_on_single_outlet_gateway() {
    let (_dir, path) = temp_path("quality-passive-fallback.sqlite3");
    let mut store = QualityStore::open(&path).unwrap();

    let mut active = active_obs(BASE + SECOND, "ipv4", 1);
    active.path = "br-lan".to_owned();
    let mut link = interface_obs(
        BASE + SECOND,
        link_window(13, 1, 20_000_000, 10_000_000, 2, 0, 0, 0),
    );
    link.path = "br-lan".to_owned();
    let mut qdisc = interface_obs(BASE + SECOND, queue_window(13, 1, 1, u32::MAX, 4_096, 5, 1));
    qdisc.path = "br-lan".to_owned();

    ingest(
        &mut store,
        1,
        vec![
            active,
            link,
            qdisc,
            passive_tcp_obs(BASE + SECOND, "if-2", "upload", 100, 1_000),
            passive_tcp_obs(BASE + SECOND, "if-2", "download", 50, 500),
        ],
    );

    let series_filters = filters(&[
        ("from_ms", &BASE.to_string()),
        ("to_ms", &(BASE + 10_000).to_string()),
        ("measurements", "active"),
        ("target_id", "target-1"),
        ("method", "icmp"),
        ("family", "ipv4"),
        ("path", "br-lan"),
        ("download_bps", "100000000"),
        ("upload_bps", "50000000"),
    ]);
    let series = store
        .query(GATEWAY, "series", &series_filters, true)
        .unwrap();
    let points = series["points"].as_array().unwrap();
    assert_eq!(points.len(), 1);
    let point = &points[0];
    assert_eq!(point["backlog_bytes"], json!(4_096));
    assert_eq!(point["qlen"], json!(5));
    assert_close(&point["retransmission_pct"], 10.0);
    assert_eq!(point["sampled_payload_bytes"], json!(1_500));
    assert_eq!(point["suspected_retransmitted_bytes"], json!(150));
}

#[test]
fn series_does_not_fallback_when_multiple_outlets_or_multiple_passive_paths_exist() {
    let (_dir, path) = temp_path("quality-passive-no-fallback.sqlite3");
    let mut store = QualityStore::open(&path).unwrap();

    let mut active = active_obs(BASE + SECOND, "ipv4", 1);
    active.path = "wan1".to_owned();
    let mut link1 = interface_obs(
        BASE + SECOND,
        link_window(10, 1, 20_000_000, 10_000_000, 0, 0, 0, 0),
    );
    link1.path = "wan1".to_owned();
    let mut link2 = interface_obs(
        BASE + SECOND,
        link_window(11, 1, 15_000_000, 5_000_000, 0, 0, 0, 0),
    );
    link2.path = "wan2".to_owned();

    ingest(
        &mut store,
        1,
        vec![
            active,
            link1,
            link2,
            passive_tcp_obs(BASE + SECOND, "if-2", "upload", 100, 1_000),
        ],
    );

    let series_filters = filters(&[
        ("from_ms", &BASE.to_string()),
        ("to_ms", &(BASE + 10_000).to_string()),
        ("measurements", "active"),
        ("target_id", "target-1"),
        ("method", "icmp"),
        ("family", "ipv4"),
        ("path", "wan1"),
    ]);
    let series = store
        .query(GATEWAY, "series", &series_filters, true)
        .unwrap();
    let points = series["points"].as_array().unwrap();
    assert_eq!(points.len(), 1);
    assert!(points[0]["retransmission_pct"].is_null());

    // Also test single outlet with multiple unmapped passive paths (if-2 and if-3) -> must stay null.
    let (_dir2, path2) = temp_path("quality-passive-multi-if.sqlite3");
    let mut store2 = QualityStore::open(&path2).unwrap();
    let mut active2 = active_obs(BASE + SECOND, "ipv4", 1);
    active2.path = "br-lan".to_owned();
    let mut link_only = interface_obs(
        BASE + SECOND,
        link_window(13, 1, 20_000_000, 10_000_000, 0, 0, 0, 0),
    );
    link_only.path = "br-lan".to_owned();
    ingest(
        &mut store2,
        1,
        vec![
            active2,
            link_only,
            passive_tcp_obs(BASE + SECOND, "if-2", "upload", 100, 1_000),
            passive_tcp_obs(BASE + SECOND, "if-3", "upload", 200, 1_000),
        ],
    );
    let series_filters2 = filters(&[
        ("from_ms", &BASE.to_string()),
        ("to_ms", &(BASE + 10_000).to_string()),
        ("measurements", "active"),
        ("target_id", "target-1"),
        ("method", "icmp"),
        ("family", "ipv4"),
        ("path", "br-lan"),
    ]);
    let series2 = store2
        .query(GATEWAY, "series", &series_filters2, true)
        .unwrap();
    let points2 = series2["points"].as_array().unwrap();
    assert_eq!(points2.len(), 1);
    assert!(points2[0]["retransmission_pct"].is_null());
}

#[test]
fn series_prefers_exact_passive_path_over_unmapped_fallback() {
    let (_dir, path) = temp_path("quality-passive-exact.sqlite3");
    let mut store = QualityStore::open(&path).unwrap();

    let mut active = active_obs(BASE + SECOND, "ipv4", 1);
    active.path = "br-lan".to_owned();
    let mut link = interface_obs(
        BASE + SECOND,
        link_window(13, 1, 20_000_000, 10_000_000, 0, 0, 0, 0),
    );
    link.path = "br-lan".to_owned();

    ingest(
        &mut store,
        1,
        vec![
            active,
            link,
            passive_tcp_obs(BASE + SECOND, "br-lan", "upload", 50, 1_000),
            passive_tcp_obs(BASE + SECOND, "if-2", "upload", 500, 1_000),
        ],
    );

    let series_filters = filters(&[
        ("from_ms", &BASE.to_string()),
        ("to_ms", &(BASE + 10_000).to_string()),
        ("measurements", "active"),
        ("target_id", "target-1"),
        ("method", "icmp"),
        ("family", "ipv4"),
        ("path", "br-lan"),
    ]);
    let series = store
        .query(GATEWAY, "series", &series_filters, true)
        .unwrap();
    let points = series["points"].as_array().unwrap();
    assert_eq!(points.len(), 1);
    // Exact path has 5%, fallback has 50%; must use exact only without double-counting.
    assert_close(&points[0]["retransmission_pct"], 5.0);
    assert_eq!(points[0]["sampled_payload_bytes"], json!(1_000));
}
