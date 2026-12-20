#![allow(clippy::too_many_lines)]

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use netqmon_protocol::v1::quality_observation::Detail;
use netqmon_protocol::v1::{
    DnsQualityWindow, QualityBatch, QualityMetrics, QualityObservation, TcpQualityWindow,
};
use netqmon_storage::quality::QualityStore;
use rusqlite::{Error, OptionalExtension, params};
use serde_json::{Map, Value, json};
use tempfile::TempDir;

const SECOND: u64 = 1_000;
const MINUTE: u64 = 60_000;
const HOUR: u64 = 3_600_000;
const DAY: u64 = 86_400_000;
// Aligned to ten seconds, a minute, fifteen minutes and an hour.
const BASE: u64 = 1_699_999_200_000;
const GATEWAY: &str = "gw-fanout";
const STREAM: &str = "0123456789abcdef0123456789abcdef";

const FANOUT_CLIENTS: usize = 32;
const FANOUT_MINUTES: u64 = 24 * 60;
const FANOUT_REVISION_MINUTES: u64 = 6 * 60;
const FANOUT_OBS_ATTEMPTS: u64 = 2;
const FANOUT_OBS_LATENCY_SUM_US: u64 = 3_000;
const FANOUT_OBS_MIN_US: u64 = 1_000;
const FANOUT_OBS_MAX_US: u64 = 2_000;
const FANOUT_OBS_RETRANSMITTED: u64 = 1;
const FANOUT_OBS_SEGMENTS: u64 = 10;
const FANOUT_WINDOW_FROM: u64 = BASE + 17 * SECOND;
const FANOUT_WINDOW_TO: u64 = FANOUT_WINDOW_FROM + DAY;
const FANOUT_PAGE_LIMIT: usize = 50;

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
        quality_protocol_version: 1,
        observations,
        ..Default::default()
    }
}

fn attempt_metrics(attempts: u64) -> QualityMetrics {
    QualityMetrics {
        attempts,
        successes: attempts,
        eligible: attempts,
        observed: attempts,
        latency_count: attempts,
        latency_sum_us: attempts * 1_000,
        latency_min_us: 1_000,
        latency_max_us: 1_000,
        ..Default::default()
    }
}

#[allow(clippy::too_many_arguments)]
fn tcp_obs_custom(
    at_ms: u64,
    client_id: &str,
    flow_id: &str,
    grant_id: &str,
    family: &str,
    path: &str,
    revision: u64,
    deep: bool,
    retransmitted: u64,
    segments: u64,
    metrics: QualityMetrics,
) -> QualityObservation {
    QualityObservation {
        observed_at_ms: at_ms,
        path: path.to_owned(),
        family: family.to_owned(),
        client_id: client_id.to_owned(),
        quality_flow_id: flow_id.to_owned(),
        config_revision: revision,
        grant_id: grant_id.to_owned(),
        metrics: Some(metrics),
        detail: Some(Detail::Tcp(TcpQualityWindow {
            direction: "upload".to_owned(),
            deep,
            retransmitted,
            segments,
            ..Default::default()
        })),
    }
}

fn tcp_obs(
    at_ms: u64,
    client_id: &str,
    flow_id: &str,
    grant_id: &str,
    deep: bool,
    metrics: QualityMetrics,
) -> QualityObservation {
    tcp_obs_custom(
        at_ms,
        client_id,
        flow_id,
        grant_id,
        "ipv4",
        "wan",
        1,
        deep,
        if deep { 10 } else { 0 },
        if deep { 100 } else { 0 },
        metrics,
    )
}

fn dns_obs(
    at_ms: u64,
    client_id: &str,
    grant_id: &str,
    family: &str,
    path: &str,
    revision: u64,
    metrics: QualityMetrics,
) -> QualityObservation {
    QualityObservation {
        observed_at_ms: at_ms,
        path: path.to_owned(),
        family: family.to_owned(),
        client_id: client_id.to_owned(),
        config_revision: revision,
        grant_id: grant_id.to_owned(),
        metrics: Some(metrics),
        detail: Some(Detail::Dns(DnsQualityWindow {
            scope: "lan".to_owned(),
            rcode: 0,
        })),
        ..Default::default()
    }
}

fn filters(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn bucket_stats(
    store: &QualityStore,
    dimension: &str,
    id: &str,
    width: u64,
    at_ms: u64,
    deep: bool,
) -> Option<Value> {
    store
        .connection()
        .query_row(
            "SELECT stats FROM quality_bucket
             WHERE gateway_id=? AND dimension=? AND id=? AND width_ms=? AND at_ms=? AND deep=?",
            params![GATEWAY, dimension, id, width, at_ms, deep],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .unwrap()
        .map(|stats| serde_json::from_str(&stats).unwrap())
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

type ClientKey = (String, String, String, String, String);

fn item_key(item: &Value) -> ClientKey {
    (
        item["id"].as_str().unwrap().to_owned(),
        item["method"].as_str().unwrap().to_owned(),
        item["family"].as_str().unwrap().to_owned(),
        item["path"].as_str().unwrap().to_owned(),
        item["config_revision"].as_str().unwrap().to_owned(),
    )
}

fn fanout_stats_json(observations: u64, deep: bool, legacy: bool) -> String {
    let attempts = observations * FANOUT_OBS_ATTEMPTS;
    let latency_count = attempts;
    let latency_sum_us = observations * FANOUT_OBS_LATENCY_SUM_US;
    let retransmitted = if deep {
        observations * FANOUT_OBS_RETRANSMITTED
    } else {
        0
    };
    let segments = if deep {
        observations * FANOUT_OBS_SEGMENTS
    } else {
        0
    };
    if legacy {
        let histogram = [0_u64; 20];
        return json!({
            "results": {},
            "phases": {},
            "windows": observations,
            "attempts": attempts,
            "successes": attempts,
            "timeouts": 0,
            "latency_count": latency_count,
            "latency_sum_us": latency_sum_us,
            "jitter_sum_us": 0,
            "jitter_count": 0,
            "eligible": attempts,
            "observed": attempts,
            "excluded": 0,
            "dropped": 0,
            "rx_sum": 0,
            "rx_count": 0,
            "tx_sum": 0,
            "tx_count": 0,
            "retransmitted": retransmitted,
            "segments": segments,
            "syn_retries": 0,
            "resets": 0,
            "zero_windows": 0,
            "ecn_ce": 0,
            "ece": 0,
            "cwr": 0,
            "incomplete": 0,
            "client_latency_us": 0,
            "client_latency_count": 0,
            "histogram": histogram,
            "latency_min_us": FANOUT_OBS_MIN_US,
            "latency_max_us": FANOUT_OBS_MAX_US,
            "drops": null,
            "backlog_bytes": null,
            "qlen": null
        })
        .to_string();
    }
    let mut stats = Map::new();
    stats.insert("windows".to_owned(), json!(observations));
    stats.insert("attempts".to_owned(), json!(attempts));
    stats.insert("successes".to_owned(), json!(attempts));
    stats.insert("latency_count".to_owned(), json!(latency_count));
    stats.insert("latency_sum_us".to_owned(), json!(latency_sum_us));
    stats.insert("eligible".to_owned(), json!(attempts));
    stats.insert("observed".to_owned(), json!(attempts));
    stats.insert("latency_min_us".to_owned(), json!(FANOUT_OBS_MIN_US));
    stats.insert("latency_max_us".to_owned(), json!(FANOUT_OBS_MAX_US));
    if deep {
        stats.insert("retransmitted".to_owned(), json!(retransmitted));
        stats.insert("segments".to_owned(), json!(segments));
    }
    Value::Object(stats).to_string()
}

fn seed_fanout(store: &mut QualityStore) -> Result<(), String> {
    let tx = store
        .connection_mut()
        .transaction()
        .map_err(|error| format!("begin seed transaction: {error}"))?;
    tx.execute(
        "INSERT INTO quality_streams(gateway_id,stream_id,highwater,ingested_at)
         VALUES(?1,?2,?3,?4)",
        params![GATEWAY, STREAM, vec![1_u8], BASE + DAY],
    )
    .map_err(|error| format!("insert stream: {error}"))?;
    {
        let mut insert = tx
            .prepare(
                "INSERT INTO quality_bucket(gateway_id,dimension,deep,width_ms,at_ms,id,method,
                 family,path,config_revision,stats,latest_observed_at,ingested_at)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
            )
            .map_err(|error| format!("prepare bucket insert: {error}"))?;
        let widths = [(MINUTE, 1_u64), (15 * MINUTE, 15_u64), (HOUR, 60_u64)];
        for (width_index, (width, bucket_minutes)) in widths.into_iter().enumerate() {
            let bucket_count = FANOUT_MINUTES / bucket_minutes;
            for bucket_index in 0..bucket_count {
                let at_ms = BASE + bucket_index * width;
                let first_minute = bucket_index * bucket_minutes;
                let revision = 1 + first_minute / FANOUT_REVISION_MINUTES;
                let last_minute = first_minute + bucket_minutes - 1;
                if 1 + last_minute / FANOUT_REVISION_MINUTES != revision {
                    return Err(format!(
                        "fanout bucket at {at_ms} crosses revision boundary"
                    ));
                }
                let latest_observed_at = at_ms + (bucket_minutes - 1) * MINUTE;
                let revision_text = revision.to_string();

                for client_index in 0..FANOUT_CLIENTS {
                    let id = format!("client-{client_index:02}");
                    let legacy = (bucket_index
                        + u64::try_from(client_index).unwrap()
                        + u64::try_from(width_index).unwrap())
                        % 2
                        == 0;
                    let stats = fanout_stats_json(bucket_minutes, true, legacy);
                    insert
                        .execute(params![
                            GATEWAY,
                            "client",
                            1_i64,
                            i64::try_from(width).unwrap(),
                            i64::try_from(at_ms).unwrap(),
                            id,
                            "passive_tcp",
                            "ipv4",
                            "wan",
                            revision_text,
                            stats,
                            i64::try_from(latest_observed_at).unwrap(),
                            i64::try_from(BASE + DAY).unwrap()
                        ])
                        .map_err(|error| format!("insert client bucket: {error}"))?;
                }

                let aggregate_observations =
                    bucket_minutes * u64::try_from(FANOUT_CLIENTS).unwrap();
                for (offset, (dimension, id)) in
                    [("gateway", "upload"), ("application", "unattributed")]
                        .into_iter()
                        .enumerate()
                {
                    let legacy = (bucket_index
                        + u64::try_from(width_index).unwrap()
                        + u64::try_from(offset).unwrap())
                        % 2
                        == 0;
                    let stats = fanout_stats_json(aggregate_observations, true, legacy);
                    insert
                        .execute(params![
                            GATEWAY,
                            dimension,
                            1_i64,
                            i64::try_from(width).unwrap(),
                            i64::try_from(at_ms).unwrap(),
                            id,
                            "passive_tcp",
                            "ipv4",
                            "wan",
                            revision_text,
                            stats,
                            i64::try_from(latest_observed_at).unwrap(),
                            i64::try_from(BASE + DAY).unwrap()
                        ])
                        .map_err(|error| format!("insert {dimension} bucket: {error}"))?;
                }
            }
        }
    }
    tx.commit()
        .map_err(|error| format!("commit seed transaction: {error}"))?;
    Ok(())
}

fn fanout_page_filters(page: u64) -> HashMap<String, String> {
    let mut value = filters(&[
        ("from_ms", &FANOUT_WINDOW_FROM.to_string()),
        ("to_ms", &FANOUT_WINDOW_TO.to_string()),
        ("limit", &FANOUT_PAGE_LIMIT.to_string()),
        ("page", &page.to_string()),
    ]);
    value.insert("gateway_id".to_owned(), GATEWAY.to_owned());
    value
}

fn fanout_report_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .join("target")
        .join("quality-fanout")
}

fn write_fanout_report(name: &str, report: &Map<String, Value>) -> Result<String, String> {
    let dir = fanout_report_dir();
    fs::create_dir_all(&dir).map_err(|error| format!("create report directory: {error}"))?;
    let path = dir.join(name);
    let mut text = serde_json::to_string_pretty(&Value::Object(report.clone()))
        .map_err(|error| format!("serialize report: {error}"))?;
    text.push('\n');
    fs::write(&path, text).map_err(|error| format!("write report: {error}"))?;
    Ok(format!("target/quality-fanout/{name}"))
}

fn run_fanout_stress(report: &mut Map<String, Value>) -> Result<(), String> {
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    report.insert(
        "environment".to_owned(),
        json!({
            "profile": profile,
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "sqlite_version": rusqlite::version(),
        }),
    );

    let dir = tempfile::tempdir().map_err(|error| format!("create tempdir: {error}"))?;
    let path = dir.path().join("quality.sqlite3");
    let mut store = QualityStore::open(&path).map_err(|error| format!("open store: {error}"))?;
    seed_fanout(&mut store)?;

    let seeded_counts = {
        let conn = store.connection();
        let mut stmt = conn
            .prepare(
                "SELECT dimension,width_ms,count(*) FROM quality_bucket
                 WHERE gateway_id=? GROUP BY dimension,width_ms ORDER BY dimension,width_ms",
            )
            .map_err(|error| format!("prepare seeded counts: {error}"))?;
        let rows = stmt
            .query_map([GATEWAY], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })
            .map_err(|error| format!("query seeded counts: {error}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| format!("collect seeded counts: {error}"))?;
        let legacy: i64 = conn
            .query_row(
                "SELECT count(*) FROM quality_bucket
                 WHERE gateway_id=? AND dimension='client' AND stats LIKE '%\"timeouts\"%'",
                [GATEWAY],
                |row| row.get(0),
            )
            .map_err(|error| format!("count legacy client buckets: {error}"))?;
        let total: i64 = conn
            .query_row(
                "SELECT count(*) FROM quality_bucket WHERE gateway_id=? AND dimension='client'",
                [GATEWAY],
                |row| row.get(0),
            )
            .map_err(|error| format!("count client buckets: {error}"))?;
        if legacy <= 0 || legacy >= total {
            return Err(format!(
                "client buckets did not mix legacy and sparse stats: legacy={legacy} total={total}"
            ));
        }
        json!({
            "rows_by_dimension_width": rows.iter().map(|(d,w,c)| json!({"dimension":d,"width_ms":w,"rows":c})).collect::<Vec<_>>(),
            "client_total": total,
            "client_legacy_non_sparse": legacy,
            "client_sparse_compact": total - legacy,
            "physical_bytes": store.physical_bytes().map_err(|error| format!("physical_bytes: {error}"))?,
            "wal_bytes": store.wal_bytes().map_err(|error| format!("wal_bytes: {error}"))?,
        })
    };
    report.insert("seed".to_owned(), seeded_counts);

    let expected_keys: Vec<(String, String)> = (0..FANOUT_CLIENTS)
        .flat_map(|client| {
            (1..=4_u64).map(move |revision| (format!("client-{client:02}"), revision.to_string()))
        })
        .collect();
    report.insert(
        "workload".to_owned(),
        json!({
            "clients": FANOUT_CLIENTS,
            "minutes": FANOUT_MINUTES,
            "observations": FANOUT_CLIENTS as u64 * FANOUT_MINUTES,
            "revision_minutes": FANOUT_REVISION_MINUTES,
            "revisions": 4,
            "from_ms": FANOUT_WINDOW_FROM,
            "to_ms": FANOUT_WINDOW_TO,
            "page_limit": FANOUT_PAGE_LIMIT,
            "expected_source_keys": expected_keys.len(),
            "expected_included_minutes_per_client": FANOUT_MINUTES - 1,
            "expected_observations_in_window": FANOUT_CLIENTS as u64 * (FANOUT_MINUTES - 1),
            "expected_attempts_in_window": FANOUT_CLIENTS as u64
                * (FANOUT_MINUTES - 1)
                * FANOUT_OBS_ATTEMPTS,
        }),
    );

    let reader = store
        .reader()
        .map_err(|error| format!("open reader: {error}"))?
        .ok_or_else(|| "file-backed reader unavailable".to_owned())?;

    let mut page_reports = Vec::new();
    let mut seen = BTreeSet::new();
    let mut total_attempts = 0_u64;
    let mut total_sample_count = 0_u64;
    let mut total_page_ms = 0.0_f64;
    let expected_pages = expected_keys.len().div_ceil(FANOUT_PAGE_LIMIT);
    for page in 1..=expected_pages {
        let page_number = u64::try_from(page).unwrap();
        let limits = fanout_page_filters(page_number);
        let start = Instant::now();
        let result = reader.query(GATEWAY, "clients", &limits, true);
        let elapsed_ms = start.elapsed().as_secs_f64() * 1_000.0;
        total_page_ms += elapsed_ms;
        let value = match result {
            Ok(value) => value,
            Err(error) => {
                report.insert(
                    "failed_query".to_owned(),
                    json!({
                        "resource": "clients",
                        "page": page_number,
                        "latency_ms": elapsed_ms,
                        "error": format!("{error:?}"),
                    }),
                );
                return Err(format!(
                    "clients page {page_number} failed after {elapsed_ms:.3} ms: {error:?}"
                ));
            }
        };
        let offset = (page - 1) * FANOUT_PAGE_LIMIT;
        let expected_slice =
            &expected_keys[offset..(offset + FANOUT_PAGE_LIMIT).min(expected_keys.len())];
        let expected_has_more = offset + FANOUT_PAGE_LIMIT < expected_keys.len();
        let has_more = value["has_more"]
            .as_bool()
            .ok_or_else(|| format!("page {page} has_more missing: {value}"))?;
        if has_more != expected_has_more {
            return Err(format!(
                "page {page} has_more {has_more} != expected {expected_has_more}"
            ));
        }
        let items = value["items"]
            .as_array()
            .ok_or_else(|| format!("page {page} items missing: {value}"))?;
        if items.len() != expected_slice.len() {
            return Err(format!(
                "page {page} rows {} != expected {}",
                items.len(),
                expected_slice.len()
            ));
        }
        let mut page_attempts = 0_u64;
        for (index, item) in items.iter().enumerate() {
            let (expected_id, expected_revision) = &expected_slice[index];
            let id = item["id"].as_str().unwrap_or("");
            let revision = item["config_revision"].as_str().unwrap_or("");
            if id != expected_id || revision != expected_revision {
                return Err(format!(
                    "page {page} row {index} key ({id}, {revision}) != expected ({expected_id}, {expected_revision})"
                ));
            }
            if item["label"].as_str() != Some(id)
                || item["method"].as_str() != Some("passive_tcp")
                || item["family"].as_str() != Some("ipv4")
                || item["path"].as_str() != Some("wan")
                || item["source"].as_str() != Some("passive_tcp")
            {
                return Err(format!("page {page} row {index} metadata mismatch: {item}"));
            }
            let expected_minutes = if expected_revision == "1" {
                FANOUT_REVISION_MINUTES - 1
            } else {
                FANOUT_REVISION_MINUTES
            };
            let expected_attempts = expected_minutes * FANOUT_OBS_ATTEMPTS;
            let expected_count = expected_minutes * FANOUT_OBS_ATTEMPTS;
            let attempts = item["attempts"].as_u64().unwrap_or(u64::MAX);
            let successes = item["successes"].as_u64().unwrap_or(u64::MAX);
            let sample_count = item["sample_count"].as_u64().unwrap_or(u64::MAX);
            if attempts != expected_attempts
                || successes != expected_attempts
                || sample_count != expected_count
            {
                return Err(format!(
                    "page {page} row {index} counts attempts={attempts} successes={successes} sample_count={sample_count}, expected {expected_attempts}"
                ));
            }
            if item["latency_ms"]
                .as_f64()
                .is_none_or(|value| (value - 1.5).abs() > 1e-6)
            {
                return Err(format!(
                    "page {page} row {index} latency_ms mismatch: {item}"
                ));
            }
            if item["retransmission_pct"]
                .as_f64()
                .is_none_or(|value| (value - 10.0).abs() > 1e-6)
            {
                return Err(format!(
                    "page {page} row {index} retransmission_pct mismatch: {item}"
                ));
            }
            let key = (id.to_owned(), revision.to_owned());
            if !seen.insert(key) {
                return Err(format!(
                    "duplicate key across pages: {id} revision {revision}"
                ));
            }
            page_attempts += attempts;
            total_attempts += attempts;
            total_sample_count += sample_count;
        }
        page_reports.push(json!({
            "page": page_number,
            "rows": items.len(),
            "has_more": has_more,
            "attempts_sum": page_attempts,
            "latency_ms": elapsed_ms,
        }));
        report.insert("pages".to_owned(), json!(page_reports));
    }
    let expected_attempts = FANOUT_CLIENTS as u64 * (FANOUT_MINUTES - 1) * FANOUT_OBS_ATTEMPTS;
    if total_attempts != expected_attempts || total_sample_count != expected_attempts {
        return Err(format!(
            "pagination totals attempts={total_attempts} sample_count={total_sample_count}, expected {expected_attempts}"
        ));
    }
    if seen.len() != expected_keys.len() {
        return Err(format!(
            "unique source keys {} != expected {}",
            seen.len(),
            expected_keys.len()
        ));
    }

    let mut grouped_filters = fanout_page_filters(1);
    grouped_filters.insert("group_by".into(), "id".into());
    let started = Instant::now();
    let grouped = reader
        .query(GATEWAY, "clients", &grouped_filters, true)
        .map_err(|error| format!("grouped clients query failed: {error:?}"))?;
    let grouped_items = grouped["items"]
        .as_array()
        .ok_or_else(|| "grouped clients items missing".to_owned())?;
    let grouped_attempts = grouped_items
        .iter()
        .map(|item| item["attempts"].as_u64().unwrap_or_default())
        .sum::<u64>();
    if grouped_items.len() != FANOUT_CLIENTS
        || grouped_attempts != expected_attempts
        || grouped["has_more"] != false
    {
        return Err(format!(
            "grouped clients rows={} attempts={grouped_attempts} has_more={}",
            grouped_items.len(),
            grouped["has_more"]
        ));
    }
    report.insert(
        "grouped_clients".to_owned(),
        json!({
            "rows": grouped_items.len(),
            "attempts": grouped_attempts,
            "latency_ms": started.elapsed().as_secs_f64() * 1_000.0,
        }),
    );

    let beyond = reader
        .query(GATEWAY, "clients", &fanout_page_filters(4), true)
        .map_err(|error| format!("beyond-last page query failed: {error:?}"))?;
    if beyond["has_more"].as_bool() != Some(false)
        || beyond["items"]
            .as_array()
            .is_some_and(|items| !items.is_empty())
        || beyond["items"].as_array().is_none()
    {
        return Err(format!("beyond-last page not empty: {beyond}"));
    }

    let basic_clients = reader
        .query(GATEWAY, "clients", &fanout_page_filters(1), false)
        .map_err(|error| format!("basic clients query failed: {error:?}"))?;
    if basic_clients["has_more"].as_bool() != Some(false)
        || basic_clients["items"]
            .as_array()
            .is_none_or(|items| !items.is_empty())
    {
        return Err(format!(
            "basic permission leaked deep clients: {basic_clients}"
        ));
    }
    if !matches!(
        reader.query(GATEWAY, "applications", &fanout_page_filters(1), false),
        Err(Error::InvalidQuery)
    ) {
        return Err("basic permission did not reject applications".to_owned());
    }
    let applications = reader
        .query(GATEWAY, "applications", &fanout_page_filters(1), true)
        .map_err(|error| format!("pro applications query failed: {error:?}"))?;
    let app_items = applications["items"]
        .as_array()
        .ok_or_else(|| format!("applications items missing: {applications}"))?;
    if app_items.len() != 4 || applications["has_more"].as_bool() != Some(false) {
        return Err(format!(
            "applications expected 4 revision rows: {applications}"
        ));
    }
    let mut app_attempts = 0_u64;
    for (index, item) in app_items.iter().enumerate() {
        let expected_revision = (index + 1).to_string();
        if item["id"].as_str() != Some("unattributed")
            || item["config_revision"].as_str() != Some(expected_revision.as_str())
        {
            return Err(format!("application row {index} metadata mismatch: {item}"));
        }
        let expected = if index == 0 {
            (FANOUT_REVISION_MINUTES - 1) * FANOUT_CLIENTS as u64 * FANOUT_OBS_ATTEMPTS
        } else {
            FANOUT_REVISION_MINUTES * FANOUT_CLIENTS as u64 * FANOUT_OBS_ATTEMPTS
        };
        let attempts = item["attempts"].as_u64().unwrap_or(u64::MAX);
        if attempts != expected {
            return Err(format!(
                "application revision {} attempts {attempts} != expected {expected}",
                index + 1
            ));
        }
        app_attempts += attempts;
    }
    if app_attempts != expected_attempts {
        return Err(format!(
            "application attempts total {app_attempts} != expected {expected_attempts}"
        ));
    }
    let app_filter = filters(&[
        ("from_ms", &FANOUT_WINDOW_FROM.to_string()),
        ("to_ms", &FANOUT_WINDOW_TO.to_string()),
        ("application_id", "unattributed"),
    ]);
    if !matches!(
        reader.query(GATEWAY, "overview", &app_filter, false),
        Err(Error::InvalidQuery)
    ) {
        return Err("basic permission did not reject application_id filter".to_owned());
    }
    let app_overview = reader
        .query(GATEWAY, "overview", &app_filter, true)
        .map_err(|error| format!("pro application overview failed: {error:?}"))?;
    if app_overview["attempts"].as_u64() != Some(expected_attempts) {
        return Err(format!(
            "application overview attempts mismatch: {app_overview}"
        ));
    }
    let unknown = reader
        .query(
            "gw-fanout-unknown",
            "clients",
            &fanout_page_filters(1),
            true,
        )
        .map_err(|error| format!("unknown gateway query failed: {error:?}"))?;
    if unknown["has_more"].as_bool() != Some(false)
        || unknown["items"]
            .as_array()
            .is_none_or(|items| !items.is_empty())
    {
        return Err(format!("unknown gateway returned rows: {unknown}"));
    }

    report.insert(
        "validation".to_owned(),
        json!({
            "pages": expected_pages,
            "unique_source_keys": seen.len(),
            "attempts_total": total_attempts,
            "sample_count_total": total_sample_count,
            "boundary_first_bucket_excluded": "minute at BASE excluded by non-aligned from_ms; revision 1 has 359 minutes per client",
            "basic_clients_hidden": true,
            "basic_applications_rejected": true,
            "application_rows": app_items.len(),
            "application_attempts_total": app_attempts,
            "unknown_gateway_empty": true,
        }),
    );
    report.insert(
        "latency".to_owned(),
        json!({
            "profile": profile,
            "traversal_ms": total_page_ms,
            "page_ms": page_reports.iter().map(|p| p["latency_ms"].clone()).collect::<Vec<_>>(),
            "note": "query uses the product 2-second SQLite progress budget; no timeout is overridden",
        }),
    );
    Ok(())
}

#[test]
#[ignore = "ignored 24h 32-client quality fanout/pagination stress check; run with --ignored --nocapture"]
fn quality_fanout_24h_clients_pagination() {
    let mut report = Map::new();
    report.insert("schema_version".to_owned(), json!(1));
    report.insert(
        "test".to_owned(),
        json!("quality_fanout_24h_clients_pagination"),
    );
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    match run_fanout_stress(&mut report) {
        Ok(()) => {
            report.insert("ok".to_owned(), json!(true));
            let rendered = serde_json::to_string_pretty(&Value::Object(report.clone()))
                .expect("serialize passing report");
            match write_fanout_report(&format!("{profile}.json"), &report) {
                Ok(path) => println!("quality_fanout ok; report: {path}"),
                Err(error) => panic!("quality_fanout passed but report write failed: {error}"),
            }
            println!("{rendered}");
        }
        Err(error) => {
            report.insert("ok".to_owned(), json!(false));
            report.insert("error".to_owned(), json!(error));
            let rendered = serde_json::to_string_pretty(&Value::Object(report.clone()))
                .unwrap_or_else(|_| format!("{{\"error\": \"{error}\"}}"));
            match write_fanout_report(&format!("{profile}.json"), &report) {
                Ok(path) => println!("quality_fanout failed; retained report: {path}"),
                Err(write_error) => {
                    eprintln!("quality_fanout failed; could not retain report: {write_error}");
                }
            }
            println!("{rendered}");
            panic!("quality_fanout failed: {error}");
        }
    }
}

#[test]
fn minute_buckets_use_half_open_window_boundaries() {
    let (_dir, path) = temp_path("quality-fanout-minute.sqlite3");
    let mut store = QualityStore::open(&path).unwrap();
    let now = BASE + 3 * MINUTE;
    let observations = vec![
        tcp_obs(BASE - 1, "client-minute", "", "", true, attempt_metrics(1)),
        tcp_obs(BASE, "client-minute", "", "", true, attempt_metrics(2)),
        tcp_obs(
            BASE + MINUTE - 1,
            "client-minute",
            "",
            "",
            true,
            attempt_metrics(4),
        ),
        tcp_obs(
            BASE + MINUTE,
            "client-minute",
            "",
            "",
            true,
            attempt_metrics(8),
        ),
        tcp_obs(
            BASE + 2 * MINUTE,
            "client-minute",
            "",
            "",
            true,
            attempt_metrics(16),
        ),
    ];
    store
        .ingest(&batch(1, observations), b"hash", &[true; 5], now)
        .unwrap();

    assert!(
        bucket_stats(&store, "client", "client-minute", 10_000, BASE, true).is_none(),
        "client detail has no ten-second bucket"
    );
    for (at, attempts, windows) in [
        (BASE - MINUTE, 1, 1),
        (BASE, 6, 2),
        (BASE + MINUTE, 8, 1),
        (BASE + 2 * MINUTE, 16, 1),
    ] {
        let stats = bucket_stats(&store, "client", "client-minute", MINUTE, at, true).unwrap();
        assert_eq!(stats["attempts"], json!(attempts), "minute bucket at {at}");
        assert_eq!(stats["windows"], json!(windows), "minute bucket at {at}");
    }

    let series = |from: u64, to: u64| {
        store
            .query(
                GATEWAY,
                "series",
                &filters(&[
                    ("client_id", "client-minute"),
                    ("from_ms", &from.to_string()),
                    ("to_ms", &to.to_string()),
                ]),
                true,
            )
            .unwrap()
    };
    let first = series(BASE, BASE + MINUTE);
    assert_eq!(first["step_ms"], json!(MINUTE));
    let points = first["points"].as_array().unwrap();
    assert_eq!(points.len(), 1);
    assert_eq!(points[0]["at_ms"], json!(BASE));
    assert_eq!(points[0]["attempts"], json!(6));
    assert_eq!(points[0]["successes"], json!(6));
    assert_eq!(points[0]["sample_count"], json!(6));

    let second = series(BASE + MINUTE, BASE + 2 * MINUTE);
    let points = second["points"].as_array().unwrap();
    assert_eq!(points.len(), 1);
    assert_eq!(points[0]["at_ms"], json!(BASE + MINUTE));
    assert_eq!(points[0]["attempts"], json!(8));

    let right_open = series(BASE + MINUTE, BASE + MINUTE + 1);
    assert_eq!(right_open["points"].as_array().unwrap().len(), 1);
    assert_eq!(right_open["points"][0]["at_ms"], json!(BASE + MINUTE));
    assert_eq!(right_open["points"][0]["attempts"], json!(8));

    let clipped = series(BASE + MINUTE - 1, BASE + MINUTE);
    assert!(clipped["points"].as_array().unwrap().is_empty());

    let overview = store
        .query(
            GATEWAY,
            "overview",
            &filters(&[
                ("client_id", "client-minute"),
                ("from_ms", &BASE.to_string()),
                ("to_ms", &(BASE + MINUTE).to_string()),
            ]),
            true,
        )
        .unwrap();
    assert_eq!(overview["attempts"], json!(6));
    assert_eq!(overview["successes"], json!(6));
}

#[test]
fn complete_15m_bucket_does_not_duplicate_or_leak_edge_minutes() {
    let (_dir, path) = temp_path("quality-fanout-15m.sqlite3");
    let mut store = QualityStore::open(&path).unwrap();
    let now = BASE + 16 * MINUTE;
    let first_minute = BASE + SECOND;
    let last_minute = BASE + 14 * MINUTE + SECOND;
    let next_minute = BASE + 15 * MINUTE + SECOND;
    let observations = vec![
        tcp_obs(first_minute, "client-15m", "", "", true, attempt_metrics(1)),
        tcp_obs(last_minute, "client-15m", "", "", true, attempt_metrics(1)),
        tcp_obs(next_minute, "client-15m", "", "", true, attempt_metrics(1)),
    ];
    store
        .ingest(&batch(1, observations), b"hash", &[true; 3], now)
        .unwrap();

    for at in [BASE, BASE + 14 * MINUTE, BASE + 15 * MINUTE] {
        let stats = bucket_stats(&store, "client", "client-15m", MINUTE, at, true).unwrap();
        assert_eq!(stats["attempts"], json!(1), "minute bucket at {at}");
    }
    let complete = bucket_stats(&store, "client", "client-15m", 15 * MINUTE, BASE, true).unwrap();
    assert_eq!(complete["attempts"], json!(2));
    assert_eq!(complete["windows"], json!(2));
    let next = bucket_stats(
        &store,
        "client",
        "client-15m",
        15 * MINUTE,
        BASE + 15 * MINUTE,
        true,
    )
    .unwrap();
    assert_eq!(next["attempts"], json!(1));
    let hour = bucket_stats(&store, "client", "client-15m", HOUR, BASE, true).unwrap();
    assert_eq!(hour["attempts"], json!(3));

    let from = BASE - 41 * HOUR;
    let to_boundary = BASE + 15 * MINUTE;
    let series = |to: u64| {
        store
            .query(
                GATEWAY,
                "series",
                &filters(&[
                    ("client_id", "client-15m"),
                    ("from_ms", &from.to_string()),
                    ("to_ms", &to.to_string()),
                ]),
                true,
            )
            .unwrap()
    };

    let at_boundary = series(to_boundary);
    assert_eq!(at_boundary["step_ms"], json!(15 * MINUTE));
    let points = at_boundary["points"].as_array().unwrap();
    assert_eq!(points.len(), 1);
    assert_eq!(points[0]["at_ms"], json!(BASE));
    assert_eq!(points[0]["attempts"], json!(2));
    assert_eq!(points[0]["sample_count"], json!(2));

    let with_next = series(to_boundary + 1);
    assert_eq!(with_next["step_ms"], json!(15 * MINUTE));
    let points = with_next["points"].as_array().unwrap();
    assert_eq!(points.len(), 2);
    assert_eq!(points[0]["at_ms"], json!(BASE));
    assert_eq!(points[0]["attempts"], json!(2));
    assert_eq!(points[1]["at_ms"], json!(BASE + 15 * MINUTE));
    assert_eq!(points[1]["attempts"], json!(1));

    let list = store
        .query(
            GATEWAY,
            "clients",
            &filters(&[
                ("client_id", "client-15m"),
                ("from_ms", &from.to_string()),
                ("to_ms", &(to_boundary + 1).to_string()),
            ]),
            true,
        )
        .unwrap();
    assert_eq!(list["has_more"], json!(false));
    let items = list["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], json!("client-15m"));
    assert_eq!(items[0]["attempts"], json!(3));

    let exact_list = store
        .query(
            GATEWAY,
            "clients",
            &filters(&[
                ("client_id", "client-15m"),
                ("from_ms", &from.to_string()),
                ("to_ms", &to_boundary.to_string()),
            ]),
            true,
        )
        .unwrap();
    let items = exact_list["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["attempts"], json!(2));
}

#[test]
fn paginated_clients_are_deduplicated_and_filters_apply_to_every_page() {
    let (_dir, path) = temp_path("quality-fanout-pages.sqlite3");
    let mut store = QualityStore::open(&path).unwrap();
    let now = BASE + 2 * MINUTE;
    let mut observations = Vec::new();
    let mut expected = BTreeSet::new();
    for client in ["client-a", "client-b", "client-c"] {
        for revision in [1_u64, 2] {
            expected.insert((
                client.to_owned(),
                "passive_tcp".to_owned(),
                "ipv4".to_owned(),
                "wan".to_owned(),
                revision.to_string(),
            ));
            for at in [BASE + SECOND, BASE + MINUTE + SECOND] {
                observations.push(tcp_obs_custom(
                    at,
                    client,
                    "",
                    "",
                    "ipv4",
                    "wan",
                    revision,
                    true,
                    1,
                    10,
                    attempt_metrics(1),
                ));
            }
        }
    }
    for at in [BASE + SECOND, BASE + MINUTE + SECOND] {
        observations.push(dns_obs(
            at,
            "client-a",
            "grant-1",
            "ipv4",
            "wan",
            1,
            attempt_metrics(1),
        ));
        observations.push(tcp_obs_custom(
            at,
            "client-a",
            "",
            "",
            "ipv6",
            "lan",
            1,
            true,
            1,
            10,
            attempt_metrics(1),
        ));
    }
    expected.insert((
        "client-a".to_owned(),
        "passive_dns".to_owned(),
        "ipv4".to_owned(),
        "wan".to_owned(),
        "1".to_owned(),
    ));
    expected.insert((
        "client-a".to_owned(),
        "passive_tcp".to_owned(),
        "ipv6".to_owned(),
        "lan".to_owned(),
        "1".to_owned(),
    ));
    let allowed = vec![true; observations.len()];
    store
        .ingest(&batch(1, observations), b"hash", &allowed, now)
        .unwrap();

    let from = BASE.to_string();
    let to = (BASE + 2 * MINUTE).to_string();
    let page_filters = |limit: usize, page: u64, extra: &[(&str, &str)]| {
        let limit = limit.to_string();
        let page = page.to_string();
        let mut pairs: Vec<(&str, &str)> = vec![
            ("from_ms", from.as_str()),
            ("to_ms", to.as_str()),
            ("limit", limit.as_str()),
            ("page", page.as_str()),
        ];
        pairs.extend_from_slice(extra);
        filters(&pairs)
    };

    let mut seen = Vec::new();
    let mut page = 1_u64;
    loop {
        let value = store
            .query(GATEWAY, "clients", &page_filters(3, page, &[]), true)
            .unwrap();
        let items = value["items"].as_array().unwrap();
        let expected_rows = if page < 3 {
            3
        } else if page == 3 {
            2
        } else {
            0
        };
        assert_eq!(items.len(), expected_rows, "page {page} rows");
        assert_eq!(value["has_more"], json!(page < 3), "page {page} has_more");
        for item in items {
            let key = item_key(item);
            assert_eq!(item["attempts"], json!(2), "duplicate bucket row: {item}");
            assert_eq!(item["sample_count"], json!(2), "duplicate bucket row");
            seen.push(key);
        }
        if page >= 3 {
            break;
        }
        page += 1;
    }
    let expected_order: Vec<ClientKey> = expected.iter().cloned().collect();
    assert_eq!(seen, expected_order);
    let beyond = store
        .query(GATEWAY, "clients", &page_filters(3, 4, &[]), true)
        .unwrap();
    assert_eq!(beyond["has_more"], json!(false));
    assert!(beyond["items"].as_array().unwrap().is_empty());

    let single = store
        .query(
            GATEWAY,
            "clients",
            &page_filters(50, 1, &[("method", "passive_dns")]),
            true,
        )
        .unwrap();
    assert_eq!(single["has_more"], json!(false));
    let items = single["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(item_key(&items[0]), expected_order[0]);
    assert_eq!(items[0]["attempts"], json!(2));

    for (name, value) in [("family", "ipv6"), ("path", "lan")] {
        let filtered = store
            .query(
                GATEWAY,
                "clients",
                &page_filters(50, 1, &[(name, value)]),
                true,
            )
            .unwrap();
        let items = filtered["items"].as_array().unwrap();
        assert_eq!(items.len(), 1, "{name}={value}");
        assert_eq!(
            item_key(&items[0]),
            (
                "client-a".to_owned(),
                "passive_tcp".to_owned(),
                "ipv6".to_owned(),
                "lan".to_owned(),
                "1".to_owned(),
            )
        );
    }

    let revision_expected: Vec<ClientKey> = expected
        .iter()
        .filter(|key| key.4 == "1")
        .cloned()
        .collect();
    let mut revision_seen = Vec::new();
    for (page, expected_rows, expected_has_more) in
        [(1_u64, 3_usize, true), (2_u64, 2_usize, false)]
    {
        let filtered = store
            .query(
                GATEWAY,
                "clients",
                &page_filters(3, page, &[("config_revision", "1")]),
                true,
            )
            .unwrap();
        assert_eq!(filtered["has_more"], json!(expected_has_more));
        let items = filtered["items"].as_array().unwrap();
        assert_eq!(items.len(), expected_rows);
        for item in items {
            assert_eq!(item["attempts"], json!(2));
            revision_seen.push(item_key(item));
        }
    }
    assert_eq!(revision_seen, revision_expected);

    let client_b = store
        .query(
            GATEWAY,
            "clients",
            &page_filters(50, 1, &[("client_id", "client-b")]),
            true,
        )
        .unwrap();
    assert_eq!(client_b["has_more"], json!(false));
    let keys: Vec<ClientKey> = client_b["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(item_key)
        .collect();
    assert_eq!(
        keys,
        vec![
            (
                "client-b".to_owned(),
                "passive_tcp".to_owned(),
                "ipv4".to_owned(),
                "wan".to_owned(),
                "1".to_owned(),
            ),
            (
                "client-b".to_owned(),
                "passive_tcp".to_owned(),
                "ipv4".to_owned(),
                "wan".to_owned(),
                "2".to_owned(),
            ),
        ]
    );

    let combined = store
        .query(
            GATEWAY,
            "clients",
            &page_filters(
                1,
                1,
                &[
                    ("client_id", "client-a"),
                    ("method", "passive_tcp"),
                    ("config_revision", "2"),
                ],
            ),
            true,
        )
        .unwrap();
    assert_eq!(combined["has_more"], json!(false));
    let items = combined["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(
        item_key(&items[0]),
        (
            "client-a".to_owned(),
            "passive_tcp".to_owned(),
            "ipv4".to_owned(),
            "wan".to_owned(),
            "2".to_owned(),
        )
    );
    assert_eq!(items[0]["attempts"], json!(2));
}

#[test]
fn entity_pages_merge_sources_without_counting_basic_and_deep_twice() {
    let (_dir, path) = temp_path("quality-entity-pages.sqlite3");
    let mut store = QualityStore::open(&path).unwrap();
    let at = BASE + SECOND;
    let observations = vec![
        tcp_obs(at, "client-a", "", "", false, attempt_metrics(2)),
        tcp_obs(at, "client-a", "", "grant-1", true, attempt_metrics(2)),
        dns_obs(
            at,
            "client-a",
            "grant-1",
            "ipv6",
            "lan",
            2,
            attempt_metrics(3),
        ),
        tcp_obs(at, "client-b", "", "grant-1", true, attempt_metrics(4)),
    ];
    store
        .ingest(&batch(1, observations), b"hash", &[true; 4], BASE + MINUTE)
        .unwrap();
    let mut window = filters(&[
        ("from_ms", &BASE.to_string()),
        ("to_ms", &(BASE + MINUTE).to_string()),
        ("group_by", "id"),
        ("limit", "1"),
    ]);
    let clients = store.query(GATEWAY, "clients", &window, true).unwrap();
    assert_eq!(clients["items"].as_array().unwrap().len(), 1);
    assert_eq!(clients["items"][0]["id"], "client-a");
    assert_eq!(clients["items"][0]["attempts"], 5);
    assert!(clients["items"][0]["latency_ms"].is_null());
    assert_eq!(clients["has_more"], true);

    let apps = store.query(GATEWAY, "applications", &window, true).unwrap();
    assert_eq!(apps["items"].as_array().unwrap().len(), 1);
    assert_eq!(apps["items"][0]["id"], "unattributed");
    assert_eq!(apps["items"][0]["attempts"], 9);
    assert_eq!(apps["has_more"], false);

    window.insert("page".into(), "2".into());
    let clients = store.query(GATEWAY, "clients", &window, true).unwrap();
    assert_eq!(clients["items"][0]["id"], "client-b");
    assert_eq!(clients["has_more"], false);

    window.remove("page");
    window.insert("method".into(), "passive_dns".into());
    for resource in ["clients", "applications"] {
        let filtered = store.query(GATEWAY, resource, &window, true).unwrap();
        assert_eq!(filtered["items"][0]["method"], "passive_dns");
        assert_eq!(filtered["items"][0]["attempts"], 3);
        assert_eq!(filtered["has_more"], false);
    }
}

#[test]
fn clients_and_applications_apply_pro_and_filter_boundaries() {
    let (_dir, path) = temp_path("quality-fanout-clients-apps.sqlite3");
    let mut store = QualityStore::open(&path).unwrap();
    let now = BASE + MINUTE;
    let observations = vec![
        tcp_obs(
            BASE + SECOND,
            "client-deep",
            "flow-deep",
            "grant-1",
            true,
            attempt_metrics(2),
        ),
        tcp_obs(
            BASE + 2 * SECOND,
            "client-unattr",
            "flow-unattr",
            "grant-1",
            true,
            attempt_metrics(1),
        ),
        tcp_obs(
            BASE + 3 * SECOND,
            "client-basic",
            "",
            "",
            false,
            attempt_metrics(3),
        ),
    ];
    store
        .ingest(&batch(1, observations), b"hash", &[true; 3], now)
        .unwrap();
    assert_eq!(
        store
            .correct_attribution(
                GATEWAY,
                STREAM,
                "flow-deep",
                1,
                Some("client-deep"),
                Some("app-video"),
                now,
                true,
            )
            .unwrap(),
        1
    );
    assert_eq!(
        bucket_stats(&store, "client", "client-deep", MINUTE, BASE, true).unwrap()["attempts"],
        json!(2)
    );
    assert_eq!(
        bucket_stats(&store, "client", "client-basic", MINUTE, BASE, false).unwrap()["attempts"],
        json!(3)
    );
    assert_eq!(
        bucket_stats(&store, "application", "app-video", MINUTE, BASE, true).unwrap()["attempts"],
        json!(2)
    );
    assert_eq!(
        bucket_stats(&store, "application", "unattributed", MINUTE, BASE, true).unwrap()["attempts"],
        json!(1)
    );
    assert!(
        bucket_stats(&store, "application", "unattributed", MINUTE, BASE, true)
            .is_some_and(|stats| stats["attempts"] == json!(1))
    );

    let window = filters(&[
        ("from_ms", &BASE.to_string()),
        ("to_ms", &(BASE + MINUTE).to_string()),
    ]);
    let pro_clients = store.query(GATEWAY, "clients", &window, true).unwrap();
    assert_eq!(pro_clients["has_more"], json!(false));
    let items = pro_clients["items"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    let summaries: Vec<(String, u64, Value)> = items
        .iter()
        .map(|item| {
            (
                item["id"].as_str().unwrap().to_owned(),
                item["attempts"].as_u64().unwrap(),
                item["retransmission_pct"].clone(),
            )
        })
        .collect();
    assert_eq!(
        summaries[0].0, "client-basic",
        "clients sorted by source key"
    );
    assert_eq!(summaries[0].1, 3);
    assert!(summaries[0].2.is_null());
    assert_eq!(summaries[1].0, "client-deep");
    assert_eq!(summaries[1].1, 2);
    assert_close(&summaries[1].2, 10.0);
    assert_eq!(summaries[2].0, "client-unattr");
    assert_eq!(summaries[2].1, 1);
    assert_close(&summaries[2].2, 10.0);

    let basic_clients = store.query(GATEWAY, "clients", &window, false).unwrap();
    assert_eq!(basic_clients["has_more"], json!(false));
    let items = basic_clients["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], json!("client-basic"));
    assert_eq!(items[0]["attempts"], json!(3));
    assert!(items[0]["retransmission_pct"].is_null());

    let hidden = filters(&[
        ("from_ms", &BASE.to_string()),
        ("to_ms", &(BASE + MINUTE).to_string()),
        ("client_id", "client-deep"),
    ]);
    let basic_hidden = store.query(GATEWAY, "clients", &hidden, false).unwrap();
    assert_eq!(basic_hidden["has_more"], json!(false));
    assert!(basic_hidden["items"].as_array().unwrap().is_empty());
    let pro_visible = store.query(GATEWAY, "clients", &hidden, true).unwrap();
    let items = pro_visible["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], json!("client-deep"));
    assert_eq!(items[0]["attempts"], json!(2));

    assert!(matches!(
        store.query(GATEWAY, "applications", &window, false),
        Err(Error::InvalidQuery)
    ));
    let applications = store.query(GATEWAY, "applications", &window, true).unwrap();
    assert_eq!(applications["has_more"], json!(false));
    let items = applications["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["id"], json!("app-video"));
    assert_eq!(items[0]["method"], json!("passive_tcp"));
    assert_eq!(items[0]["family"], json!("ipv4"));
    assert_eq!(items[0]["path"], json!("wan"));
    assert_eq!(items[0]["config_revision"], json!("1"));
    assert_eq!(items[0]["attempts"], json!(2));
    assert_close(&items[0]["retransmission_pct"], 10.0);
    assert_eq!(items[1]["id"], json!("unattributed"));
    assert_eq!(items[1]["attempts"], json!(1));
    assert_close(&items[1]["retransmission_pct"], 10.0);

    let app_filter = filters(&[
        ("from_ms", &BASE.to_string()),
        ("to_ms", &(BASE + MINUTE).to_string()),
        ("application_id", "app-video"),
    ]);
    assert!(matches!(
        store.query(GATEWAY, "overview", &app_filter, false),
        Err(Error::InvalidQuery)
    ));
    let app_overview = store.query(GATEWAY, "overview", &app_filter, true).unwrap();
    assert_eq!(app_overview["attempts"], json!(2));
    assert_close(&app_overview["retransmission_pct"], 10.0);

    let basic_scoped = store
        .query(
            GATEWAY,
            "overview",
            &filters(&[
                ("from_ms", &BASE.to_string()),
                ("to_ms", &(BASE + MINUTE).to_string()),
                ("client_id", "client-deep"),
            ]),
            false,
        )
        .unwrap();
    assert!(basic_scoped["attempts"].is_null());
    let pro_scoped = store
        .query(
            GATEWAY,
            "overview",
            &filters(&[
                ("from_ms", &BASE.to_string()),
                ("to_ms", &(BASE + MINUTE).to_string()),
                ("client_id", "client-deep"),
            ]),
            true,
        )
        .unwrap();
    assert_eq!(pro_scoped["attempts"], json!(2));
}
