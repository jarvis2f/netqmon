#![allow(clippy::too_many_lines)]

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use netqmon_protocol::v1::quality_observation::Detail;
use netqmon_protocol::v1::{
    ActiveProbeWindow, InterfaceWindow, QualityBatch, QualityMetrics, QualityObservation,
};
use netqmon_storage::quality::QualityStore;
use serde_json::{Map, Value, json};
use tempfile::TempDir;

const MINUTE: u64 = 60_000;
const HOUR: u64 = 3_600_000;
const DAY: u64 = 86_400_000;
const MIB: u64 = 1024 * 1024;
const PHYSICAL_CAP: u64 = 256 * MIB;
// Aligned to ten seconds, a minute, fifteen minutes and an hour.
const BASE: u64 = 1_699_999_200_000;
const DAYS: u64 = 90;
const END: u64 = BASE + DAYS * DAY;
const STREAM_ID: &str = "0123456789abcdef0123456789abcdef";

const PAGE_TARGETS: u64 = 128;
const PAGE_INTERFACES: u64 = 128;
const ANCHOR_90D_HOURS: u64 = DAYS * 24;
const ANCHOR_24H_POINTS: u64 = 24 * 60 / 2;
const PAGE_OBS_PER_DAY: u64 = PAGE_TARGETS * 24;
const TOTAL_24H_TARGET_OBS: u64 = 24 + PAGE_OBS_PER_DAY + ANCHOR_24H_POINTS;
const TOTAL_90D_TARGET_OBS: u64 = ANCHOR_90D_HOURS + PAGE_OBS_PER_DAY + ANCHOR_24H_POINTS;
const TOTAL_OBS_PER_GW: u64 = TOTAL_90D_TARGET_OBS + PAGE_INTERFACES * 24;
const BATCHES_PER_GW: u64 = 24 + 24 + 30 + 6;

const HOT_SAMPLES: usize = 20;
const COLD_SAMPLES: usize = 20;

#[derive(Clone, Copy, Debug)]
struct Gateway {
    id: &'static str,
    attempts_per_obs: u64,
    ifindex_base: u32,
}

fn gateways() -> [Gateway; 3] {
    [
        Gateway {
            id: "gw-load-a",
            attempts_per_obs: 5,
            ifindex_base: 0,
        },
        Gateway {
            id: "gw-load-b",
            attempts_per_obs: 10,
            ifindex_base: 1_000,
        },
        Gateway {
            id: "gw-load-c",
            attempts_per_obs: 15,
            ifindex_base: 2_000,
        },
    ]
}

#[derive(Clone, Copy, Debug)]
enum QueryKind {
    Overview24h,
    Series24h,
    Series90d,
    TargetsPage,
    InterfacesPage,
}

const QUERY_KINDS: [QueryKind; 5] = [
    QueryKind::Overview24h,
    QueryKind::Series24h,
    QueryKind::Series90d,
    QueryKind::TargetsPage,
    QueryKind::InterfacesPage,
];

impl QueryKind {
    fn name(self) -> &'static str {
        match self {
            Self::Overview24h => "24h-overview",
            Self::Series24h => "24h-series-720",
            Self::Series90d => "90d-series-720",
            Self::TargetsPage => "targets-page-100",
            Self::InterfacesPage => "interfaces-page-100",
        }
    }

    fn resource(self) -> &'static str {
        match self {
            Self::Overview24h => "overview",
            Self::Series24h | Self::Series90d => "series",
            Self::TargetsPage => "targets",
            Self::InterfacesPage => "interfaces",
        }
    }

    fn threshold_ms(self) -> f64 {
        match self {
            Self::Series90d => 500.0,
            _ => 300.0,
        }
    }

    fn filters(self) -> HashMap<String, String> {
        match self {
            Self::Overview24h => window_filters(END - DAY, END),
            Self::Series24h => series_filters(END - DAY, END),
            Self::Series90d => series_filters(BASE, END),
            Self::TargetsPage | Self::InterfacesPage => page_filters(1),
        }
    }
}

fn window_filters(from_ms: u64, to_ms: u64) -> HashMap<String, String> {
    HashMap::from([
        ("from_ms".to_owned(), from_ms.to_string()),
        ("to_ms".to_owned(), to_ms.to_string()),
    ])
}

fn series_filters(from_ms: u64, to_ms: u64) -> HashMap<String, String> {
    let mut f = window_filters(from_ms, to_ms);
    f.insert("points".to_owned(), "720".to_owned());
    f
}

fn page_filters(page: u64) -> HashMap<String, String> {
    let mut f = window_filters(END - DAY, END);
    f.insert("limit".to_owned(), "100".to_owned());
    f.insert("page".to_owned(), page.to_string());
    f
}

fn active_metrics(attempts: u64) -> QualityMetrics {
    QualityMetrics {
        attempts,
        successes: attempts,
        eligible: attempts,
        observed: attempts,
        latency_count: attempts,
        latency_sum_us: attempts * 1_500,
        latency_min_us: 1_000,
        latency_max_us: 2_000,
        ..Default::default()
    }
}

fn active_obs(at_ms: u64, target_id: String, attempts: u64) -> QualityObservation {
    QualityObservation {
        observed_at_ms: at_ms,
        path: "wan".to_owned(),
        family: "ipv4".to_owned(),
        config_revision: 1,
        metrics: Some(active_metrics(attempts)),
        detail: Some(Detail::Active(ActiveProbeWindow {
            target_id,
            method: "icmp".to_owned(),
            outcome: "success".to_owned(),
            ..Default::default()
        })),
        ..Default::default()
    }
}

fn interface_obs(at_ms: u64, ifindex: u32, attempts: u64) -> QualityObservation {
    QualityObservation {
        observed_at_ms: at_ms,
        path: "wan".to_owned(),
        family: "ipv4".to_owned(),
        config_revision: 1,
        metrics: Some(active_metrics(attempts)),
        detail: Some(Detail::Interface(InterfaceWindow {
            ifindex,
            generation: 1,
            rx_bps: Some(1_000_000 + u64::from(ifindex)),
            tx_bps: Some(500_000 + u64::from(ifindex)),
            drops: Some(0),
            errors: Some(0),
            backlog_bytes: Some(0),
            qlen: Some(0),
            qdisc_drops: Some(0),
            kind: "eth".to_owned(),
            handle: 0,
            parent: 0,
            rx_bytes: Some(1_000 + u64::from(ifindex)),
            tx_bytes: Some(500 + u64::from(ifindex)),
            rx_packets: Some(10),
            tx_packets: Some(10),
            requeues: Some(0),
            overlimits: Some(0),
        })),
        ..Default::default()
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct FileSizes {
    main: u64,
    wal: u64,
    shm: u64,
}

impl FileSizes {
    fn total(self) -> u64 {
        self.main.saturating_add(self.wal).saturating_add(self.shm)
    }

    fn to_json(self) -> Value {
        json!({
            "main": self.main,
            "wal": self.wal,
            "shm": self.shm,
            "total": self.total(),
            "total_mib": round3(self.total() as f64 / MIB as f64),
        })
    }
}

fn path_with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut value = OsString::from(path.as_os_str());
    value.push(suffix);
    PathBuf::from(value)
}

fn file_len(path: &Path, label: &str) -> Result<u64, String> {
    match fs::metadata(path) {
        Ok(meta) => Ok(meta.len()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(format!("stat {label}: {error}")),
    }
}

fn file_sizes(path: &Path) -> Result<FileSizes, String> {
    Ok(FileSizes {
        main: file_len(path, "main DB")?,
        wal: file_len(&path_with_suffix(path, "-wal"), "WAL")?,
        shm: file_len(&path_with_suffix(path, "-shm"), "SHM")?,
    })
}

struct SizeTracker {
    path: PathBuf,
    peak: FileSizes,
    peak_at: String,
    peak_total: u64,
    samples: u64,
}

impl SizeTracker {
    fn new(path: &Path) -> Self {
        Self {
            path: path.to_owned(),
            peak: FileSizes::default(),
            peak_at: "initial".to_owned(),
            peak_total: 0,
            samples: 0,
        }
    }

    fn sample(&mut self, at: &str) -> Result<FileSizes, String> {
        let sizes = file_sizes(&self.path)?;
        self.samples += 1;
        if sizes.total() > self.peak_total {
            self.peak = sizes;
            self.peak_total = sizes.total();
            self.peak_at = at.to_owned();
        }
        Ok(sizes)
    }

    fn peak_json(&self) -> Value {
        let mut value = self.peak.to_json();
        if let Some(object) = value.as_object_mut() {
            object.insert("at".to_owned(), json!(self.peak_at));
            object.insert("observed_samples".to_owned(), json!(self.samples));
        }
        value
    }
}

fn round3(value: f64) -> f64 {
    (value * 1_000.0).round() / 1_000.0
}

fn percentile(sorted: &[f64], percent: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let rank = ((percent / 100.0) * sorted.len() as f64).ceil() as usize;
    let index = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[index]
}

fn summarize(kind: QueryKind, latencies: Vec<f64>, shape: Value) -> (Value, bool) {
    let mut sorted = latencies.clone();
    sorted.sort_by(f64::total_cmp);
    let p50 = percentile(&sorted, 50.0);
    let p95 = percentile(&sorted, 95.0);
    let max = *sorted.last().unwrap_or(&0.0);
    let min = *sorted.first().unwrap_or(&0.0);
    let threshold = kind.threshold_ms();
    let passed = p95 <= threshold;
    let samples_ms: Vec<Value> = latencies.iter().map(|v| json!(round3(*v))).collect();
    (
        json!({
            "samples": latencies.len(),
            "min_ms": round3(min),
            "p50_ms": round3(p50),
            "p95_ms": round3(p95),
            "max_ms": round3(max),
            "threshold_ms": threshold,
            "passed": passed,
            "percentile_rule": "nearest-rank",
            "shape": shape,
            "samples_ms": samples_ms,
        }),
        passed,
    )
}

fn expected_target_ids(gateway: &Gateway) -> HashSet<String> {
    let mut ids = HashSet::new();
    ids.insert(format!("{}-90d-anchor", gateway.id));
    ids.insert(format!("{}-24h-anchor", gateway.id));
    for index in 0..PAGE_TARGETS {
        ids.insert(format!("{}-target-{index:03}", gateway.id));
    }
    ids
}

fn expected_interface_ids(gateway: &Gateway) -> HashSet<String> {
    (1..=PAGE_INTERFACES)
        .map(|index| format!("{}-1-eth-0-0", u64::from(gateway.ifindex_base) + index))
        .collect()
}

fn expect_has_more(value: &Value, expected: bool, label: &str) -> Result<(), String> {
    let has_more = value
        .get("has_more")
        .and_then(Value::as_bool)
        .ok_or_else(|| format!("{label} has_more missing or not boolean: {value}"))?;
    if has_more != expected {
        return Err(format!(
            "{label} has_more {has_more} != expected {expected}"
        ));
    }
    Ok(())
}

fn validate_query(kind: QueryKind, value: &Value, gateway: &Gateway) -> Result<Value, String> {
    let attempts_per_obs = gateway.attempts_per_obs;
    match kind {
        QueryKind::Overview24h => {
            let expected = TOTAL_24H_TARGET_OBS * attempts_per_obs;
            let attempts = value
                .get("attempts")
                .and_then(Value::as_u64)
                .ok_or_else(|| format!("overview attempts missing or null: {value}"))?;
            if attempts != expected {
                return Err(format!(
                    "overview attempts {attempts} != expected {expected}"
                ));
            }
            let successes = value
                .get("successes")
                .and_then(Value::as_u64)
                .ok_or_else(|| "overview successes missing or null".to_owned())?;
            if successes != expected {
                return Err(format!(
                    "overview successes {successes} != expected {expected}"
                ));
            }
            Ok(json!({"attempts": attempts, "successes": successes}))
        }
        QueryKind::Series24h => validate_series(
            value,
            720,
            120_000,
            END - DAY,
            120_000,
            TOTAL_24H_TARGET_OBS * attempts_per_obs,
            attempts_per_obs,
        ),
        QueryKind::Series90d => validate_series(
            value,
            720,
            3 * HOUR,
            BASE,
            3 * HOUR,
            TOTAL_90D_TARGET_OBS * attempts_per_obs,
            3 * attempts_per_obs,
        ),
        QueryKind::TargetsPage => {
            expect_has_more(value, true, "targets page 1")?;
            let items = value
                .get("items")
                .and_then(Value::as_array)
                .ok_or_else(|| "targets items missing".to_owned())?;
            if items.len() != 100 {
                return Err(format!("targets page rows {} != 100", items.len()));
            }
            let prefix = format!("{}-", gateway.id);
            let mut ids = HashSet::new();
            for item in items {
                let id = item
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "target item id missing".to_owned())?;
                if !id.starts_with(&prefix) {
                    return Err(format!("target id {id} leaked across gateway boundary"));
                }
                if !ids.insert(id.to_owned()) {
                    return Err(format!("duplicate target id {id}"));
                }
                if item.get("attempts").and_then(Value::as_u64).unwrap_or(0) == 0 {
                    return Err(format!("target item {id} has no measured attempts"));
                }
            }
            Ok(json!({"rows": items.len(), "unique_ids": ids.len(), "has_more": true}))
        }
        QueryKind::InterfacesPage => {
            expect_has_more(value, true, "interfaces page 1")?;
            let items = value
                .get("items")
                .and_then(Value::as_array)
                .ok_or_else(|| "interfaces items missing".to_owned())?;
            if items.len() != 100 {
                return Err(format!("interfaces page rows {} != 100", items.len()));
            }
            let low = u64::from(gateway.ifindex_base) + 1;
            let high = u64::from(gateway.ifindex_base) + PAGE_INTERFACES;
            let mut ids = HashSet::new();
            for item in items {
                let id = item
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "interface item id missing".to_owned())?;
                let ifindex = id
                    .split('-')
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                    .ok_or_else(|| format!("interface id {id} has no numeric ifindex"))?;
                if !(low..=high).contains(&ifindex) {
                    return Err(format!("interface id {id} leaked across gateway boundary"));
                }
                if !ids.insert(id.to_owned()) {
                    return Err(format!("duplicate interface id {id}"));
                }
                if item.get("attempts").and_then(Value::as_u64).unwrap_or(0) == 0 {
                    return Err(format!("interface item {id} has no measured attempts"));
                }
            }
            Ok(json!({"rows": items.len(), "unique_ids": ids.len(), "has_more": true}))
        }
    }
}

fn validate_series(
    value: &Value,
    expected_points: usize,
    expected_step_ms: u64,
    expected_origin: u64,
    expected_stride_ms: u64,
    expected_attempts_sum: u64,
    minimum_point_attempts: u64,
) -> Result<Value, String> {
    let points = value
        .get("points")
        .and_then(Value::as_array)
        .ok_or_else(|| "series points missing".to_owned())?;
    if points.len() != expected_points {
        return Err(format!(
            "series points {} != {expected_points}",
            points.len()
        ));
    }
    let step = value
        .get("step_ms")
        .and_then(Value::as_u64)
        .ok_or_else(|| "series step_ms missing".to_owned())?;
    if step != expected_step_ms {
        return Err(format!("series step_ms {step} != {expected_step_ms}"));
    }
    let mut attempts_sum = 0_u64;
    let mut minimum_attempts = u64::MAX;
    for (index, point) in points.iter().enumerate() {
        let at = point
            .get("at_ms")
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("series point {index} missing at_ms"))?;
        let expected_at = expected_origin + (index as u64) * expected_stride_ms;
        if at != expected_at {
            return Err(format!(
                "series point {index} at_ms {at} != expected {expected_at}"
            ));
        }
        let attempts = point
            .get("attempts")
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("series point {index} has no measured attempts"))?;
        if attempts < minimum_point_attempts {
            return Err(format!(
                "series point {index} attempts {attempts} < minimum {minimum_point_attempts}"
            ));
        }
        minimum_attempts = minimum_attempts.min(attempts);
        attempts_sum = attempts_sum
            .checked_add(attempts)
            .ok_or_else(|| "series attempts sum overflowed".to_owned())?;
    }
    if attempts_sum != expected_attempts_sum {
        return Err(format!(
            "series attempts sum {attempts_sum} != expected {expected_attempts_sum}"
        ));
    }
    Ok(json!({
        "points": points.len(),
        "step_ms": step,
        "attempts_sum": attempts_sum,
        "minimum_point_attempts": minimum_attempts,
    }))
}

fn ingest_batch(
    store: &mut QualityStore,
    tracker: &mut SizeTracker,
    gateway: &Gateway,
    sequence: u64,
    observations: Vec<QualityObservation>,
    observations_total: &mut u64,
    batches_total: &mut u64,
) -> Result<(), String> {
    if observations.is_empty() {
        return Err("refusing to ingest empty synthetic batch".to_owned());
    }
    let count = observations.len() as u64;
    let batch = QualityBatch {
        gateway_id: gateway.id.to_owned(),
        stream_id: STREAM_ID.to_owned(),
        sequence,
        quality_protocol_version: 1,
        observations,
        ..Default::default()
    };
    let digest = format!("synthetic-quality-load:{}:{sequence}", gateway.id).into_bytes();
    let allowed = vec![true; batch.observations.len()];
    let ack = store
        .ingest(&batch, &digest, &allowed, END)
        .map_err(|error| {
            format!(
                "ingest gateway {} sequence {sequence}: {error:?}",
                gateway.id
            )
        })?;
    if ack.gateway_id != gateway.id
        || ack.stream_id != STREAM_ID
        || ack.sequence != sequence
        || ack.license_filtered != 0
    {
        return Err(format!(
            "unexpected ack for gateway {} sequence {sequence}: {ack:?}",
            gateway.id
        ));
    }
    *observations_total += count;
    *batches_total += 1;
    tracker.sample(&format!("ingest {} seq {sequence}", gateway.id))?;
    Ok(())
}

fn measure_hot(
    reader: &QualityStore,
    gateways: &[Gateway],
    report: &mut Map<String, Value>,
) -> Result<Vec<String>, String> {
    let mut violations = Vec::new();
    let mut all = Map::new();
    for gateway in gateways {
        let mut gateway_results = Map::new();
        for kind in QUERY_KINDS {
            let filters = kind.filters();
            let phase = format!("hot {} {}", gateway.id, kind.name());
            let warmup = reader
                .query(gateway.id, kind.resource(), &filters, false)
                .map_err(|error| format!("{phase} warmup query failed: {error}"))?;
            let shape = validate_query(kind, &warmup, gateway)
                .map_err(|error| format!("{phase} warmup validation failed: {error}"))?;
            let mut latencies = Vec::with_capacity(HOT_SAMPLES);
            for sample in 0..HOT_SAMPLES {
                let start = Instant::now();
                let value = reader
                    .query(gateway.id, kind.resource(), &filters, false)
                    .map_err(|error| format!("{phase} sample {sample} query failed: {error}"))?;
                let elapsed_ms = start.elapsed().as_secs_f64() * 1_000.0;
                latencies.push(elapsed_ms);
                validate_query(kind, &value, gateway).map_err(|error| {
                    format!("{phase} sample {sample} validation failed: {error}")
                })?;
            }
            let (summary, passed) = summarize(kind, latencies, shape);
            if !passed {
                violations.push(format!(
                    "{phase} p95 {}ms > {}ms",
                    summary["p95_ms"], summary["threshold_ms"]
                ));
            }
            gateway_results.insert(kind.name().to_owned(), summary);
            all.insert(
                gateway.id.to_owned(),
                Value::Object(gateway_results.clone()),
            );
            report.insert("hot_queries".to_owned(), Value::Object(all.clone()));
        }
    }
    Ok(violations)
}

fn measure_cold(
    store: &QualityStore,
    gateways: &[Gateway],
    report: &mut Map<String, Value>,
) -> Result<Vec<String>, String> {
    let mut violations = Vec::new();
    let mut all = Map::new();
    for gateway in gateways {
        let mut gateway_results = Map::new();
        for kind in QUERY_KINDS {
            let filters = kind.filters();
            let phase = format!("cold {} {}", gateway.id, kind.name());
            let mut latencies = Vec::with_capacity(COLD_SAMPLES);
            let mut shape = Value::Null;
            for sample in 0..COLD_SAMPLES {
                let reader = store
                    .reader()
                    .map_err(|error| {
                        format!("{phase} sample {sample} reader open failed: {error}")
                    })?
                    .ok_or_else(|| format!("{phase} sample {sample} reader unavailable"))?;
                let start = Instant::now();
                let value = reader
                    .query(gateway.id, kind.resource(), &filters, false)
                    .map_err(|error| format!("{phase} sample {sample} query failed: {error}"))?;
                let elapsed_ms = start.elapsed().as_secs_f64() * 1_000.0;
                latencies.push(elapsed_ms);
                drop(reader);
                shape = validate_query(kind, &value, gateway).map_err(|error| {
                    format!("{phase} sample {sample} validation failed: {error}")
                })?;
            }
            let (summary, passed) = summarize(kind, latencies, shape);
            if !passed {
                violations.push(format!(
                    "{phase} p95 {}ms > {}ms",
                    summary["p95_ms"], summary["threshold_ms"]
                ));
            }
            gateway_results.insert(kind.name().to_owned(), summary);
            all.insert(
                gateway.id.to_owned(),
                Value::Object(gateway_results.clone()),
            );
            report.insert("cold_queries".to_owned(), Value::Object(all.clone()));
        }
    }
    Ok(violations)
}

fn check_isolation(
    store: &QualityStore,
    reader: &QualityStore,
    gateways: &[Gateway],
) -> Result<Value, String> {
    let conn = store.connection();
    let expected_gateway_ids: Vec<String> = gateways.iter().map(|g| g.id.to_owned()).collect();
    let mut stmt = conn
        .prepare("SELECT DISTINCT gateway_id FROM quality_bucket ORDER BY gateway_id")
        .map_err(|error| format!("prepare gateway isolation query: {error}"))?;
    let actual_gateway_ids: Vec<String> = stmt
        .query_map([], |row| row.get(0))
        .map_err(|error| format!("query gateway isolation: {error}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("collect gateway isolation: {error}"))?;
    if actual_gateway_ids != expected_gateway_ids {
        return Err(format!(
            "bucket gateway ids {actual_gateway_ids:?} != expected {expected_gateway_ids:?}"
        ));
    }
    let stream_count: i64 = conn
        .query_row(
            "SELECT count(DISTINCT stream_id) FROM quality_streams",
            [],
            |row| row.get(0),
        )
        .map_err(|error| format!("query distinct stream ids: {error}"))?;
    if stream_count != 1 {
        return Err(format!("expected one shared stream id, got {stream_count}"));
    }

    let mut bucket_rows_by_gateway = Map::new();
    let mut target_id_counts = Map::new();
    let mut interface_id_counts = Map::new();
    let mut receipts_by_gateway = Map::new();
    let mut overview_attempts = Map::new();

    for gateway in gateways {
        let bucket_count: i64 = conn
            .query_row(
                "SELECT count(*) FROM quality_bucket WHERE gateway_id=?",
                [gateway.id],
                |row| row.get(0),
            )
            .map_err(|error| format!("count buckets for {}: {error}", gateway.id))?;
        if bucket_count <= 0 {
            return Err(format!("gateway {} has no buckets", gateway.id));
        }
        bucket_rows_by_gateway.insert(gateway.id.to_owned(), json!(bucket_count));

        let expected_targets = expected_target_ids(gateway);
        let mut target_stmt = conn
            .prepare(
                "SELECT DISTINCT id FROM quality_bucket WHERE gateway_id=? AND dimension='target'",
            )
            .map_err(|error| format!("prepare target ids for {}: {error}", gateway.id))?;
        let actual_targets: HashSet<String> = target_stmt
            .query_map([gateway.id], |row| row.get(0))
            .map_err(|error| format!("query target ids for {}: {error}", gateway.id))?
            .collect::<Result<HashSet<_>, _>>()
            .map_err(|error| format!("collect target ids for {}: {error}", gateway.id))?;
        if actual_targets != expected_targets {
            return Err(format!(
                "target ids mismatch for {}: actual {} expected {}",
                gateway.id,
                actual_targets.len(),
                expected_targets.len()
            ));
        }
        target_id_counts.insert(gateway.id.to_owned(), json!(actual_targets.len()));

        let expected_interfaces = expected_interface_ids(gateway);
        let mut interface_stmt = conn
            .prepare(
                "SELECT DISTINCT id FROM quality_bucket WHERE gateway_id=? AND dimension='interface'",
            )
            .map_err(|error| format!("prepare interface ids for {}: {error}", gateway.id))?;
        let actual_interfaces: HashSet<String> = interface_stmt
            .query_map([gateway.id], |row| row.get(0))
            .map_err(|error| format!("query interface ids for {}: {error}", gateway.id))?
            .collect::<Result<HashSet<_>, _>>()
            .map_err(|error| format!("collect interface ids for {}: {error}", gateway.id))?;
        if actual_interfaces != expected_interfaces {
            return Err(format!(
                "interface ids mismatch for {}: actual {} expected {}",
                gateway.id,
                actual_interfaces.len(),
                expected_interfaces.len()
            ));
        }
        interface_id_counts.insert(gateway.id.to_owned(), json!(actual_interfaces.len()));

        let receipt_count: i64 = conn
            .query_row(
                "SELECT count(*) FROM quality_receipts WHERE gateway_id=?",
                [gateway.id],
                |row| row.get(0),
            )
            .map_err(|error| format!("count receipts for {}: {error}", gateway.id))?;
        if receipt_count != BATCHES_PER_GW as i64 {
            return Err(format!(
                "receipt count for {} is {receipt_count}, expected {BATCHES_PER_GW}",
                gateway.id
            ));
        }
        receipts_by_gateway.insert(gateway.id.to_owned(), json!(receipt_count));

        let highwater: Vec<u8> = conn
            .query_row(
                "SELECT highwater FROM quality_streams WHERE gateway_id=?",
                [gateway.id],
                |row| row.get(0),
            )
            .map_err(|error| format!("query highwater for {}: {error}", gateway.id))?;
        if highwater != BATCHES_PER_GW.to_be_bytes() {
            return Err(format!(
                "highwater mismatch for {}: {highwater:?}",
                gateway.id
            ));
        }

        let filters_24h = window_filters(END - DAY, END);
        let overview = reader
            .query(gateway.id, "overview", &filters_24h, false)
            .map_err(|error| format!("isolation overview for {}: {error}", gateway.id))?;
        let attempts = overview
            .get("attempts")
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("isolation overview attempts missing for {}", gateway.id))?;
        let expected_attempts = TOTAL_24H_TARGET_OBS * gateway.attempts_per_obs;
        if attempts != expected_attempts {
            return Err(format!(
                "overview attempts for {} is {attempts}, expected {expected_attempts}",
                gateway.id
            ));
        }
        overview_attempts.insert(gateway.id.to_owned(), json!(attempts));

        let mut target_page_ids = HashSet::new();
        for (page, expected_rows, expected_has_more) in
            [(1_u64, 100_usize, true), (2_u64, 30_usize, false)]
        {
            let filters = page_filters(page);
            let value = reader
                .query(gateway.id, "targets", &filters, false)
                .map_err(|error| {
                    format!("isolation targets page {page} for {}: {error}", gateway.id)
                })?;
            expect_has_more(
                &value,
                expected_has_more,
                &format!("targets page {page} for {}", gateway.id),
            )?;
            let items = value
                .get("items")
                .and_then(Value::as_array)
                .ok_or_else(|| format!("targets page {page} missing for {}", gateway.id))?;
            if items.len() != expected_rows {
                return Err(format!(
                    "targets page {page} for {} has {} rows, expected {expected_rows}",
                    gateway.id,
                    items.len()
                ));
            }
            let prefix = format!("{}-", gateway.id);
            for item in items {
                let id = item
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| format!("targets page {page} item missing id"))?;
                if !id.starts_with(&prefix) {
                    return Err(format!("targets page {page} leaked id {id}"));
                }
                target_page_ids.insert(id.to_owned());
            }
        }
        if target_page_ids != expected_targets {
            return Err(format!(
                "targets pages union mismatch for {}: {} ids",
                gateway.id,
                target_page_ids.len()
            ));
        }

        let mut interface_page_ids = HashSet::new();
        for (page, expected_rows, expected_has_more) in
            [(1_u64, 100_usize, true), (2_u64, 28_usize, false)]
        {
            let filters = page_filters(page);
            let value = reader
                .query(gateway.id, "interfaces", &filters, false)
                .map_err(|error| {
                    format!(
                        "isolation interfaces page {page} for {}: {error}",
                        gateway.id
                    )
                })?;
            expect_has_more(
                &value,
                expected_has_more,
                &format!("interfaces page {page} for {}", gateway.id),
            )?;
            let items = value
                .get("items")
                .and_then(Value::as_array)
                .ok_or_else(|| format!("interfaces page {page} missing for {}", gateway.id))?;
            if items.len() != expected_rows {
                return Err(format!(
                    "interfaces page {page} for {} has {} rows, expected {expected_rows}",
                    gateway.id,
                    items.len()
                ));
            }
            for item in items {
                let id = item
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| format!("interfaces page {page} item missing id"))?;
                interface_page_ids.insert(id.to_owned());
            }
        }
        if interface_page_ids != expected_interfaces {
            return Err(format!(
                "interfaces pages union mismatch for {}: {} ids",
                gateway.id,
                interface_page_ids.len()
            ));
        }
    }

    let unknown = "gw-load-unknown";
    let unknown_overview = reader
        .query(unknown, "overview", &window_filters(END - DAY, END), false)
        .map_err(|error| format!("unknown gateway overview: {error}"))?;
    if !unknown_overview.get("attempts").is_some_and(Value::is_null) {
        return Err(format!(
            "unknown gateway overview should have null attempts: {unknown_overview}"
        ));
    }
    let unknown_targets = reader
        .query(unknown, "targets", &page_filters(1), false)
        .map_err(|error| format!("unknown gateway targets: {error}"))?;
    expect_has_more(&unknown_targets, false, "unknown gateway targets")?;
    let unknown_target_items = unknown_targets
        .get("items")
        .and_then(Value::as_array)
        .map_or(usize::MAX, Vec::len);
    if unknown_target_items != 0 {
        return Err(format!(
            "unknown gateway targets returned {unknown_target_items} rows"
        ));
    }
    let unknown_series = reader
        .query(unknown, "series", &series_filters(END - DAY, END), false)
        .map_err(|error| format!("unknown gateway series: {error}"))?;
    let unknown_points = unknown_series
        .get("points")
        .and_then(Value::as_array)
        .map_or(usize::MAX, Vec::len);
    if unknown_points != 0 {
        return Err(format!(
            "unknown gateway series returned {unknown_points} points"
        ));
    }

    Ok(json!({
        "gateways_with_buckets": actual_gateway_ids.len(),
        "bucket_rows_by_gateway": bucket_rows_by_gateway,
        "target_ids_by_gateway": target_id_counts,
        "interface_ids_by_gateway": interface_id_counts,
        "receipts_by_gateway": receipts_by_gateway,
        "shared_stream_id": true,
        "shared_sequence_range_isolated": true,
        "target_ids_isolated": true,
        "interface_ids_isolated": true,
        "unknown_gateway_empty": true,
        "overview_attempts": overview_attempts,
    }))
}

fn run(report: &mut Map<String, Value>) -> Result<(), String> {
    let gateways = gateways();
    let mut workload = Map::new();
    workload.insert(
        "gateways".to_owned(),
        json!(gateways.iter().map(|g| g.id).collect::<Vec<_>>()),
    );
    workload.insert("days".to_owned(), json!(DAYS));
    workload.insert("base_ms".to_owned(), json!(BASE));
    workload.insert("end_ms".to_owned(), json!(END));
    workload.insert("page_targets_per_gateway".to_owned(), json!(PAGE_TARGETS));
    workload.insert(
        "page_interfaces_per_gateway".to_owned(),
        json!(PAGE_INTERFACES),
    );
    workload.insert(
        "observations_per_gateway".to_owned(),
        json!(TOTAL_OBS_PER_GW),
    );
    workload.insert(
        "observations_total".to_owned(),
        json!(TOTAL_OBS_PER_GW * gateways.len() as u64),
    );
    workload.insert("batches_per_gateway".to_owned(), json!(BATCHES_PER_GW));
    workload.insert(
        "batches_total".to_owned(),
        json!(BATCHES_PER_GW * gateways.len() as u64),
    );
    workload.insert(
        "attempts_per_observation".to_owned(),
        Value::Object(
            gateways
                .iter()
                .map(|g| (g.id.to_owned(), json!(g.attempts_per_obs)))
                .collect(),
        ),
    );
    workload.insert(
        "expected_24h_overview_attempts".to_owned(),
        Value::Object(
            gateways
                .iter()
                .map(|g| {
                    (
                        g.id.to_owned(),
                        json!(TOTAL_24H_TARGET_OBS * g.attempts_per_obs),
                    )
                })
                .collect(),
        ),
    );
    workload.insert(
        "expected_90d_series_attempts_sum".to_owned(),
        Value::Object(
            gateways
                .iter()
                .map(|g| {
                    (
                        g.id.to_owned(),
                        json!(TOTAL_90D_TARGET_OBS * g.attempts_per_obs),
                    )
                })
                .collect(),
        ),
    );
    report.insert("workload".to_owned(), Value::Object(workload));

    let dir: TempDir = tempfile::tempdir().map_err(|error| format!("create tempdir: {error}"))?;
    let path = dir.path().join("quality.sqlite3");
    let mut tracker = SizeTracker::new(&path);
    let mut store = QualityStore::open(&path).map_err(|error| format!("open store: {error}"))?;
    tracker.sample("after_open")?;

    let mut observations_total = 0_u64;
    let mut batches_total = 0_u64;
    for gateway in &gateways {
        let mut sequence = 0_u64;

        for hour in 0..24_u64 {
            let at = END - DAY + hour * HOUR;
            let observations = (0..PAGE_TARGETS)
                .map(|index| {
                    active_obs(
                        at,
                        format!("{}-target-{index:03}", gateway.id),
                        gateway.attempts_per_obs,
                    )
                })
                .collect();
            sequence += 1;
            ingest_batch(
                &mut store,
                &mut tracker,
                gateway,
                sequence,
                observations,
                &mut observations_total,
                &mut batches_total,
            )?;
        }

        for hour in 0..24_u64 {
            let at = END - DAY + hour * HOUR;
            let observations = (1..=PAGE_INTERFACES)
                .map(|index| {
                    interface_obs(
                        at,
                        gateway.ifindex_base + index as u32,
                        gateway.attempts_per_obs,
                    )
                })
                .collect();
            sequence += 1;
            ingest_batch(
                &mut store,
                &mut tracker,
                gateway,
                sequence,
                observations,
                &mut observations_total,
                &mut batches_total,
            )?;
        }

        let anchor_90d: Vec<QualityObservation> = (0..ANCHOR_90D_HOURS)
            .map(|hour| {
                active_obs(
                    BASE + hour * HOUR,
                    format!("{}-90d-anchor", gateway.id),
                    gateway.attempts_per_obs,
                )
            })
            .collect();
        for chunk in anchor_90d.chunks(72) {
            sequence += 1;
            ingest_batch(
                &mut store,
                &mut tracker,
                gateway,
                sequence,
                chunk.to_vec(),
                &mut observations_total,
                &mut batches_total,
            )?;
        }

        let anchor_24h: Vec<QualityObservation> = (0..ANCHOR_24H_POINTS)
            .map(|index| {
                active_obs(
                    END - DAY + index * 2 * MINUTE,
                    format!("{}-24h-anchor", gateway.id),
                    gateway.attempts_per_obs,
                )
            })
            .collect();
        for chunk in anchor_24h.chunks(120) {
            sequence += 1;
            ingest_batch(
                &mut store,
                &mut tracker,
                gateway,
                sequence,
                chunk.to_vec(),
                &mut observations_total,
                &mut batches_total,
            )?;
        }

        if sequence != BATCHES_PER_GW {
            return Err(format!(
                "gateway {} produced {sequence} batches, expected {BATCHES_PER_GW}",
                gateway.id
            ));
        }
    }

    let expected_observations = TOTAL_OBS_PER_GW * gateways.len() as u64;
    let expected_batches = BATCHES_PER_GW * gateways.len() as u64;
    if observations_total != expected_observations || batches_total != expected_batches {
        return Err(format!(
            "ingested {observations_total} observations in {batches_total} batches, expected {expected_observations} in {expected_batches}"
        ));
    }
    let after_ingest = tracker.sample("after_ingest")?;
    let conn = store.connection();
    let bucket_rows_total: i64 = conn
        .query_row("SELECT count(*) FROM quality_bucket", [], |row| row.get(0))
        .map_err(|error| format!("count buckets: {error}"))?;
    let mut bucket_rows_by_gateway = Map::new();
    for gateway in &gateways {
        let count: i64 = conn
            .query_row(
                "SELECT count(*) FROM quality_bucket WHERE gateway_id=?",
                [gateway.id],
                |row| row.get(0),
            )
            .map_err(|error| format!("count buckets for {}: {error}", gateway.id))?;
        bucket_rows_by_gateway.insert(gateway.id.to_owned(), json!(count));
    }
    let page_count: u64 = conn
        .query_row("PRAGMA page_count", [], |row| row.get(0))
        .map_err(|error| format!("read page_count: {error}"))?;
    let page_size: u64 = conn
        .query_row("PRAGMA page_size", [], |row| row.get(0))
        .map_err(|error| format!("read page_size: {error}"))?;
    let logical_bytes = page_count.saturating_mul(page_size);
    let physical_api_after_ingest = store
        .physical_bytes()
        .map_err(|error| format!("physical_bytes after ingest: {error}"))?;
    let control_write_available = store
        .control_write_available()
        .map_err(|error| format!("control_write_available after ingest: {error}"))?;
    if tracker.peak.total() > PHYSICAL_CAP {
        return Err(format!(
            "physical peak {} bytes exceeds {PHYSICAL_CAP} byte design cap",
            tracker.peak.total()
        ));
    }
    if physical_api_after_ingest > PHYSICAL_CAP {
        return Err(format!(
            "physical_bytes API {physical_api_after_ingest} exceeds {PHYSICAL_CAP}"
        ));
    }
    report.insert(
        "ingest".to_owned(),
        json!({
            "batches": batches_total,
            "observations": observations_total,
            "bucket_rows_total": bucket_rows_total,
            "bucket_rows_by_gateway": bucket_rows_by_gateway,
            "after_ingest_physical_bytes": after_ingest.to_json(),
            "peak_physical_bytes": tracker.peak_json(),
            "physical_bytes_api": physical_api_after_ingest,
            "logical_bytes": logical_bytes,
            "page_count": page_count,
            "page_size": page_size,
            "control_write_available": control_write_available,
            "physical_cap_bytes": PHYSICAL_CAP,
            "physical_cap_mib": 256,
        }),
    );

    let reader = store
        .reader()
        .map_err(|error| format!("open reader: {error}"))?
        .ok_or_else(|| "reader unavailable for file-backed store".to_owned())?;
    let isolation = check_isolation(&store, &reader, &gateways)?;
    report.insert("isolation".to_owned(), isolation);

    report.insert(
        "definitions".to_owned(),
        json!({
            "hot": "repeated queries on one warm read-only connection after ingest",
            "cold": "fresh read-only connection per sample after closing and reopening the store",
            "percentile_rule": "nearest-rank",
            "hot_samples": HOT_SAMPLES,
            "cold_samples": COLD_SAMPLES,
        }),
    );
    report.insert(
        "thresholds_ms".to_owned(),
        json!({
            "24h-overview": 300.0,
            "24h-series-720": 300.0,
            "90d-series-720": 500.0,
            "targets-page-100": 300.0,
            "interfaces-page-100": 300.0,
        }),
    );

    let hot_violations = measure_hot(&reader, &gateways, report)?;
    drop(reader);
    let after_hot = tracker.sample("after_hot")?;
    drop(store);

    let reopened = QualityStore::open(&path).map_err(|error| format!("reopen store: {error}"))?;
    let after_restart = tracker.sample("after_restart")?;
    let quick_check: String = reopened
        .connection()
        .query_row("PRAGMA quick_check", [], |row| row.get(0))
        .map_err(|error| format!("quick_check after restart: {error}"))?;
    if quick_check != "ok" {
        return Err(format!("quick_check after restart returned {quick_check}"));
    }
    let reopened_bucket_rows: i64 = reopened
        .connection()
        .query_row("SELECT count(*) FROM quality_bucket", [], |row| row.get(0))
        .map_err(|error| format!("count buckets after restart: {error}"))?;
    if reopened_bucket_rows != bucket_rows_total {
        return Err(format!(
            "bucket rows after restart {reopened_bucket_rows} != {bucket_rows_total}"
        ));
    }
    report.insert(
        "restart".to_owned(),
        json!({
            "quick_check": quick_check,
            "bucket_rows_before": bucket_rows_total,
            "bucket_rows_after": reopened_bucket_rows,
            "after_hot_physical_bytes": after_hot.to_json(),
            "after_restart_physical_bytes": after_restart.to_json(),
            "peak_physical_bytes": tracker.peak_json(),
            "post_restart_queries_complete_nonempty": false,
        }),
    );
    if let Some(ingest) = report.get_mut("ingest").and_then(Value::as_object_mut) {
        ingest.insert("peak_physical_bytes".to_owned(), tracker.peak_json());
    }

    let cold_violations = measure_cold(&reopened, &gateways, report)?;
    if let Some(restart) = report.get_mut("restart").and_then(Value::as_object_mut) {
        restart.insert(
            "post_restart_queries_complete_nonempty".to_owned(),
            json!(true),
        );
        restart.insert("peak_physical_bytes".to_owned(), tracker.peak_json());
    }
    if let Some(ingest) = report.get_mut("ingest").and_then(Value::as_object_mut) {
        ingest.insert("peak_physical_bytes".to_owned(), tracker.peak_json());
    }

    let mut violations = hot_violations;
    violations.extend(cold_violations);
    if !violations.is_empty() {
        return Err(format!(
            "latency p95 budget exceeded: {}",
            violations.join("; ")
        ));
    }
    Ok(())
}

fn report_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .join("target")
        .join("quality-load")
}

fn write_report(name: &str, report: &Map<String, Value>) -> Result<String, String> {
    let dir = report_dir();
    fs::create_dir_all(&dir).map_err(|error| format!("create report directory: {error}"))?;
    let path = dir.join(name);
    let mut text = serde_json::to_string_pretty(&Value::Object(report.clone()))
        .map_err(|error| format!("serialize report: {error}"))?;
    text.push('\n');
    fs::write(&path, text).map_err(|error| format!("write report: {error}"))?;
    Ok(format!("target/quality-load/{name}"))
}

#[test]
#[ignore = "ignored 90-day multi-gateway QualityStore load check; run with --ignored --nocapture"]
fn quality_store_multi_gateway_90d_load() {
    let mut report = Map::new();
    report.insert("schema_version".to_owned(), json!(1));
    report.insert("test".to_owned(), json!("quality_load_multi_gateway_90d"));
    report.insert(
        "environment".to_owned(),
        json!({
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "sqlite_version": rusqlite::version(),
            "profile": if cfg!(debug_assertions) { "debug" } else { "release" },
        }),
    );

    match run(&mut report) {
        Ok(()) => {
            report.insert("ok".to_owned(), json!(true));
            let rendered = serde_json::to_string_pretty(&Value::Object(report.clone()))
                .expect("serialize passing report");
            match write_report("latest.json", &report) {
                Ok(path) => println!("quality_load ok; report: {path}"),
                Err(error) => panic!("quality_load passed but report write failed: {error}"),
            }
            println!("{rendered}");
        }
        Err(error) => {
            report.insert("ok".to_owned(), json!(false));
            report.insert("error".to_owned(), json!(error));
            let rendered = serde_json::to_string_pretty(&Value::Object(report.clone()))
                .unwrap_or_else(|_| format!("{{\"error\": \"{error}\"}}"));
            match write_report("failure.json", &report) {
                Ok(path) => println!("quality_load failed; retained report: {path}"),
                Err(write_error) => {
                    eprintln!("quality_load failed; could not retain report: {write_error}");
                }
            }
            println!("{rendered}");
            panic!("quality_load failed: {error}");
        }
    }
}
