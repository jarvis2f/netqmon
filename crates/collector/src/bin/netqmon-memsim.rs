//! Virtual-time memory simulator for the local traffic storage engine.
//!
//! It drives `TrafficEngine` directly with a synthetic workload and an explicit
//! virtual clock. No HTTP listener, classifier, or real-time sleep is involved,
//! so one simulated day takes seconds instead of hours.
//!
//! Example:
//!   cargo run --release -p netqmon-collector --bin netqmon-memsim -- \
//!     --flows-per-minute 383 --days 7 --retention-days 7 --out /tmp/memsim.json

use std::fmt::Write as _;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::process::Command;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use netqmon_collector::memprobe::{
    CollectorCacheProbe, auth_header_for_token, hash_synthetic_token, verify_bearer_token,
};
use netqmon_protocol::v1::{
    DeviceObservation, Direction, DnsObservation, DnsRecordType, FlowDelta, FlowLifecycle,
    FlowScope, TelemetryBatch,
};
use netqmon_protocol::{decode_telemetry_batch, encode_telemetry_batch};
use netqmon_storage::engine::{TrafficEngine, TrafficRetention};
use netqmon_storage::query::{
    Dimension, QueryEngine, QueryLimits, QueryPlan, RollupProjection, TimeWindow,
};
use netqmon_storage::{FlowAttribution, PersistDisposition};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::time::Duration;

#[allow(unsafe_code)]
mod alloc_probe {
    use std::alloc::{GlobalAlloc, Layout};
    use std::backtrace::Backtrace;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Mutex, OnceLock};

    use mimalloc::MiMalloc;

    pub struct ProbeAllocator;

    static ENABLED: AtomicBool = AtomicBool::new(false);
    static INTERVAL: AtomicU64 = AtomicU64::new(0);
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    static NEXT_SAMPLE: AtomicU64 = AtomicU64::new(0);
    static IN_HOOK: AtomicBool = AtomicBool::new(false);
    static SITES: OnceLock<Mutex<HashMap<String, (u64, u64)>>> = OnceLock::new();

    pub fn start(sample_mb: u64) {
        if sample_mb == 0 {
            return;
        }
        let interval = sample_mb.saturating_mul(1024 * 1024).max(1024 * 1024);
        INTERVAL.store(interval, Ordering::Relaxed);
        NEXT_SAMPLE.store(interval, Ordering::Relaxed);
        COUNTER.store(0, Ordering::Relaxed);
        ENABLED.store(true, Ordering::Release);
    }

    fn maybe_sample(size: usize) {
        if !ENABLED.load(Ordering::Acquire) || IN_HOOK.load(Ordering::Acquire) {
            return;
        }
        let total = COUNTER
            .fetch_add(size as u64, Ordering::Relaxed)
            .saturating_add(size as u64);
        let next = NEXT_SAMPLE.load(Ordering::Relaxed);
        if total < next
            || NEXT_SAMPLE
                .compare_exchange(
                    next,
                    total.saturating_add(INTERVAL.load(Ordering::Relaxed)),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_err()
        {
            return;
        }
        if IN_HOOK.swap(true, Ordering::AcqRel) {
            return;
        }
        let text = Backtrace::force_capture().to_string();
        let sites = SITES.get_or_init(|| Mutex::new(HashMap::new()));
        if let Ok(mut guard) = sites.try_lock() {
            let entry = guard.entry(text).or_insert((0, 0));
            entry.0 = entry.0.saturating_add(1);
            entry.1 = entry.1.saturating_add(size as u64);
        }
        IN_HOOK.store(false, Ordering::Release);
    }

    pub fn report(limit: usize) -> Vec<serde_json::Value> {
        let Some(sites) = SITES.get() else {
            return Vec::new();
        };
        let Ok(guard) = sites.try_lock() else {
            return Vec::new();
        };
        let mut rows: Vec<(String, u64, u64)> = guard
            .iter()
            .map(|(text, (count, bytes))| (text.clone(), *count, *bytes))
            .collect();
        rows.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| right.2.cmp(&left.2)));
        rows.truncate(limit);
        rows.into_iter()
            .map(|(text, count, bytes)| {
                let short: Vec<&str> = text
                    .lines()
                    .filter(|line| {
                        !line.contains("alloc_probe")
                            && !line.contains("Backtrace")
                            && !line.contains("__rust_alloc")
                            && !line.contains("std::alloc")
                    })
                    .take(12)
                    .collect();
                serde_json::json!({
                    "count": count,
                    "sampled_bytes": bytes,
                    "backtrace": short.join("\n"),
                })
            })
            .collect()
    }

    #[allow(unsafe_code)]
    unsafe impl GlobalAlloc for ProbeAllocator {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let pointer = unsafe { MiMalloc.alloc(layout) };
            if !pointer.is_null() {
                maybe_sample(layout.size());
            }
            pointer
        }

        unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
            unsafe { MiMalloc.dealloc(pointer, layout) }
        }

        unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            let result = unsafe { MiMalloc.realloc(pointer, layout, new_size) };
            if !result.is_null() {
                maybe_sample(new_size);
            }
            result
        }

        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            let pointer = unsafe { MiMalloc.alloc_zeroed(layout) };
            if !pointer.is_null() {
                maybe_sample(layout.size());
            }
            pointer
        }
    }
}

#[global_allocator]
static GLOBAL: alloc_probe::ProbeAllocator = alloc_probe::ProbeAllocator;

const TICK_MS: u64 = 60_000;
const TICKS_PER_DAY: u64 = 24 * 60;
const DEFAULT_BASE_MS: u64 = 1_700_000_000_000;
const MAX_FLOWS_PER_BATCH: usize = 5_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QueryKind {
    All,
    Rollup,
    Flows,
    Applications,
}

impl QueryKind {
    fn parse(value: &str) -> Result<Self, String> {
        match value {
            "all" => Ok(Self::All),
            "rollup" => Ok(Self::Rollup),
            "flows" => Ok(Self::Flows),
            "applications" => Ok(Self::Applications),
            other => Err(format!(
                "unknown --query-kind {other:?}; expected all, rollup, flows, or applications"
            )),
        }
    }
}

#[allow(clippy::struct_excessive_bools)]
struct Config {
    dir: PathBuf,
    days: u64,
    flows_per_minute: u64,
    clients: u64,
    domains: u64,
    seed: u64,
    retention_days: u32,
    minute_days: u32,
    hour_days: u32,
    day_days: u32,
    policy_flow_ids: bool,
    compaction_every_ticks: u64,
    compaction_trigger_parts: usize,
    maintenance_every_ticks: u64,
    checkpoint_interval_ms: u64,
    policy_prune_interval_ms: u64,
    input_csv: Option<PathBuf>,
    flow_batch: usize,
    base_ms_explicit: bool,
    collector_caches: bool,
    protocol_roundtrip: bool,
    auth_roundtrip: bool,
    alloc_sample_mb: u64,
    query_kind: QueryKind,
    query_every_ticks: u64,
    query_window_hours: u64,
    base_ms: u64,
    log_every_hours: u64,
    idle_ticks: u64,
    phase_sampling: bool,
    keep_dir: bool,
    out: Option<PathBuf>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            dir: std::env::temp_dir().join(format!(
                "netqmon-memsim-{}",
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |duration| duration.as_nanos())
            )),
            days: 1,
            flows_per_minute: 383,
            clients: 75,
            domains: 5_000,
            seed: 1,
            retention_days: 7,
            minute_days: 1,
            hour_days: 7,
            day_days: 30,
            policy_flow_ids: true,
            compaction_every_ticks: 5,
            compaction_trigger_parts: 512,
            maintenance_every_ticks: 5,
            checkpoint_interval_ms: 3_600_000,
            policy_prune_interval_ms: 0,
            input_csv: None,
            flow_batch: 500,
            base_ms_explicit: false,
            collector_caches: true,
            protocol_roundtrip: true,
            auth_roundtrip: true,
            alloc_sample_mb: 0,
            query_kind: QueryKind::All,
            query_every_ticks: 0,
            query_window_hours: 24,
            base_ms: DEFAULT_BASE_MS,
            log_every_hours: 6,
            idle_ticks: 0,
            phase_sampling: cfg!(target_os = "linux"),
            keep_dir: false,
            out: None,
        }
    }
}

fn print_usage() {
    println!(
        "usage: netqmon-memsim [--dir PATH] [--days N] [--flows-per-minute N] [--clients N] \
         [--domains N] [--seed N] [--retention-days N] [--minute-days N] [--hour-days N] \
         [--day-days N] [--policy-flow-ids true|false] [--compaction-every-ticks N] \
         [--compaction-trigger-parts N] [--maintenance-every-ticks N] [--checkpoint-interval-ms MS] \
         [--policy-prune-interval-ms MS] [--query-every-ticks N] [--query-window-hours N] \
         [--query-kind all|rollup|flows|applications] [--collector-caches true|false] \
         [--protocol-roundtrip true|false] [--auth-roundtrip true|false] \
         [--base-ms UNIX_MS] [--log-every-hours N] [--idle-ticks N] \
         [--phase-sampling true|false] [--keep-dir] [--out FILE]"
    );
}

fn parse_u64(arguments: &mut impl Iterator<Item = String>, flag: &str) -> Result<u64, String> {
    let value = arguments
        .next()
        .ok_or_else(|| format!("{flag} requires a value"))?;
    value
        .parse::<u64>()
        .map_err(|_| format!("{flag} expects a non-negative integer, got {value:?}"))
}

fn parse_bool(arguments: &mut impl Iterator<Item = String>, flag: &str) -> Result<bool, String> {
    match arguments
        .next()
        .ok_or_else(|| format!("{flag} requires true or false"))?
        .as_str()
    {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        other => Err(format!("{flag} expects true or false, got {other:?}")),
    }
}

#[allow(clippy::too_many_lines)]
fn parse_config() -> Result<Config, String> {
    let mut config = Config::default();
    let mut arguments = std::env::args().skip(1).peekable();
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--dir" => {
                config.dir =
                    PathBuf::from(arguments.next().ok_or("--dir requires a path".to_owned())?);
            }
            "--days" => config.days = parse_u64(&mut arguments, "--days")?,
            "--flows-per-minute" => {
                config.flows_per_minute = parse_u64(&mut arguments, "--flows-per-minute")?;
            }
            "--clients" => config.clients = parse_u64(&mut arguments, "--clients")?.max(1),
            "--domains" => config.domains = parse_u64(&mut arguments, "--domains")?.max(1),
            "--seed" => config.seed = parse_u64(&mut arguments, "--seed")?,
            "--retention-days" => {
                config.retention_days =
                    u32::try_from(parse_u64(&mut arguments, "--retention-days")?)
                        .map_err(|_| "--retention-days is too large")?;
            }
            "--minute-days" => {
                config.minute_days = u32::try_from(parse_u64(&mut arguments, "--minute-days")?)
                    .map_err(|_| "--minute-days is too large")?;
            }
            "--hour-days" => {
                config.hour_days = u32::try_from(parse_u64(&mut arguments, "--hour-days")?)
                    .map_err(|_| "--hour-days is too large")?;
            }
            "--day-days" => {
                config.day_days = u32::try_from(parse_u64(&mut arguments, "--day-days")?)
                    .map_err(|_| "--day-days is too large")?;
            }
            "--policy-flow-ids" => {
                config.policy_flow_ids = parse_bool(&mut arguments, "--policy-flow-ids")?;
            }
            "--compaction-every-ticks" => {
                config.compaction_every_ticks =
                    parse_u64(&mut arguments, "--compaction-every-ticks")?.max(1);
            }
            "--compaction-trigger-parts" => {
                config.compaction_trigger_parts =
                    usize::try_from(parse_u64(&mut arguments, "--compaction-trigger-parts")?)
                        .map_err(|_| "--compaction-trigger-parts is too large")?;
            }
            "--maintenance-every-ticks" => {
                config.maintenance_every_ticks =
                    parse_u64(&mut arguments, "--maintenance-every-ticks")?.max(1);
            }
            "--checkpoint-interval-ms" => {
                config.checkpoint_interval_ms =
                    parse_u64(&mut arguments, "--checkpoint-interval-ms")?;
            }
            "--policy-prune-interval-ms" => {
                config.policy_prune_interval_ms =
                    parse_u64(&mut arguments, "--policy-prune-interval-ms")?;
            }
            "--input-csv" => {
                config.input_csv = Some(PathBuf::from(
                    arguments
                        .next()
                        .ok_or("--input-csv requires a path".to_owned())?,
                ));
            }
            "--flow-batch" => {
                config.flow_batch =
                    usize::try_from(parse_u64(&mut arguments, "--flow-batch")?.max(1))
                        .map_err(|_| "--flow-batch is too large")?;
            }
            "--query-every-ticks" => {
                config.query_every_ticks = parse_u64(&mut arguments, "--query-every-ticks")?;
            }
            "--query-window-hours" => {
                config.query_window_hours =
                    parse_u64(&mut arguments, "--query-window-hours")?.max(1);
            }
            "--query-kind" => {
                config.query_kind = QueryKind::parse(
                    &arguments
                        .next()
                        .ok_or("--query-kind requires a value".to_owned())?,
                )?;
            }
            "--collector-caches" => {
                config.collector_caches = parse_bool(&mut arguments, "--collector-caches")?;
            }
            "--protocol-roundtrip" => {
                config.protocol_roundtrip = parse_bool(&mut arguments, "--protocol-roundtrip")?;
            }
            "--auth-roundtrip" => {
                config.auth_roundtrip = parse_bool(&mut arguments, "--auth-roundtrip")?;
            }
            "--alloc-sample-mb" => {
                config.alloc_sample_mb = parse_u64(&mut arguments, "--alloc-sample-mb")?;
            }
            "--base-ms" => {
                config.base_ms = parse_u64(&mut arguments, "--base-ms")?;
                config.base_ms_explicit = true;
            }
            "--log-every-hours" => {
                config.log_every_hours = parse_u64(&mut arguments, "--log-every-hours")?.max(1);
            }
            "--idle-ticks" => config.idle_ticks = parse_u64(&mut arguments, "--idle-ticks")?,
            "--phase-sampling" => {
                config.phase_sampling = parse_bool(&mut arguments, "--phase-sampling")?;
            }
            "--keep-dir" => config.keep_dir = true,
            "--out" => {
                config.out = Some(PathBuf::from(
                    arguments.next().ok_or("--out requires a path".to_owned())?,
                ));
            }
            "--help" | "-h" => {
                print_usage();
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument {other:?}; use --help")),
        }
    }
    if config.days == 0 {
        return Err("--days must be positive".into());
    }
    if config.flows_per_minute == 0 && config.idle_ticks == 0 {
        return Err("--flows-per-minute must be positive".into());
    }
    if config.retention_days == 0 {
        return Err("--retention-days must be positive".into());
    }
    Ok(config)
}

#[cfg(target_os = "linux")]
fn read_kb_file(path: &str, prefix: &str) -> Option<u64> {
    let text = fs::read_to_string(path).ok()?;
    let line = text.lines().find(|line| line.starts_with(prefix))?;
    let value: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(value.saturating_mul(1024))
}

#[derive(Clone, Copy, Default)]
#[allow(clippy::struct_field_names)]
struct MemorySample {
    rss_bytes: Option<u64>,
    hwm_bytes: Option<u64>,
    pss_bytes: Option<u64>,
    anon_bytes: Option<u64>,
    file_bytes: Option<u64>,
}

fn sample_memory() -> MemorySample {
    #[cfg(target_os = "linux")]
    {
        let rss = read_kb_file("/proc/self/status", "VmRSS:");
        let hwm = read_kb_file("/proc/self/status", "VmHWM:");
        let rollup = fs::read_to_string("/proc/self/smaps_rollup").unwrap_or_default();
        let read = |prefix: &str| -> Option<u64> {
            let line = rollup.lines().find(|line| line.starts_with(prefix))?;
            line.split_whitespace()
                .nth(1)?
                .parse::<u64>()
                .ok()
                .map(|kb| kb.saturating_mul(1024))
        };
        MemorySample {
            rss_bytes: rss,
            hwm_bytes: hwm,
            pss_bytes: read("Pss:"),
            anon_bytes: read("Anonymous:"),
            file_bytes: read("Pss_File:"),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let pid = std::process::id().to_string();
        let output = Command::new("ps")
            .args(["-o", "rss=", "-p", &pid])
            .output()
            .ok();
        let rss = output
            .and_then(|output| String::from_utf8(output.stdout).ok())
            .and_then(|text| text.trim().parse::<u64>().ok())
            .map(|kb| kb.saturating_mul(1024));
        MemorySample {
            rss_bytes: rss,
            ..MemorySample::default()
        }
    }
}

fn rss_delta(before: MemorySample, after: MemorySample) -> Option<i64> {
    let before = i128::from(before.rss_bytes?);
    let after = i128::from(after.rss_bytes?);
    i64::try_from(after - before).ok()
}

fn splitmix64(mut value: u64) -> u64 {
    value = value.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = value;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn client_mac(client: u64) -> [u8; 6] {
    [
        0x02,
        0,
        0,
        0,
        u8::try_from((client / 250) & 0xff).unwrap_or(0),
        u8::try_from(client % 250 + 1).unwrap_or(0),
    ]
}

fn client_ip(client: u64) -> Vec<u8> {
    Ipv4Addr::new(
        10,
        u8::try_from((client / 62_500) & 0xff).unwrap_or(0),
        u8::try_from((client / 250) % 250).unwrap_or(0),
        u8::try_from(client % 250 + 1).unwrap_or(0),
    )
    .octets()
    .to_vec()
}

fn remote_ip(index: u64) -> Vec<u8> {
    Ipv4Addr::new(
        198,
        51,
        u8::try_from((index / 250) % 250).unwrap_or(0),
        u8::try_from(index % 250).unwrap_or(0),
    )
    .octets()
    .to_vec()
}

fn policy_flow_id(gateway_id: &str, boot_id: &str, flow: &FlowDelta) -> String {
    let mut hasher = Sha256::new();
    hasher.update(boot_id.as_bytes());
    hasher.update(gateway_id.as_bytes());
    let ip_version = u8::try_from(flow.ip_version).unwrap_or(0);
    let protocol = u8::try_from(flow.protocol).unwrap_or(0);
    hasher.update([ip_version, protocol]);
    hasher.update(&flow.client_ip);
    hasher.update(flow.client_port.to_be_bytes());
    hasher.update(&flow.remote_ip);
    hasher.update(flow.remote_port.to_be_bytes());
    hasher.update(flow.first_seen_unix_ms.to_be_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(32);
    for byte in &digest[..16] {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

struct ReplayRow {
    domain: Option<String>,
    device: String,
    ip_version: u8,
    protocol: u8,
    first_ms: u64,
    last_ms: u64,
    packets: u64,
    bytes: u64,
}

const REPLAY_HEADER: &str = "session_id,device,ip_version,protocol,shape,first_ms,last_ms,packets,bytes,late_evidence,duplicate_batch,out_of_order";

fn replay_csv_info(path: &std::path::Path) -> Result<(bool, u64), String> {
    let file = fs::File::open(path)
        .map_err(|error| format!("failed to open {}: {error}", path.display()))?;
    let mut lines = BufReader::new(file).lines();
    let header = lines
        .next()
        .transpose()
        .map_err(|error| format!("failed to read {}: {error}", path.display()))?
        .ok_or("CSV is empty")?;
    let has_domain = match header.strip_prefix(REPLAY_HEADER) {
        Some("") => false,
        Some(",domain") => true,
        _ => return Err("unexpected replay CSV header".into()),
    };
    let expected_fields = 12 + usize::from(has_domain);
    let mut max_last = 0u64;
    for (line_number, line) in lines.enumerate() {
        let line = line.map_err(|error| format!("failed to read {}: {error}", path.display()))?;
        if line.trim().is_empty() {
            continue;
        }
        let columns: Vec<&str> = line.split(',').collect();
        if columns.len() != expected_fields {
            return Err(format!(
                "replay CSV line {} has {} fields, expected {expected_fields}",
                line_number + 2,
                columns.len()
            ));
        }
        let last = columns[6]
            .parse::<u64>()
            .map_err(|_| format!("replay CSV line {} invalid last_ms", line_number + 2))?;
        max_last = max_last.max(last);
    }
    Ok((has_domain, max_last))
}

fn parse_replay_row(
    line: &str,
    has_domain: bool,
    line_number: usize,
) -> Result<Option<ReplayRow>, String> {
    if line.trim().is_empty() {
        return Ok(None);
    }
    let expected_fields = 12 + usize::from(has_domain);
    let columns: Vec<&str> = line.split(',').collect();
    if columns.len() != expected_fields {
        return Err(format!(
            "replay CSV line {line_number} has {} fields, expected {expected_fields}",
            columns.len()
        ));
    }
    let number = |index: usize| -> Result<u64, String> {
        columns[index]
            .parse::<u64>()
            .map_err(|_| format!("replay CSV line {line_number} invalid integer field {index}"))
    };
    let session = columns[0];
    if session.is_empty() {
        return Ok(None);
    }
    let ip_version = u8::try_from(number(2)?).map_err(|_| "invalid ip_version")?;
    let protocol = u8::try_from(number(3)?).map_err(|_| "invalid protocol")?;
    if !matches!(ip_version, 4 | 6) || !matches!(protocol, 6 | 17) {
        return Err(format!(
            "replay CSV line {line_number} unsupported ip/protocol"
        ));
    }
    let _ = session;
    Ok(Some(ReplayRow {
        domain: columns
            .get(12)
            .copied()
            .filter(|value| !value.is_empty())
            .map(ToOwned::to_owned),
        device: columns[1].to_owned(),
        ip_version,
        protocol,
        first_ms: number(5)?,
        last_ms: number(6)?,
        packets: number(7)?,
        bytes: number(8)?,
    }))
}

fn replay_ip(seq: u64, ip_version: u8) -> Vec<u8> {
    if ip_version == 6 {
        let value = 0x2001_0db8_0000_0000_0000_0000_0000_0000_u128 | u128::from(seq & 0xffff_ffff);
        Ipv6Addr::from(value).octets().to_vec()
    } else {
        Ipv4Addr::new(
            10,
            0,
            u8::try_from((seq / 250) % 250).unwrap_or(0),
            u8::try_from(seq % 250 + 1).unwrap_or(0),
        )
        .octets()
        .to_vec()
    }
}

fn replay_remote_ip(seq: u64, ip_version: u8) -> Vec<u8> {
    if ip_version == 6 {
        Ipv6Addr::new(0x2001, 0x0db8, 0xffff, 0, 0, 0, 0, 1)
            .octets()
            .to_vec()
    } else {
        Ipv4Addr::new(198, 51, 100, u8::try_from(seq % 250 + 1).unwrap_or(0))
            .octets()
            .to_vec()
    }
}

fn replay_batch(
    config: &Config,
    gateway_id: &str,
    boot_id: &str,
    sequence: u64,
    now_ms: u64,
    flow_offset: usize,
    rows: &[ReplayRow],
) -> (TelemetryBatch, Vec<FlowAttribution>) {
    let mut flows = Vec::with_capacity(rows.len());
    let mut attributions = Vec::with_capacity(rows.len());
    let mut device_observations = Vec::with_capacity(rows.len());
    let mut dns_observations = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        let flow_number = (flow_offset + index) as u64 + 1;
        let client_ip = replay_ip(flow_number, row.ip_version);
        let remote_ip = replay_remote_ip(flow_number, row.ip_version);
        let mac_byte = u8::try_from(flow_number % 254 + 1).unwrap_or(0);
        let mac = [2, 0, 0, 0, 0, mac_byte];
        let client_port = 40_000 + u32::try_from(flow_number % 20_000).unwrap_or(0);
        let mut flow = FlowDelta {
            ip_version: u32::from(row.ip_version),
            protocol: u32::from(row.protocol),
            client_ip: client_ip.clone(),
            client_port,
            remote_ip,
            remote_port: 443,
            direction: Direction::Upload as i32,
            upload_bytes: row.bytes,
            download_bytes: 0,
            packets: row.packets,
            first_seen_unix_ms: row.first_ms,
            last_seen_unix_ms: row.last_ms,
            tcp_flags: 0,
            lifecycle: FlowLifecycle::Ended as i32,
            client_mac: Vec::new(),
            protocol_hint: String::new(),
            scope: FlowScope::Internet as i32,
            path_type: 0,
            nat: 0,
            source_segment: String::new(),
            destination_segment: String::new(),
            policy_flow_id: String::new(),
        };
        if config.policy_flow_ids {
            flow.policy_flow_id = policy_flow_id(gateway_id, boot_id, &flow);
        }
        let domain = row
            .domain
            .clone()
            .unwrap_or_else(|| format!("d{:05}.example.com", flow_number % 5_000));
        if row.domain.is_some() {
            dns_observations.push(DnsObservation {
                client_ip: flow.client_ip.clone(),
                domain: domain.clone(),
                answer_ip: flow.remote_ip.clone(),
                record_type: if row.ip_version == 6 {
                    DnsRecordType::Aaaa as i32
                } else {
                    DnsRecordType::A as i32
                },
                ttl_seconds: 300,
                observed_at_unix_ms: row.first_ms,
            });
        }
        let app_index = 1 + flow_number % 200;
        let app = format!("app-{app_index:03}");
        let attribution = FlowAttribution {
            domain: Some(domain.clone()),
            organization_id: format!("org-{}", 1 + flow_number % 100),
            application_id: app.clone(),
            category_id: format!("category-{}", 1 + flow_number % 20),
            traffic_role: "primary".to_owned(),
            protocol_id: if row.protocol == 17 { "quic" } else { "tls" }.to_owned(),
            organization_confidence: 0.9,
            application_confidence: 0.92,
            protocol_confidence: 0.95,
            confidence: 0.92,
            reason: "replay attribution".to_owned(),
            evidence_json: format!("[{{\"type\":\"domain_application\",\"value\":\"{domain}\"}}]"),
        };
        flows.push(flow);
        attributions.push(attribution);
        device_observations.push(DeviceObservation {
            mac: mac.to_vec(),
            ip: client_ip,
            hostname: row.device.clone(),
            last_seen_unix_ms: row.last_ms,
            dhcp: None,
        });
    }
    (
        TelemetryBatch {
            gateway_id: gateway_id.to_owned(),
            boot_id: boot_id.to_owned(),
            sequence,
            sent_at: now_ms,
            agent_version: "memsim".to_owned(),
            protocol_version: 1,
            flows,
            device_observations,
            dns_observations,
            ..TelemetryBatch::default()
        },
        attributions,
    )
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn build_batch(
    config: &Config,
    gateway_id: &str,
    boot_id: &str,
    sequence: u64,
    tick: u64,
    tick_start_ms: u64,
    now_ms: u64,
) -> (TelemetryBatch, Vec<FlowAttribution>) {
    let count = config.flows_per_minute;
    let mut flows = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
    let mut attributions = Vec::with_capacity(flows.capacity());
    let mut dns_observations = Vec::with_capacity(flows.capacity());
    let base_index = tick.saturating_mul(count);
    for offset in 0..count {
        let flow_index = base_index.saturating_add(offset);
        let random = splitmix64(flow_index ^ config.seed.wrapping_mul(0x9E37_79B9));
        let client = (flow_index + config.seed) % config.clients;
        let mac = client_mac(client);
        let client_ip = client_ip(client);
        let remote_ip = remote_ip(flow_index);
        let protocol = if random % 5 == 0 { 17 } else { 6 };
        let remote_port = match random % 4 {
            0 => 443,
            1 => 80,
            2 => 8080,
            _ => 53,
        };
        let first_ms = tick_start_ms + (random % 58_000);
        let duration_ms = 1 + (splitmix64(random.wrapping_add(1)) % 59_000);
        let last_ms = (first_ms + duration_ms).min(now_ms.saturating_sub(1));
        let upload_bytes = 64 + (random % 4_096);
        let download_bytes = 128 + ((random >> 16) % 65_536);
        let packets = 2 + (random % 128);
        let mut flow = FlowDelta {
            ip_version: if client_ip.len() == 16 { 6 } else { 4 },
            protocol,
            client_ip: client_ip.clone(),
            client_port: 40_000 + ((flow_index % 20_000) as u32),
            remote_ip: remote_ip.clone(),
            remote_port,
            direction: Direction::Upload as i32,
            upload_bytes,
            download_bytes,
            packets,
            first_seen_unix_ms: first_ms,
            last_seen_unix_ms: last_ms,
            tcp_flags: 0x18,
            lifecycle: FlowLifecycle::Ended as i32,
            client_mac: mac.to_vec(),
            protocol_hint: String::new(),
            scope: FlowScope::Internet as i32,
            path_type: 0,
            nat: 0,
            source_segment: String::new(),
            destination_segment: String::new(),
            policy_flow_id: String::new(),
        };
        if config.policy_flow_ids {
            flow.policy_flow_id = policy_flow_id(gateway_id, boot_id, &flow);
        }
        let domain_index = (random >> 8) % config.domains;
        let domain = format!("d{domain_index:05}.example.com");
        let app_id = 1 + ((random >> 24) % 200);
        let app = format!("app-{app_id:03}");
        let category = format!("category-{}", 1 + ((random >> 32) % 20));
        let organization = format!("org-{}", 1 + ((random >> 40) % 100));
        let protocol_id = if protocol == 17 { "quic" } else { "tls" };
        let attribution = FlowAttribution {
            domain: Some(domain.clone()),
            organization_id: organization,
            application_id: app.clone(),
            category_id: category,
            traffic_role: "primary".to_owned(),
            protocol_id: protocol_id.to_owned(),
            organization_confidence: 0.9,
            application_confidence: 0.92,
            protocol_confidence: 0.95,
            confidence: 0.92,
            reason: "domain suffix + ndpi signature".to_owned(),
            evidence_json: format!(
                "[{{\"type\":\"domain_application\",\"value\":\"{domain}\"}},{{\"type\":\"ndpi_application\",\"value\":\"{app}\"}}]"
            ),
        };
        dns_observations.push(DnsObservation {
            client_ip: client_ip.clone(),
            domain: domain.clone(),
            answer_ip: flow.remote_ip.clone(),
            record_type: if flow.ip_version == 6 {
                DnsRecordType::Aaaa as i32
            } else {
                DnsRecordType::A as i32
            },
            ttl_seconds: 300,
            observed_at_unix_ms: first_ms,
        });
        flows.push(flow);
        attributions.push(attribution);
    }
    let _ = tick;
    let device_observations = if tick % 60 == 1 {
        (0..config.clients)
            .map(|client| DeviceObservation {
                mac: client_mac(client).to_vec(),
                ip: client_ip(client),
                hostname: format!("client-{client:04}"),
                last_seen_unix_ms: now_ms.saturating_sub(1_000),
                dhcp: None,
            })
            .collect()
    } else {
        Vec::new()
    };
    (
        TelemetryBatch {
            gateway_id: gateway_id.to_owned(),
            boot_id: boot_id.to_owned(),
            sequence,
            sent_at: now_ms,
            agent_version: "memsim".to_owned(),
            protocol_version: 1,
            flows,
            device_observations,
            dns_observations,
            ..TelemetryBatch::default()
        },
        attributions,
    )
}

fn virtual_instant(base_instant: Instant, base_ms: u64, now_ms: u64) -> Instant {
    base_instant + Duration::from_millis(now_ms.saturating_sub(base_ms))
}

struct ProtocolProbe {
    expected_token_hash: [u8; 32],
    auth_headers: axum::http::HeaderMap,
    auth_checks: u64,
    auth_errors: u64,
    roundtrips: u64,
    roundtrip_errors: u64,
}

impl ProtocolProbe {
    fn new() -> Self {
        let token = "memsim-agent-token";
        Self {
            expected_token_hash: hash_synthetic_token(token),
            auth_headers: auth_header_for_token(token),
            auth_checks: 0,
            auth_errors: 0,
            roundtrips: 0,
            roundtrip_errors: 0,
        }
    }

    fn process(
        &mut self,
        batch: TelemetryBatch,
        auth: bool,
        roundtrip: bool,
    ) -> Result<TelemetryBatch, String> {
        if auth {
            self.auth_checks += 1;
            if !verify_bearer_token(&self.auth_headers, &self.expected_token_hash) {
                self.auth_errors += 1;
            }
        }
        if !roundtrip {
            return Ok(batch);
        }
        self.roundtrips += 1;
        let encoded = encode_telemetry_batch(&batch, 1024)
            .map_err(|error| format!("encode_telemetry_batch failed: {error}"))?;
        match decode_telemetry_batch(&encoded.body, encoded.encoding) {
            Ok(decoded) => Ok(decoded),
            Err(error) => {
                self.roundtrip_errors += 1;
                Err(format!("decode_telemetry_batch failed: {error}"))
            }
        }
    }
}

fn engine_snapshot(engine: &TrafficEngine, cache_probe: &CollectorCacheProbe) -> Value {
    let (dictionary_entries, dictionary_bytes, policy_flows, tombstones) =
        engine.memory_composition().0;
    let (cache_entries, cache_bytes) = engine.memory_composition().1;
    let dictionary_estimated_bytes = engine.dictionary_estimated_bytes();
    let memory_stats = engine.memory_stats().unwrap_or_default();
    let (
        insight_rows,
        insight_bytes,
        hot_session_bytes,
        hot_contribution_bytes,
        cold_session_rows,
        session_parts,
        contrib_parts,
        traffic_parts,
    ) = memory_stats;
    let (sessions, evidence_bytes, attribution_bytes, contribution_buckets) =
        engine.session_memory_stats().unwrap_or((0, 0, 0, 0));
    let (fact_count, dirty_buckets, dirty_from, dirty_to) = engine.aggregate_composition();
    let disk = engine
        .disk_usage()
        .unwrap_or(netqmon_storage::engine::TrafficDiskUsage {
            traffic_archive_bytes: 0,
            session_archive_bytes: 0,
            contrib_archive_bytes: 0,
            journal_bytes: 0,
        });
    let breakdown = match engine.memory_breakdown() {
        Ok(value) => serde_json::to_value(value).unwrap_or(Value::Null),
        Err(_) => Value::Null,
    };
    let collector_caches = cache_probe.snapshot();
    let known_logical_bytes = dictionary_estimated_bytes
        .saturating_add(insight_bytes as u64)
        .saturating_add(hot_session_bytes)
        .saturating_add(hot_contribution_bytes)
        .saturating_add(cache_bytes)
        .saturating_add(collector_caches.total_estimated_bytes);
    json!({
        "dictionary_entries": dictionary_entries,
        "dictionary_bytes_raw": dictionary_bytes,
        "dictionary_estimated_bytes": dictionary_estimated_bytes,
        "policy_flows": policy_flows,
        "tombstones": tombstones,
        "cold_app_cache_entries": cache_entries,
        "cold_app_cache_bytes": cache_bytes,
        "insight_rows": insight_rows,
        "insight_bytes": insight_bytes,
        "hot_session_bytes": hot_session_bytes,
        "hot_contribution_bytes": hot_contribution_bytes,
        "cold_session_rows": cold_session_rows,
        "session_parts": session_parts,
        "contrib_parts": contrib_parts,
        "traffic_parts": traffic_parts,
        "hot_sessions": sessions,
        "hot_evidence_bytes": evidence_bytes,
        "hot_attribution_bytes": attribution_bytes,
        "hot_contribution_buckets": contribution_buckets,
        "aggregate_fact_count": fact_count,
        "dirty_buckets": dirty_buckets,
        "dirty_from": dirty_from,
        "dirty_to": dirty_to,
        "disk": {
            "traffic_archive_bytes": disk.traffic_archive_bytes,
            "session_archive_bytes": disk.session_archive_bytes,
            "contrib_archive_bytes": disk.contrib_archive_bytes,
            "journal_bytes": disk.journal_bytes,
            "parquet_bytes": disk.parquet_bytes(),
            "total_bytes": disk.total_bytes(),
        },
        "known_logical_bytes_estimate": known_logical_bytes,
        "memory_breakdown": breakdown,
        "collector_caches": collector_caches,
    })
}

fn memory_json(sample: MemorySample) -> Value {
    json!({
        "rss_bytes": sample.rss_bytes,
        "hwm_bytes": sample.hwm_bytes,
        "pss_bytes": sample.pss_bytes,
        "anon_bytes": sample.anon_bytes,
        "file_bytes": sample.file_bytes,
    })
}

fn compact(engine: &mut TrafficEngine) -> Result<(), String> {
    engine
        .compact_archive()
        .map(|_| ())
        .map_err(|error| format!("compact_archive failed: {error}"))?;
    engine
        .compact_contrib()
        .map(|_| ())
        .map_err(|error| format!("compact_contrib failed: {error}"))?;
    engine
        .compact_sessions()
        .map(|_| ())
        .map_err(|error| format!("compact_sessions failed: {error}"))?;
    Ok(())
}

const OWNERSHIP_MARKER: &str = ".netqmon-memsim-owned";

#[allow(clippy::too_many_lines)]
fn run(config: &Config) -> Result<Value, String> {
    if config.dir.exists() {
        if !config.dir.is_dir() {
            return Err(format!(
                "simulation path exists and is not a directory: {}",
                config.dir.display()
            ));
        }
        let mut entries = fs::read_dir(&config.dir)
            .map_err(|error| format!("failed to inspect {}: {error}", config.dir.display()))?;
        let non_empty = entries.next().is_some();
        let owned = config.dir.join(OWNERSHIP_MARKER).is_file();
        if config.keep_dir {
            if non_empty {
                return Err(format!(
                    "simulation directory already exists: {}; choose a fresh --dir when using --keep-dir",
                    config.dir.display()
                ));
            }
        } else if non_empty {
            if !owned {
                return Err(format!(
                    "refusing to remove non-empty directory {}: it was not created by netqmon-memsim",
                    config.dir.display()
                ));
            }
            fs::remove_dir_all(&config.dir)
                .map_err(|error| format!("failed to clear {}: {error}", config.dir.display()))?;
        }
    }
    fs::create_dir_all(&config.dir)
        .map_err(|error| format!("failed to create {}: {error}", config.dir.display()))?;
    fs::write(
        config.dir.join(OWNERSHIP_MARKER),
        "created by netqmon-memsim; safe to remove automatically\n",
    )
    .map_err(|error| format!("failed to write ownership marker: {error}"))?;
    let started = Instant::now();
    alloc_probe::start(config.alloc_sample_mb);
    let start_memory = sample_memory();
    let mut engine = TrafficEngine::open(&config.dir)
        .map_err(|error| format!("failed to open traffic engine: {error}"))?;
    engine.set_projection_checkpoint_interval_ms(config.checkpoint_interval_ms);
    engine.set_policy_flow_prune_interval_ms(config.policy_prune_interval_ms);
    let gateway_id = "memsim-gateway";
    let boot_id = format!("memsim-boot-{}", config.seed);
    let policy = TrafficRetention {
        minute_days: config.minute_days,
        hour_days: config.hour_days,
        day_days: config.day_days,
    };
    let mut sequence = 0u64;
    let query_engine = QueryEngine::new(QueryLimits::from_env())
        .map_err(|error| format!("failed to create query engine: {error}"))?;
    let total_ticks = config.days * TICKS_PER_DAY;
    let mut day_reports = Vec::new();
    let mut phase_totals = PhaseDeltas::default();
    let mut sample_before_tick = start_memory;
    let mut sample_for_day = start_memory;
    let mut hour_count = 0u64;
    let mut hour_timing = PhaseTiming::default();
    let mut query_count = 0u64;
    let mut query_errors = 0u64;
    let mut last_query_error: Option<String> = None;
    let mut cache_probe = CollectorCacheProbe::new();
    let mut protocol_probe = ProtocolProbe::new();
    let instant_base = Instant::now();
    let mut replay_rows = 0u64;
    let mut replay_phase = Value::Null;
    let mut synthetic = true;
    let mut base_ms = config.base_ms;
    if let Some(path) = &config.input_csv {
        synthetic = false;
        let (has_domain, max_last) = replay_csv_info(path)?;
        base_ms = if config.base_ms_explicit {
            config.base_ms.max(max_last.saturating_add(1))
        } else {
            max_last.saturating_add(60_000)
        };
        let replay_started = Instant::now();
        let before_replay = sample_memory();
        let file = fs::File::open(path)
            .map_err(|error| format!("failed to open {}: {error}", path.display()))?;
        let mut reader = BufReader::new(file).lines();
        let _header = reader.next();
        let mut batch_rows: Vec<ReplayRow> = Vec::with_capacity(config.flow_batch);
        let mut flow_offset = 0usize;
        let mut line_number = 1usize;
        for line in reader {
            line_number += 1;
            let line =
                line.map_err(|error| format!("failed to read {}: {error}", path.display()))?;
            let Some(row) = parse_replay_row(&line, has_domain, line_number)? else {
                continue;
            };
            batch_rows.push(row);
            if batch_rows.len() >= config.flow_batch {
                let (batch, attributions) = replay_batch(
                    config,
                    gateway_id,
                    &boot_id,
                    sequence + 1,
                    base_ms,
                    flow_offset,
                    &batch_rows,
                );
                let batch = protocol_probe.process(
                    batch,
                    config.auth_roundtrip,
                    config.protocol_roundtrip,
                )?;
                if config.collector_caches {
                    cache_probe
                        .observe_batch(&batch, virtual_instant(instant_base, base_ms, base_ms))?;
                }
                sequence += 1;
                let count = batch_rows.len();
                let disposition = engine
                    .append_agent_batch(&batch, &attributions, base_ms)
                    .map_err(|error| {
                        format!("replay batch failed at row {replay_rows}: {error}")
                    })?;
                if disposition != PersistDisposition::Accepted {
                    return Err(format!(
                        "unexpected replay disposition at row {replay_rows}: {disposition:?}"
                    ));
                }
                flow_offset += count;
                replay_rows += count as u64;
                batch_rows.clear();
            }
        }
        if !batch_rows.is_empty() {
            let (batch, attributions) = replay_batch(
                config,
                gateway_id,
                &boot_id,
                sequence + 1,
                base_ms,
                flow_offset,
                &batch_rows,
            );
            let batch =
                protocol_probe.process(batch, config.auth_roundtrip, config.protocol_roundtrip)?;
            if config.collector_caches {
                cache_probe
                    .observe_batch(&batch, virtual_instant(instant_base, base_ms, base_ms))?;
            }
            sequence += 1;
            let count = batch_rows.len();
            let disposition = engine
                .append_agent_batch(&batch, &attributions, base_ms)
                .map_err(|error| format!("replay batch failed at row {replay_rows}: {error}"))?;
            if disposition != PersistDisposition::Accepted {
                return Err(format!(
                    "unexpected replay disposition at row {replay_rows}: {disposition:?}"
                ));
            }
            replay_rows += count as u64;
        }
        drop(batch_rows);
        let after_replay = sample_memory();
        replay_phase = json!({
            "rows": replay_rows,
            "batches": sequence,
            "replay_now_ms": base_ms,
            "elapsed_ms": replay_started.elapsed().as_millis(),
            "rss_delta_bytes": rss_delta(before_replay, after_replay),
            "memory": memory_json(after_replay),
        });
    }

    for tick in 1..=total_ticks {
        let tick_start_ms = base_ms + (tick - 1) * TICK_MS;
        let now_ms = base_ms + tick * TICK_MS;
        let mut phase = PhaseDeltas::default();
        let tick_started = Instant::now();
        let before_ingest = if config.phase_sampling {
            sample_memory()
        } else {
            sample_before_tick
        };
        if synthetic {
            let (batch, attributions) = build_batch(
                config,
                gateway_id,
                &boot_id,
                sequence + 1,
                tick,
                tick_start_ms,
                now_ms,
            );
            // Split oversized synthetic minutes so the batch stays within the protocol limit.
            let mut batch_start = 0usize;
            while batch_start < batch.flows.len() {
                let end = (batch_start + MAX_FLOWS_PER_BATCH).min(batch.flows.len());
                let mut chunk = batch.clone();
                chunk.flows = batch.flows[batch_start..end].to_vec();
                chunk.dns_observations = if batch_start == 0 {
                    batch.dns_observations.clone()
                } else {
                    Vec::new()
                };
                chunk.device_observations = if batch_start == 0 {
                    batch.device_observations.clone()
                } else {
                    Vec::new()
                };
                chunk.sequence = sequence + 1;
                let chunk = protocol_probe.process(
                    chunk,
                    config.auth_roundtrip,
                    config.protocol_roundtrip,
                )?;
                if config.collector_caches {
                    cache_probe
                        .observe_batch(&chunk, virtual_instant(instant_base, base_ms, now_ms))?;
                }
                sequence += 1;
                let disposition = engine
                    .append_agent_batch(&chunk, &attributions[batch_start..end], now_ms)
                    .map_err(|error| format!("append batch failed at tick {tick}: {error}"))?;
                if disposition != PersistDisposition::Accepted {
                    return Err(format!(
                        "unexpected disposition at tick {tick}: {disposition:?}"
                    ));
                }
                batch_start = end;
            }
        }
        let ingest_elapsed = tick_started.elapsed();
        let after_ingest = if config.phase_sampling {
            sample_memory()
        } else {
            sample_before_tick
        };
        phase.ingest = rss_delta(before_ingest, after_ingest).unwrap_or(0);
        let maintenance_started = Instant::now();
        if tick % config.maintenance_every_ticks == 0 {
            let deferred = engine
                .maintain_retention_with_deferred_reclaim(now_ms, policy, config.retention_days)
                .map_err(|error| format!("maintenance failed at tick {tick}: {error}"))?;
            if let Some(reclaim) = deferred {
                reclaim
                    .run()
                    .map_err(|error| format!("reclaim failed at tick {tick}: {error}"))?;
            }
        }
        if config.collector_caches {
            cache_probe.expire(now_ms, virtual_instant(instant_base, base_ms, now_ms));
        }
        let maintenance_elapsed = maintenance_started.elapsed();
        let after_maintenance = if config.phase_sampling {
            sample_memory()
        } else {
            sample_before_tick
        };
        phase.maintenance = rss_delta(after_ingest, after_maintenance).unwrap_or(0);
        let compaction_started = Instant::now();
        let compaction_triggered = config.compaction_trigger_parts > 0
            && engine
                .compaction_recommended_with_limit(config.compaction_trigger_parts)
                .map_err(|error| {
                    format!("compaction recommendation failed at tick {tick}: {error}")
                })?;
        if tick % config.compaction_every_ticks == 0 || compaction_triggered {
            compact(&mut engine)?;
            let after_compact = if config.phase_sampling {
                sample_memory()
            } else {
                sample_before_tick
            };
            phase.compaction = rss_delta(after_maintenance, after_compact).unwrap_or(0);
            sample_before_tick = after_compact;
        } else {
            sample_before_tick = after_maintenance;
        }
        let compaction_elapsed = compaction_started.elapsed();
        let query_before = if config.phase_sampling {
            sample_memory()
        } else {
            sample_before_tick
        };
        if config.query_every_ticks > 0 && tick % config.query_every_ticks == 0 {
            let query_started = Instant::now();
            let window_ms = config.query_window_hours.saturating_mul(3_600_000);
            let from_ms = i64::try_from(now_ms.saturating_sub(window_ms)).unwrap_or(0);
            let to_ms = i64::try_from(now_ms).unwrap_or(i64::MAX);
            let kind = match config.query_kind {
                QueryKind::Rollup => 0,
                QueryKind::Flows => 2,
                QueryKind::Applications => 3,
                QueryKind::All => query_count % 5,
            };
            let outcome: Result<(), String> = match kind {
                0 | 1 => {
                    let dimension = if kind == 0 {
                        Dimension::Total
                    } else {
                        Dimension::ApplicationProtocol
                    };
                    query_engine
                        .execute_rollup(
                            &engine,
                            QueryPlan {
                                window: TimeWindow { from_ms, to_ms },
                                tier: None,
                                dimension,
                                limit: 10_000,
                                offset: 0,
                            },
                            RollupProjection::default(),
                        )
                        .map(|_| ())
                        .map_err(|error| error.to_string())
                }
                2 => {
                    let budget = query_engine.session_scan_budget();
                    engine
                        .session_page(&budget, None, None, true, 20)
                        .map(|_| ())
                        .map_err(|error| error.to_string())
                }
                3 => engine
                    .application_organizations()
                    .and_then(|_| engine.application_client_counts(None))
                    .map(|_| ())
                    .map_err(|error| error.to_string()),
                _ => engine
                    .insight_window(from_ms, to_ms)
                    .map(|_| ())
                    .map_err(|error| error.to_string()),
            };
            if let Err(error) = outcome {
                query_errors += 1;
                last_query_error = Some(error);
            }
            query_count += 1;
            hour_timing.query_ms += query_started.elapsed().as_millis();
        }
        let query_after = if config.phase_sampling {
            sample_memory()
        } else {
            sample_before_tick
        };
        phase.query = rss_delta(query_before, query_after).unwrap_or(0);
        sample_before_tick = query_after;
        hour_timing.add(ingest_elapsed, maintenance_elapsed, compaction_elapsed);
        phase_totals.add(&phase);

        hour_count += 1;
        let hours_since_log = hour_count % (config.log_every_hours * 60);
        if hours_since_log == 0 || tick % 60 == 0 {
            let sample = sample_memory();
            let day_progress = tick % TICKS_PER_DAY == 0;
            if hours_since_log == 0 || day_progress {
                let engine_info = engine_snapshot(&engine, &cache_probe);
                println!(
                    "day={} hour={} rss={} dict_est={} cold_rows={} insight={} hot={} ingest_ms={} maint_ms={} compact_ms={} query_ms={}",
                    (tick - 1) / TICKS_PER_DAY + 1,
                    (tick - 1) % TICKS_PER_DAY / 60 + 1,
                    sample.rss_bytes.unwrap_or(0),
                    engine_info["dictionary_estimated_bytes"],
                    engine_info["cold_session_rows"],
                    engine_info["insight_bytes"],
                    engine_info["hot_session_bytes"],
                    hour_timing.ingest_ms,
                    hour_timing.maintenance_ms,
                    hour_timing.compaction_ms,
                    hour_timing.query_ms,
                );
            }
            if tick % 60 == 0 {
                hour_timing = PhaseTiming::default();
            }
        }

        if tick % TICKS_PER_DAY == 0 {
            let day = tick / TICKS_PER_DAY;
            let day_end_memory = sample_memory();
            let logical = engine_snapshot(&engine, &cache_probe);
            let rss = day_end_memory.rss_bytes.unwrap_or(0);
            let known = logical["known_logical_bytes_estimate"]
                .as_u64()
                .unwrap_or(0);
            day_reports.push(json!({
                "day": day,
                "virtual_time_ms": now_ms,
                "elapsed_sec": started.elapsed().as_secs_f64(),
                "memory": memory_json(day_end_memory),
                "day_rss_delta_bytes": rss_delta(sample_for_day, day_end_memory),
                "unaccounted_rss_bytes": rss.saturating_sub(known),
                "phase_deltas_bytes": {
                    "ingest": phase.ingest,
                    "maintenance": phase.maintenance,
                    "compaction": phase.compaction,
                    "query": phase.query,
                },
                "engine": logical,
            }));
            sample_for_day = day_end_memory;
        }
    }

    // Optional idle maintenance ticks to expose leaks or allocator retention
    // without any new logical data.
    let mut idle_reports = Vec::new();
    if config.idle_ticks > 0 {
        let base = base_ms + total_ticks * TICK_MS;
        for idle in 1..=config.idle_ticks {
            let now_ms = base + idle * TICK_MS;
            let before = sample_memory();
            let deferred = engine
                .maintain_retention_with_deferred_reclaim(now_ms, policy, config.retention_days)
                .map_err(|error| format!("idle maintenance failed: {error}"))?;
            if let Some(reclaim) = deferred {
                reclaim
                    .run()
                    .map_err(|error| format!("idle reclaim failed: {error}"))?;
            }
            if idle % config.compaction_every_ticks == 0 {
                compact(&mut engine)?;
            }
            let after = sample_memory();
            idle_reports.push(json!({
                "tick": idle,
                "virtual_time_ms": now_ms,
                "memory": memory_json(after),
                "delta_bytes": rss_delta(before, after),
            }));
        }
    }

    let end_memory = sample_memory();
    let final_logical = engine_snapshot(&engine, &cache_probe);
    let rss = end_memory.rss_bytes.unwrap_or(0);
    let known = final_logical["known_logical_bytes_estimate"]
        .as_u64()
        .unwrap_or(0);
    let result = json!({
        "schema_version": 1,
        "config": {
            "dir": config.dir.display().to_string(),
            "days": config.days,
            "flows_per_minute": config.flows_per_minute,
            "clients": config.clients,
            "domains": config.domains,
            "seed": config.seed,
            "retention": {
                "flow_sessions_days": config.retention_days,
                "minute_days": config.minute_days,
                "hour_days": config.hour_days,
                "day_days": config.day_days,
            },
            "policy_flow_ids": config.policy_flow_ids,
            "input_csv": config.input_csv.as_ref().map(|path| path.display().to_string()),
            "flow_batch": config.flow_batch,
            "replay_rows": replay_rows,
            "compaction_every_ticks": config.compaction_every_ticks,
            "compaction_trigger_parts": config.compaction_trigger_parts,
            "maintenance_every_ticks": config.maintenance_every_ticks,
            "checkpoint_interval_ms": config.checkpoint_interval_ms,
            "policy_prune_interval_ms": config.policy_prune_interval_ms,
            "collector_caches": config.collector_caches,
            "protocol_roundtrip": config.protocol_roundtrip,
            "auth_roundtrip": config.auth_roundtrip,
            "auth_checks": protocol_probe.auth_checks,
            "auth_errors": protocol_probe.auth_errors,
            "protocol_roundtrips": protocol_probe.roundtrips,
            "protocol_roundtrip_errors": protocol_probe.roundtrip_errors,
            "alloc_sample_mb": config.alloc_sample_mb,
            "query_every_ticks": config.query_every_ticks,
            "query_window_hours": config.query_window_hours,
            "query_kind": format!("{:?}", config.query_kind).to_lowercase(),
            "query_count": query_count,
            "query_errors": query_errors,
            "last_query_error": last_query_error,
            "base_ms": base_ms,
            "configured_base_ms": config.base_ms,
        },
        "start_memory": memory_json(start_memory),
        "replay_phase": replay_phase,
        "end_memory": memory_json(end_memory),
        "total_elapsed_sec": started.elapsed().as_secs_f64(),
        "rss_delta_bytes": rss_delta(start_memory, end_memory),
        "unaccounted_rss_bytes": rss.saturating_sub(known),
        "phase_deltas_bytes_total": {
            "ingest": phase_totals.ingest,
            "maintenance": phase_totals.maintenance,
            "compaction": phase_totals.compaction,
            "query": phase_totals.query,
        },
        "allocation_profile": if config.alloc_sample_mb == 0 {
            Value::Null
        } else {
            json!({
                "sample_mb": config.alloc_sample_mb,
                "top_sites": alloc_probe::report(20),
            })
        },
        "days": day_reports,
        "idle_reports": idle_reports,
        "final_engine": final_logical,
    });

    if !config.keep_dir && config.dir.join(OWNERSHIP_MARKER).is_file() {
        let _ = fs::remove_dir_all(&config.dir);
    }
    Ok(result)
}

#[derive(Default)]
#[allow(clippy::struct_field_names)]
struct PhaseTiming {
    ingest_ms: u128,
    maintenance_ms: u128,
    compaction_ms: u128,
    query_ms: u128,
}

impl PhaseTiming {
    fn add(
        &mut self,
        ingest: std::time::Duration,
        maintenance: std::time::Duration,
        compaction: std::time::Duration,
    ) {
        self.ingest_ms += ingest.as_millis();
        self.maintenance_ms += maintenance.as_millis();
        self.compaction_ms += compaction.as_millis();
    }
}

#[derive(Default)]
struct PhaseDeltas {
    ingest: i64,
    maintenance: i64,
    compaction: i64,
    query: i64,
}

impl PhaseDeltas {
    fn add(&mut self, other: &Self) {
        self.ingest = self.ingest.saturating_add(other.ingest);
        self.maintenance = self.maintenance.saturating_add(other.maintenance);
        self.compaction = self.compaction.saturating_add(other.compaction);
        self.query = self.query.saturating_add(other.query);
    }
}

fn main() {
    #[cfg(feature = "memory-sim")]
    eprintln!(
        "netqmon-memsim: memory-sim enabled: storage OS fsync barriers are disabled; never use this build for production data"
    );
    netqmon_collector::tune_allocator();
    let config = match parse_config() {
        Ok(config) => config,
        Err(error) => {
            eprintln!("netqmon-memsim: {error}");
            std::process::exit(2);
        }
    };
    match run(&config) {
        Ok(report) => {
            let output = serde_json::to_string_pretty(&report)
                .unwrap_or_else(|error| format!("{{\"error\":\"{error}\"}}"));
            if let Some(path) = &config.out {
                if let Some(parent) = path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                if let Err(error) = fs::write(path, &output) {
                    eprintln!(
                        "netqmon-memsim: failed to write {}: {error}",
                        path.display()
                    );
                    std::process::exit(1);
                }
                println!("report: {}", path.display());
            } else {
                println!("{output}");
            }
        }
        Err(error) => {
            eprintln!("netqmon-memsim: {error}");
            std::process::exit(1);
        }
    }
}
